"""
Offline replay of PCAP files through the NTA detection engine.

Used for validation on public, labelled IoT datasets (CIC-IoT2023, TON_IoT) and for
regression tests of the signatures. Packets are read in a stream (large files are fine),
pass the same feature extraction as the live sniffer and the same detectors as the packet analyzer manager.

Run from the project root:
    python3 tests/replay_pcap.py capture.pcap [more.pcap ...]
    python3 tests/replay_pcap.py --db capture.pcap      # also write alerts to _DB/NTA.db

Validation: every file is analysed separately (like a fresh NTA) and compared with the attack it contains.

    python3 tests/replay_pcap.py --check --networks 192.168.137.0/24 --csv results.csv dataset/*.pcap
    python3 tests/replay_pcap.py --expect ARP_SPOOFING_DETECTED --networks 192.168.1.0/24 mitm.pcap
    python3 tests/replay_pcap.py --expect none --networks 192.168.1.0/24 normal.pcap     # normal traffic

    --networks   IoT networks of the capture (several: A,B). They replace the networks, known devices, roles and
                 trusted DHCP servers of the lab (the first DHCP server seen is trusted). Without this option
                 the devices of a dataset are strangers and some detectors stay silent
    --check      the expected alerts are chosen by the file name (CIC-IoT2023, see CIC_IOT2023 below)
    --expect     the expected alerts given by hand, for files named differently (several: A,B; * allowed)
    --limit      analyse only the first N packets of every file (the full datasets have hundreds of GB)

Attack captures contain traffic of normal devices too, so false alarms are counted only in normal traffic.
"""
import argparse
import asyncio
import csv
import ipaddress
import os
import re
import sys
import time
from collections import Counter
from fnmatch import fnmatch

from scapy.utils import PcapReader

# Allow running this file directly (python3 tests/replay_pcap.py): the project root has to be
# on the import path for log_config / _NetTrafic, not only the tests/ folder.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from log_config import setup_logging
from _DB import devices
from _NetTrafic.MySnifferClass import MySniffer
from _NetTrafic.iotDetectors import ALL_DETECTORS, DhcpDetector, NetworkMap
from _NetTrafic.inventoryDetectors import INVENTORY_DETECTORS
from _NetTrafic.roleProfileDetectors import ROLE_PROFILE_DETECTORS
from _NetTrafic.volumetricDetectors import VOLUMETRIC_DETECTORS
from _Alerts.AlertManager import AlertManager


# Name of a CIC-IoT2023 capture -> alerts of which at least one means "detected".
# [] = normal traffic, None = NTA has no signature for this attack (not counted in the detection rate)
VOLUME = ["VOLUMETRIC_DDOS_DETECTED", "DISTRIBUTED_DENIAL_OF_SERVICE"]
SYN_FLOOD, UDP_FLOOD, ICMP_FLOOD = (["SYN_FLOOD_*"] + VOLUME, ["UDP_FLOOD_*"] + VOLUME, ["ICMP_FLOOD_*"] + VOLUME)
SCAN = ["TCP_*_SCAN", "UDP_PORT_SCAN", "TCP_SYN_FIN_ANOMALY", "*_HOST_SWEEP", "ARP_SWEEP"]
CIC_IOT2023 = {
    "Benign_Final": [], "BenignTraffic": [],
    "DDoS-SYN_Flood": SYN_FLOOD, "DoS-SYN_Flood": SYN_FLOOD, "DDoS-SynonymousIP_Flood": SYN_FLOOD,
    "DDoS-UDP_Flood": UDP_FLOOD, "DoS-UDP_Flood": UDP_FLOOD, "Mirai-udpplain": UDP_FLOOD,
    "DDoS-UDP_Fragmentation": UDP_FLOOD + ["IP_FRAGMENT_OVERLAP"],
    "DDoS-ICMP_Flood": ICMP_FLOOD, "DDoS-ICMP_Fragmentation": ICMP_FLOOD + ["IP_FRAGMENT_OVERLAP"],
    "DDoS-HTTP_Flood": ["HTTP_FLOOD"], "DoS-HTTP_Flood": ["HTTP_FLOOD"],
    "DDoS-TCP_Flood": VOLUME, "DoS-TCP_Flood": VOLUME, "DDoS-PSHACK_Flood": VOLUME,
    "DDoS-RSTFINFlood": VOLUME, "DDoS-ACK_Fragmentation": VOLUME + ["IP_FRAGMENT_OVERLAP"],
    "Mirai-greeth_flood": ["GRE_*"], "Mirai-greip_flood": ["GRE_*"],
    "Recon-PortScan": SCAN, "Recon-OSScan": SCAN, "VulnerabilityScan": SCAN,
    "Recon-HostDiscovery": SCAN, "Recon-PingSweep": SCAN,
    "DictionaryBruteForce": ["*_BRUTE_FORCE"], "MITM-ArpSpoofing": ["ARP_SPOOFING_DETECTED"],
    "DDoS-SlowLoris": None, "DNS_Spoofing": None, "Backdoor_Malware": None, "BrowserHijacking": None,
    "CommandInjection": None, "SqlInjection": None, "Uploading_Attack": None, "XSS": None,
}


def expected_for(path):
    """Expected alerts by the file name, e.g. DDoS-SYN_Flood12.pcap. ValueError = unknown name"""
    def plain(text):
        return re.sub(r"[^a-z0-9]", "", text.lower())
    name = plain(os.path.basename(path))
    matching = [known for known in CIC_IOT2023 if name.startswith(plain(known))]
    if not matching:
        raise ValueError(f"{path}: unknown name of a capture, use --expect")
    return CIC_IOT2023[max(matching, key=len)]


def use_networks(netmap, networks):
    """Replaces the networks and devices of the lab with those of the capture"""
    netmap.internal = netmap.iot = [ipaddress.ip_network(n) for n in networks]
    netmap.mgmt = []
    netmap.inventory.set_devices({}, {})


class ReplayAlertManager(AlertManager):
    """Same warm-up / cooldown logic as live mode; accepted alerts are also collected in a list"""
    def __init__(self, store=False):
        # offline validation: no warm-up (catch every alert), no console spam, DB only with --db
        super().__init__(warmup_sec=0, store=store, log_alerts=False)
        self.raised = []
        self.first = self.last = None          # time of the first and the last packet

    def see(self, now):
        self.first = now if self.first is None else min(self.first, now)
        self.last = now if self.last is None else max(self.last, now)

    async def emit(self, alert):
        accepted = await super().emit(alert)
        if accepted:
            self.raised.append(alert)
        return accepted


async def replay(paths, store=False, verbose=True, networks=None, limit=None, errors=None, timing=None):
    """networks: IoT networks of the capture instead of those from startup_config.py. limit: packets to analyse.
    errors: a list for packets that cannot be processed (NTA skips them too); None = stop at the first one. timing: a list that receives the time of the first and the last packet"""
    setup_logging()
    if store:
        from _DB.db_tools_async import init_db, close_db
        await init_db()

    devices.init()
    netmap = NetworkMap()
    if networks:
        use_networks(netmap, networks)
    detectors = [d(netmap) for d in
                    INVENTORY_DETECTORS + ALL_DETECTORS + VOLUMETRIC_DETECTORS + ROLE_PROFILE_DETECTORS]
    if networks:
        for detector in detectors:
            if isinstance(detector, DhcpDetector):
                detector.trusted.clear()                 # it learns the first server it sees
    alerts = ReplayAlertManager(store=store)
    packets = 0

    for path in paths:
        with PcapReader(path) as reader:
            for packet in reader:
                if limit and packets >= limit:
                    break
                packets += 1
                try:
                    pkt = MySniffer.extract_features(packet)     # feature extraction only, no live capture
                    alerts.see(pkt["packet_time"])
                    for detector in detectors:
                        for alert in detector.process(pkt):
                            await alerts.emit(alert)
                except Exception as e:
                    if errors is None:
                        raise
                    errors.append(repr(e))
                    continue
                if packets % 5000 == 0:
                    for detector in detectors:
                        detector.prune(pkt["packet_time"])

    if store:
        await close_db()

    if verbose:
        print(f"\n[REPLAY] {packets} packets analysed, {len(alerts.raised)} alerts")
        for alert_type, count in Counter(a["type"] for a in alerts.raised).most_common():
            attackers = sorted({str(a["src_ip"]) for a in alerts.raised if a["type"] == alert_type})
            print(f"  {alert_type:32s} x{count:<5d} attacker(s): {', '.join(attackers[:5])}")
    if timing is not None:
        timing[:] = [alerts.first, alerts.last]
    return alerts.raised, packets


async def check(path, expected, networks=None, limit=None):
    """Analyse one file and compare the alerts with the expected ones -> a row of the results"""
    timing, errors, started = [], [], time.monotonic()
    alerts, packets = await replay([path], verbose=False, networks=networks, limit=limit, errors=errors, timing=timing)
    first, last = timing if packets and timing[0] is not None else (0, 0)
    right = [a for a in alerts if any(fnmatch(a["type"], pattern) for pattern in expected or [])]
    other = Counter(a["type"] for a in alerts if a not in right)
    if expected is None:
        result = "no signature"
    elif not expected:
        result = "false alarms" if alerts else "quiet"
    else:
        result = "detected" if right else "MISSED"
    return {
        "file": os.path.basename(path), "result": result, "packets": packets, "skipped_packets": len(errors),
        "capture_sec": round(last - first, 1), "alerts": len(alerts),
        # from the first packet of the file, which is not necessarily the first packet of the attack
        "first_detection_sec": round(right[0]["packet_time"] - first, 2) if right else "",
        "expected_alerts": " ".join(f"{t}:{n}" for t, n in Counter(a["type"] for a in right).most_common()),
        "attackers": " ".join(sorted({str(a["src_ip"]) for a in right})[:5]),
        "other_alerts": " ".join(f"{t}:{n}" for t, n in other.most_common()),
        "analysis_sec": round(time.monotonic() - started, 1),
    }


def summary(rows):
    results = Counter(row["result"] for row in rows)
    attacks = results["detected"] + results["MISSED"]
    lines = []
    if attacks:
        lines.append(f"Detection rate: {results['detected']} / {attacks} files = {results['detected'] / attacks:.0%}")
    normal = [row for row in rows if row["result"] in ("quiet", "false alarms")]
    if normal:
        alarms, hours = sum(row["alerts"] for row in normal), sum(row["capture_sec"] for row in normal) / 3600
        rate = f" = {alarms / hours:.1f} per hour" if hours else ""
        lines.append(f"False alarms in normal traffic: {alarms} in {hours:.2f} h{rate}")
    if results["no signature"]:
        lines.append(f"Attacks without a signature in NTA (not counted): {results['no signature']} files")
    return "\n".join(lines)


async def validate(paths, expected=None, networks=None, limit=None, csv_path=None):
    """expected: list of alerts for all files, None = by the file name"""
    todo = [(path, expected_for(path) if expected is None else expected) for path in paths]  # wrong names first
    rows = []
    for path, alerts in todo:
        row = await check(path, alerts, networks, limit)
        rows.append(row)
        print(f"{row['result']:<13} {row['file']}  packets: {row['packets']}  "
              f"expected: {row['expected_alerts'] or '-'}  other: {row['other_alerts'] or '-'}", flush=True)
        if csv_path:                                     # after every file, so that nothing is lost when stopped
            with open(csv_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=list(row))
                writer.writeheader()
                writer.writerows(rows)
    print("\n" + summary(rows))
    return rows


def comma(text):
    return [part.strip() for part in text.split(",") if part.strip()]


def main(arguments=None):
    parser = argparse.ArgumentParser(description="Replay PCAP files through the NTA detectors")
    parser.add_argument("pcaps", nargs="+")
    parser.add_argument("--db", action="store_true", help="store alerts in the NTA database")
    parser.add_argument("--networks", type=comma, metavar="NETWORK[,...]", help="IoT networks of the capture")
    parser.add_argument("--limit", type=int, help="analyse only the first N packets of every file")
    parser.add_argument("--check", action="store_true", help="compare with the attack given by the file name")
    parser.add_argument("--expect", type=comma, metavar="ALERT[,...]", help="compare with these alerts, none = normal traffic")
    parser.add_argument("--csv", help="save the comparison to this file")
    args = parser.parse_args(arguments)
    try:
        networks = [str(ipaddress.ip_network(n)) for n in args.networks or []]
        if args.check or args.expect:
            if args.db:
                parser.error("--db cannot be used together with --check / --expect")
            expected = None if args.expect is None else [] if args.expect == ["none"] else args.expect
            asyncio.run(validate(args.pcaps, expected, networks, args.limit, args.csv))
        elif args.csv:
            parser.error("--csv needs --check or --expect")
        else:
            asyncio.run(replay(args.pcaps, store=args.db, networks=networks, limit=args.limit))
    except ValueError as e:
        parser.error(str(e))


if __name__ == "__main__":
    main()
