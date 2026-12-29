"""
Offline replay of PCAP files through the NTA detection engine.

Used for validation on public, labelled IoT datasets (CIC-IoT2023, TON_IoT) and for
regression tests of the signatures. Packets are read in a stream (large files are fine),
pass the same feature extraction as the live sniffer and the same detectors as the packet analyzer manager.

Run from the project root:
    python3 tests/replay_pcap.py capture.pcap [more.pcap ...]
    python3 tests/replay_pcap.py --db capture.pcap      # also write alerts to _DB/NTA.db
"""
import argparse
import asyncio
import os
import sys
from collections import Counter

from scapy.utils import PcapReader

# Allow running this file directly (python3 tests/replay_pcap.py): the project root has to be
# on the import path for log_config / _NetTrafic, not only the tests/ folder.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from log_config import setup_logging
from _NetTrafic.MySnifferClass import MySniffer
from _NetTrafic.iotDetectors import ALL_DETECTORS, NetworkMap
from _NetTrafic.inventoryDetectors import INVENTORY_DETECTORS
from _NetTrafic.roleProfileDetectors import ROLE_PROFILE_DETECTORS
from _NetTrafic.volumetricDetectors import VOLUMETRIC_DETECTORS
from _Alerts.AlertManager import AlertManager


class ReplayAlertManager(AlertManager):
    """Same warm-up / cooldown logic as live mode; accepted alerts are also collected in a list"""
    def __init__(self, store=False):
        # offline validation: no warm-up (catch every alert), no console spam, DB only with --db
        super().__init__(warmup_sec=0, store=store, log_alerts=False)
        self.raised = []

    async def emit(self, alert):
        accepted = await super().emit(alert)
        if accepted:
            self.raised.append(alert)
        return accepted


async def replay(paths, store=False, verbose=True):
    setup_logging()
    if store:
        from _DB.db_tools_async import init_db, close_db
        await init_db()

    netmap = NetworkMap()
    detectors = [d(netmap) for d in
                    INVENTORY_DETECTORS + ALL_DETECTORS + VOLUMETRIC_DETECTORS + ROLE_PROFILE_DETECTORS]
    alerts = ReplayAlertManager(store=store)
    packets = 0

    for path in paths:
        with PcapReader(path) as reader:
            for packet in reader:
                pkt = MySniffer.extract_features(packet)     # feature extraction only, no live capture
                packets += 1
                for detector in detectors:
                    for alert in detector.process(pkt):
                        await alerts.emit(alert)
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
    return alerts.raised, packets


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Replay PCAP files through the NTA detectors")
    parser.add_argument("pcaps", nargs="+")
    parser.add_argument("--db", action="store_true", help="store alerts in the NTA database")
    args = parser.parse_args()
    asyncio.run(replay(args.pcaps, store=args.db))
