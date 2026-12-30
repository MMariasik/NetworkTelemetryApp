"""Tests of the validation on datasets (tests/replay_pcap.py --check / --expect / --networks).

    python3 -m unittest tests.test_replay -v
"""
import asyncio
import csv
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from scapy.all import BOOTP, DHCP, GRE, IP, TCP, UDP, Ether, wrpcap

from tests import replay_pcap

NET = ["192.168.137.0/24"]
BOT, CAMERA = "192.168.137.66", "192.168.137.50"
EXTERNAL = "198.51.100.10"


def packets(layers, step=0.01):
    result = []
    for i, layer in enumerate(layers):
        p = Ether(src="de:ad:be:ef:00:66", dst="00:00:0c:00:00:01") / layer
        p.time = 1_700_000_000 + i * step
        result.append(p)
    return result


SCAN = packets(IP(src=BOT, dst=CAMERA) / TCP(sport=40000, dport=port, flags="S") for port in range(1, 60))
GRE_FLOOD = packets(IP(src=BOT, dst=EXTERNAL) / GRE() / IP(src=BOT, dst=EXTERNAL) for _ in range(20))
NORMAL = packets(IP(src=CAMERA, dst=EXTERNAL) / TCP(sport=40000, dport=443, flags="A") for _ in range(20))


class TestReplay(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        for p in (patch("_DB.devices.init"), patch("_NetTrafic.deviceInventory.load_devices", lambda: ({}, {}))):
            p.start()
            self.addCleanup(p.stop)

    def save(self, name, content):
        path = os.path.join(self.dir, name)
        wrpcap(path, content)
        return path

    def validate(self, *paths, **options):
        self.output = io.StringIO()
        with redirect_stdout(self.output):
            return asyncio.run(replay_pcap.validate(paths, **options))

    def test_detection_rate_and_csv(self):
        table = os.path.join(self.dir, "results.csv")
        rows = self.validate(self.save("Recon-PortScan1.pcap", SCAN), self.save("DictionaryBruteForce.pcap", NORMAL),
                             self.save("BenignTraffic2.pcap", NORMAL), self.save("XSS.pcap", NORMAL),
                             networks=NET, csv_path=table)
        self.assertEqual(["detected", "MISSED", "quiet", "no signature"], [r["result"] for r in rows])
        self.assertEqual((BOT, "TCP_PORT_SCAN:1"), (rows[0]["attackers"], rows[0]["expected_alerts"]))
        self.assertAlmostEqual(0.29, rows[0]["first_detection_sec"])      # the 30th port
        self.assertIn("1 / 2 files = 50%", self.output.getvalue())
        with open(table, encoding="utf-8") as f:
            self.assertEqual(4, len(list(csv.DictReader(f))))

    def test_networks_of_the_capture(self):
        path = self.save("Mirai-greip_flood.pcap", GRE_FLOOD)
        self.assertEqual("MISSED", self.validate(path)[0]["result"])      # addresses unknown to startup_config
        self.assertEqual("detected", self.validate(path, networks=NET)[0]["result"])

    def test_expected_alerts_given_by_hand(self):
        path = self.save("anything.pcap", SCAN)
        self.assertEqual("detected", self.validate(path, expected=["TCP_*_SCAN"], networks=NET)[0]["result"])
        self.assertEqual("false alarms", self.validate(path, expected=[], networks=NET)[0]["result"])
        with self.assertRaises(ValueError):
            self.validate(path, networks=NET)                             # unknown name, no --expect

    def test_files_do_not_influence_each_other(self):
        half = [self.save(f"Recon-PortScan{n}.pcap", part) for n, part in enumerate((SCAN[:20], SCAN[20:40]))]
        self.assertEqual(["MISSED", "MISSED"], [r["result"] for r in self.validate(*half, networks=NET)])

    def test_limit(self):
        row, = self.validate(self.save("Recon-PortScan.pcap", SCAN), networks=NET, limit=10)
        self.assertEqual((10, "MISSED"), (row["packets"], row["result"]))

    def test_first_dhcp_server_is_trusted(self):
        offers = packets(IP(src=server, dst="255.255.255.255") / UDP(sport=67, dport=68) / BOOTP(op=2) /
                         DHCP(options=[("message-type", "offer"), ("server_id", server), "end"])
                         for server in ("192.168.137.1", "192.168.137.1", "192.168.137.99"))
        row, = self.validate(self.save("x.pcap", offers), expected=["ROGUE_DHCP_SERVER"], networks=NET)
        self.assertEqual("192.168.137.99", row["attackers"])

    def test_broken_packet_does_not_stop_the_validation(self):
        with patch.object(replay_pcap.MySniffer, "extract_features", side_effect=TypeError("broken")):
            row, = self.validate(self.save("x.pcap", SCAN), expected=[], networks=NET)
        self.assertEqual((59, "quiet"), (row["skipped_packets"], row["result"]))

    def test_command_line(self):
        path = self.save("mitm.pcap", SCAN)
        for arguments, expected in ((["--expect", "ARP_SPOOFING_DETECTED,TCP_*_SCAN"], "detected"),
                                    (["--expect", "none"], "false alarms")):
            output = io.StringIO()
            with redirect_stdout(output):
                replay_pcap.main(["--networks", "192.168.1.0/24,192.168.137.0/24", *arguments, path])
            self.assertTrue(output.getvalue().startswith(expected))

    def test_every_expected_alert_exists(self):
        from fnmatch import fnmatch
        source = ""
        for name in ("iotDetectors.py", "volumetricDetectors.py"):
            with open(os.path.join("_NetTrafic", name), encoding="utf-8") as f:
                source += f.read()
        import re
        names = {re.sub(r"\{[^}]*\}", "X", n) for n in re.findall(r'alert\(f?"([^"]+)"', source)}
        names |= {n.replace("X_FLOOD", f"{k}_FLOOD") for n in names for k in ("SYN", "UDP", "ICMP", "GRE")}
        for capture, patterns in replay_pcap.CIC_IOT2023.items():
            for pattern in patterns or []:
                with self.subTest(capture=capture, pattern=pattern):
                    self.assertTrue(any(fnmatch(n, pattern) or fnmatch(pattern, n.replace("X", "*")) for n in names))


if __name__ == "__main__":
    unittest.main()
