"""Tests of the web panel: pages render (also before the engine created the database),
access only from MGMT, the panel cannot write to the engine's database and imports no engine code.

    python3 -m unittest tests.test_webui -v
"""
import asyncio
import os
import sqlite3
import tempfile
import unittest

from _DB import db_tools_async
from _WebUI.app import create_app, interface_rates
from _WebUI.db_readonly import ReadOnlyDB

MGMT_NET = ["192.168.10.0/24"]
MGMT_IP = "192.168.10.5"


class TestWebUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "NTA.db")
        cls._old = db_tools_async.DB_PATH
        db_tools_async.DB_PATH = cls.db_path

        async def seed():                          # the database is created by the engine's own code
            await db_tools_async.init_db()
            await db_tools_async.store_log_async({"type": "TELNET_BRUTE_FORCE", "threatLevel": "high",
                "ip": "192.168.10.20", "src_ip": "192.168.30.153", "src_mac": "aa:bb:cc:00:00:01",
                "message": "brute force", "source": "packet_analysis"})
            await db_tools_async.store_device_async("192.168.10.1", {"status": "up", "vendor": "Cisco IOS/Nexus",
                                                                     "device_type": "Router", "sysName": "R1"})
            await db_tools_async.store_full_metrics_async("192.168.10.1", {"cpu_5min": 7},
                [{"if_number": 1, "ifDescr": "Gi0/0", "ifInOctets": 100, "ifOutOctets": 50}])
            await db_tools_async.close_db()
        asyncio.run(seed())
        cls.client = create_app(db_path=cls.db_path, allowed_networks=MGMT_NET).test_client()

    @classmethod
    def tearDownClass(cls):
        db_tools_async.DB_PATH = cls._old
        cls.tmp.cleanup()

    def get(self, url, ip=MGMT_IP):
        return self.client.get(url, environ_base={"REMOTE_ADDR": ip})

    def test_pages_render(self):
        for url in ("/", "/?hours=1", "/alerts", "/alerts?level=high&ip=192.168.30.153", "/alerts/1",
                    "/devices", "/metrics", "/metrics?ip=192.168.10.1&hours=168",
                    "/api/alerts/timeline", "/api/metrics?ip=192.168.10.1"):
            self.assertEqual(self.get(url).status_code, 200, url)
        self.assertIn("TELNET_BRUTE_FORCE", self.get("/").get_data(as_text=True))
        self.assertIn("R1", self.get("/devices").get_data(as_text=True))
        self.assertEqual(self.get("/alerts/999").status_code, 404)

    def test_alert_timeline(self):
        d = self.get("/api/alerts/timeline?hours=6").get_json()
        self.assertEqual((d["bucket"], d["step_ms"]), ("minute", 60000))
        self.assertEqual(sum(n for _, n in d["points"]), 1)
        self.assertTrue(d["points"][0][0].endswith(":00Z"))
        self.assertEqual(self.get("/api/alerts/timeline?hours=24").get_json()["bucket"], "hour")
        self.assertEqual(self.get("/api/alerts/timeline?hours=720").get_json()["bucket"], "day")
        self.assertEqual(self.get("/api/alerts/timeline?hours=99999").get_json()["bucket"], "day")  # capped

    def test_pages_render_before_the_engine_created_the_database(self):
        client = create_app(db_path=os.path.join(self.tmp.name, "missing.db"),
                            allowed_networks=MGMT_NET).test_client()
        for url in ("/", "/alerts", "/devices", "/metrics", "/api/alerts/timeline", "/api/metrics?ip=1.2.3.4"):
            self.assertEqual(client.get(url, environ_base={"REMOTE_ADDR": MGMT_IP}).status_code, 200, url)

    def test_only_mgmt_network_has_access(self):
        self.assertEqual(self.get("/", ip="192.168.30.66").status_code, 403)
        self.assertEqual(self.get("/", ip="192.168.20.10").status_code, 403)
        self.assertEqual(self.get("/", ip="127.0.0.1").status_code, 200)

    def test_only_read_requests_are_served(self):
        for method in ("post", "put", "delete"):
            r = getattr(self.client, method)("/alerts", environ_base={"REMOTE_ADDR": MGMT_IP})
            self.assertEqual(r.status_code, 405, method)

    def test_panel_database_handle_is_physically_read_only(self):
        conn = ReadOnlyDB(self.db_path)._connect()
        with self.assertRaises(sqlite3.OperationalError):
            conn.execute("DELETE FROM ids_alerts")
        conn.close()
        self.assertEqual(ReadOnlyDB(self.db_path).total_alerts(), 1)

    def test_interface_counters_become_rates(self):
        rows = [{"if_descr": "Gi0/0", "timestamp": "2026-12-20T13:00:00+00:00", "in_octets": 1000, "out_octets": 0},
                {"if_descr": "Gi0/0", "timestamp": "2026-12-20T13:00:10+00:00", "in_octets": 3000, "out_octets": 500},
                {"if_descr": "Gi0/0", "timestamp": "2026-12-20T13:00:20+00:00", "in_octets": 10, "out_octets": 600}]
        rates = interface_rates(rows)["Gi0/0"]
        self.assertEqual(rates["in"], [["2026-12-20T13:00:10+00:00", 200.0]])   # reset after reboot skipped
        self.assertEqual([p[1] for p in rates["out"]], [50.0, 10.0])

    def test_panel_imports_no_engine_module(self):
        import _WebUI
        folder = os.path.dirname(_WebUI.__file__)
        for name in os.listdir(folder):
            if name.endswith(".py"):
                with open(os.path.join(folder, name)) as f:
                    source = f.read()
                for engine in ("_NetTrafic", "_SNMP", "_Alerts", "_Networks", "MySniffer", "db_tools_async"):
                    self.assertNotIn(engine, source, f"{name} imports {engine}")


if __name__ == "__main__":
    unittest.main()
