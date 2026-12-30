"""Tests of the table with problems of NTA itself (_DB/system_log.py).

    python3 -m unittest tests.test_system_log -v
"""
import logging
import os
import tempfile
import unittest
from unittest import mock

import main
from _DB import db_tools_async, devices, system_log


class TestSystemLog(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "NTA.db")
        for patch in (mock.patch.object(devices, "DB_PATH", path), mock.patch.object(db_tools_async, "DB_PATH", path)):
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(system_log.stop)

    def saved(self):
        system_log.stop()
        return [row[1:] for row in system_log.last()]

    def test_only_problems_are_saved(self):
        system_log.start()
        logging.getLogger("NTA.IDS").critical("an attack")
        logging.getLogger("NTA.quarantine").critical("Blocking 192.168.30.101")
        logging.getLogger("NTA").info("everything is fine")
        logging.getLogger("NTA.quarantine").error("R2 does not answer")
        logging.getLogger("scapy.runtime").warning("Socket failed")
        self.assertEqual(self.saved(), [("ERROR", "NTA.quarantine", "R2 does not answer"),
                                        ("WARNING", "scapy.runtime", "Socket failed")])

    def test_repeated_error_does_not_fill_the_database(self):
        system_log.start()
        for n in range(3 * system_log.MAX_PER_MINUTE):
            logging.getLogger("NTA.sniffer").error("Callback died on packet: %d", n)
        self.assertLessEqual(len(self.saved()), 2 * system_log.MAX_PER_MINUTE)      # 2 = the minute may change

    async def test_error_that_stops_nta_is_saved(self):
        with mock.patch.object(main, "validateInterfaces", return_value=0), \
                mock.patch.object(main, "MySniffer", side_effect=OSError("Network is down")), \
                mock.patch.object(main, "setup_logging"), mock.patch.object(main, "printBanner"):
            with self.assertRaises(OSError):
                await main.start_app()
        (level, module, message), = self.saved()
        self.assertEqual((level, module), ("CRITICAL", "NTA"))
        self.assertIn("OSError: Network is down", message)


if __name__ == "__main__":
    unittest.main()
