"""Tests of known devices and role profiles (_DB/devices.py, _DB/roles.py), their reload in a running NTA and clean_db.py.

    python3 -m unittest tests.test_devices -v
"""
import asyncio
import logging
import os
import queue
import sqlite3
import tempfile
import unittest
from contextlib import closing
from unittest import mock

import clean_db
from _DB import db_tools_async, devices, quarantine_db, roles, signatures
from _NetTrafic.PacketAnalyzerManager import PacketAnalyzerManager
from _SNMP import PollerManager as snmp

PRINTER, HVAC = "0c:cd:50:91:00:00", "0c:ab:10:99:00:00"


class Base(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.nta_db = os.path.join(tmp.name, "NTA.db")
        for patch in (mock.patch.object(devices, "DB_PATH", self.nta_db),
                      mock.patch.object(db_tools_async, "DB_PATH", self.nta_db)):
            patch.start()
            self.addCleanup(patch.stop)
        devices.init()
        for role in ("printer", "hvac"):
            roles.add(role)
        roles.allow("printer", "192.168.20.10", 587)


class TestDevices(Base):
    def test_add_change_remove(self):
        devices.add("0CCD.5091.0000", "printer", "printer")
        devices.add(HVAC, "hvac")
        self.assertEqual({PRINTER: ("printer", "printer"), HVAC: ("hvac", None)}, devices.load()[0])
        devices.add(PRINTER, "new name", keep_role=True)
        self.assertEqual(("new name", "printer"), devices.load()[0][PRINTER])
        devices.add(PRINTER, "new name")
        self.assertEqual(("new name", None), devices.load()[0][PRINTER])
        self.assertTrue(devices.remove(PRINTER.upper()))
        self.assertFalse(devices.remove(PRINTER))

    def test_wrong_values_are_rejected(self):
        for mac, role in (("192.168.30.5", None), (PRINTER + ":00", None), (PRINTER, "toaster")):
            with self.assertRaises(ValueError):
                devices.add(mac, "x", role)
        self.assertEqual({}, devices.load()[0])

    def test_role_profiles(self):
        roles.allow("printer", "192.168.20.77/24", 443)              # stored as a network
        rules = [("192.168.20.0/24", 443), ("192.168.20.10/32", 587)]
        self.assertEqual({"hvac": [], "printer": rules}, devices.load()[1])
        self.assertTrue(roles.disallow("printer", "192.168.20.0/24", 443))
        self.assertFalse(roles.disallow("printer", "192.168.20.0/24", 443))
        for wrong in (("toaster", "192.168.20.10", 80), ("hvac", "192.168.20.300", 80), ("hvac", "192.168.20.10", 0)):
            with self.assertRaises(ValueError):
                roles.allow(*wrong)

        devices.add(PRINTER, "printer", "printer")
        with self.assertRaises(ValueError):
            roles.remove("printer")                                  # still in use
        devices.remove(PRINTER)
        self.assertTrue(roles.remove("printer"))
        self.assertEqual({"hvac": []}, devices.load()[1])            # its rules are gone as well

    async def test_running_nta_takes_over_changes(self):
        with mock.patch.object(PacketAnalyzerManager, "DEVICES_RELOAD_SEC", 0.02):
            manager = PacketAnalyzerManager(queue.Queue())
            inventory = manager.netmap.inventory
            try:
                self.assertFalse(inventory.is_known(PRINTER))
                devices.add(PRINTER, "printer", "printer")
                await asyncio.sleep(0.3)
                self.assertTrue(inventory.is_known(PRINTER))
                self.assertEqual({PRINTER: "printer"}, inventory.roles)

                self.assertEqual([587], [port for _, port in inventory.profiles["printer"]])
                roles.allow("printer", "192.168.20.10", 443)
                await asyncio.sleep(0.3)
                self.assertEqual([443, 587], [port for _, port in inventory.profiles["printer"]])

                with closing(sqlite3.connect(devices.DB_PATH)) as db, db:
                    db.execute("INSERT INTO role_rules VALUES ('printer', 'wrong', 1)")
                await asyncio.sleep(0.3)
                self.assertEqual([443, 587], [port for _, port in inventory.profiles["printer"]])
                with closing(sqlite3.connect(devices.DB_PATH)) as db, db:
                    db.execute("DELETE FROM role_rules WHERE network='wrong'")
                roles.disallow("printer", "192.168.20.10", 443)      # the reload still works afterwards
                await asyncio.sleep(0.3)
                self.assertEqual([587], [port for _, port in inventory.profiles["printer"]])

                # A list that cannot be read or has an unknown role must not replace the good one
                with closing(sqlite3.connect(devices.DB_PATH)) as db, db:
                    db.execute("INSERT INTO known_devices VALUES (?, 'x', 'toaster')", (HVAC,))
                await asyncio.sleep(0.3)
                self.assertEqual([PRINTER], list(inventory.devices))
                os.remove(devices.DB_PATH)
                await asyncio.sleep(0.3)
                self.assertEqual([PRINTER], list(inventory.devices))
            finally:
                manager.stop()
                await asyncio.gather(manager.start_loop_task, manager.reload_task, return_exceptions=True)


class TestSignatures(Base):
    def test_add_change_remove(self):
        signatures.add("(C7200-X)", "Switch")
        signatures.add("(c7200-x)", "Router")                        # the same one, new type
        self.assertEqual([("(C7200-X)", "Router")], signatures.load())
        self.assertRaises(ValueError, signatures.add, " ", "Router")
        self.assertTrue(signatures.remove("(C7200-X)"))
        self.assertFalse(signatures.remove("(C7200-X)"))

    async def test_new_signature_works_without_restart(self):
        class Poller:
            async def get_device_identity(self, ip):
                return {"ip": ip, "status": "up", "vendor": "Cisco", "sysName": "R1", "sysDescr": "IOS (C7200-X), 12.4"}

            async def get_device_metrics(self, data):
                return None

        async def stored_type():
            db = await db_tools_async.get_db()
            async with db.execute("SELECT device_type FROM devices") as cursor:
                return (await cursor.fetchone())[0]

        self.addAsyncCleanup(db_tools_async.close_db)
        await db_tools_async.init_db()
        with mock.patch.dict(snmp.monitored_devices, clear=True):
            manager, poller = snmp.PollerManager(), Poller()
            await manager.poll_devices(poller, [{"ip": "192.168.10.2"}])
            self.assertIsNone(await stored_type())
            signatures.add("(c7200", "Switch")
            signatures.add("(c7200-x)", "Router")                    # more precise
            await manager.poll_metrics(poller)
            self.assertEqual("Router", await stored_type())


class TestCleanDb(Base):
    async def test_active_blocks_and_devices_stay(self):
        devices.add(PRINTER, "printer", "printer")
        signatures.add("(C7200-X)", "Router")
        await db_tools_async.init_db()
        await quarantine_db.init()
        await db_tools_async.store_device_async("192.168.30.51", {"status": "up"})
        await db_tools_async.store_log_async({"type": "TEST"})
        for ip, status in (("192.168.30.1", "observed"), ("192.168.30.2", "pending"), ("192.168.30.3", "blocked")):
            await quarantine_db.add(ip, None, "TEST", "", "ip", status)
        await db_tools_async.close_db()

        result = clean_db.clean(self.nta_db)
        self.assertEqual((1, 0), result["ids_alerts"])
        self.assertEqual((1, 0), result["devices"])
        self.assertEqual([(0, 1), (0, 2), (0, 1), (0, 1)],
                         [result[t] for t in ("known_devices", "roles", "role_rules", "device_signatures")])
        self.assertEqual((1, 2), result["quarantine"])
        self.assertEqual({"192.168.30.2", "192.168.30.3"}, {row["ip"] for row in await quarantine_db.active()})
        await db_tools_async.close_db()
        self.assertEqual({PRINTER: ("printer", "printer")}, devices.load()[0])


if __name__ == "__main__":
    unittest.main()
