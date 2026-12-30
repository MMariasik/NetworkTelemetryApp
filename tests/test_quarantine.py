"""Tests of the automatic quarantine. Routers are simulated, no real device is touched.

    python3 -m unittest tests.test_quarantine -v
"""
import asyncio
import io
import logging
import os
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

from _Alerts.AlertManager import AlertManager
from _DB import db_tools_async, quarantine_db
from _NetTrafic.deviceInventory import DeviceInventory
from _Response import __main__ as cli
from _Response import quarantine as module
from _Response.quarantine import Quarantine
from _Response.ssh_driver import Result

KALI, KALI_MAC = "192.168.30.101", "0c:f8:72:1e:00:00"
HVAC, HVAC_MAC = "192.168.30.50", "0c:ab:10:99:00:00"
ROUTER_MAC = "ca:01:05:e4:00:00"
C2 = "192.55.100.10"


class FakeDriver:
    def __init__(self, name):
        self.name, self.blocked, self.leases, self.ok, self.calls = name, [], {}, True, []

    def _result(self, call, data=None):
        self.calls.append(call)
        return Result(self.name, self.ok, "", 0, data or {})

    async def block(self, *ips):
        if self.ok:
            self.blocked += [ip for ip in ips if ip not in self.blocked]
        return self._result(("block", *ips))

    async def unblock(self, *ips):
        if self.ok:
            self.blocked = [ip for ip in self.blocked if ip not in ips]
        return self._result(("unblock", *ips))

    async def read_state(self):
        return self._result(("read_state",), {"blocked": list(self.blocked), "leases": self.leases,
                                              "counters": {"from_quarantined": 6}})

    async def snapshot(self, *ips):
        return self._result(("snapshot", *ips), {"text": "logs"})


def alert(src=KALI, mac=KALI_MAC, dst=HVAC, kind="TCP_PORT_SCAN", level="high"):
    return {"type": kind, "threatLevel": level, "src_ip": src, "src_mac": mac, "ip": dst,
            "message": "test", "packet_time": time.time()}


class Base(unittest.IsolatedAsyncioTestCase):
    mode = "block"

    async def asyncSetUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for patch in (mock.patch.object(db_tools_async, "DB_PATH", os.path.join(tmp.name, "NTA.db")),
                      mock.patch.object(module, "own_ips", return_value={"192.168.30.10"})):
            patch.start()
            self.addCleanup(patch.stop)
        self.addAsyncCleanup(db_tools_async.close_db)
        await db_tools_async.init_db()
        await quarantine_db.init()
        self.inventory = DeviceInventory({})
        now = time.time()
        for ip, mac in ((KALI, KALI_MAC), (HVAC, HVAC_MAC), ("192.168.30.2", ROUTER_MAC),
                        ("192.168.20.2", ROUTER_MAC), ("192.168.20.151", "0c:00:00:00:00:20")):
            self.inventory.learn(ip, mac, now)
        self.r1, self.r2 = FakeDriver("R1"), FakeDriver("R2")
        self.q = self.new()

    def new(self, **kwargs):
        q = Quarantine(self.inventory, [self.r1, self.r2], kwargs.pop("mode", self.mode), **kwargs)
        q.protected.add("192.168.30.10")
        return q

    async def feed(self, *alerts, q=None):
        q = q or self.q
        for a in alerts:
            q.submit(a)
        await q._handle_alerts()

    async def rows(self):
        return await quarantine_db._rows("ORDER BY id")


class TestDecision(Base):
    def who(self, *args, q=None, **kwargs):
        return (q or self.q).targets(alert(*args, **kwargs), time.time())

    async def test_iot_attacker(self):
        self.assertEqual(self.who(), ([KALI], KALI_MAC, "mac"))

    async def test_forged_source_is_traced_by_mac(self):
        self.assertEqual(self.who(src=HVAC)[0], [KALI])
        self.assertEqual(self.who(src="8.8.8.8", kind="SYN_FLOOD_SPOOFED")[0], [KALI])
        self.assertEqual(self.who(src="0.0.0.0", kind="ARP_SPOOFING_DETECTED", dst="192.168.30.1")[0], [KALI])

    async def test_routed_copy_is_not_blamed_on_the_router(self):
        self.assertEqual(self.who(mac=ROUTER_MAC), ([], None, None))    # the original packet was not seen
        self.inventory.sent(KALI, KALI_MAC, time.time())
        self.inventory.sent(KALI, ROUTER_MAC, time.time())
        self.assertEqual(self.who(mac=ROUTER_MAC), ([KALI], KALI_MAC, "mac"))
        self.assertEqual(self.who(src="0.0.0.0", mac=ROUTER_MAC)[0], [])

    async def test_nobody_is_blocked_when_the_attacker_is_not_certain(self):
        now = time.time()
        self.inventory.sent(HVAC, KALI_MAC, now)                          # forged, HVAC itself is silent
        self.assertEqual(self.who(src=HVAC, dst=C2, mac=ROUTER_MAC)[0], [KALI])
        self.inventory.sent(HVAC, HVAC_MAC, now)                          # which of the two attacks?
        self.assertEqual(self.who(src=HVAC, dst=C2, mac=ROUTER_MAC)[0], [])
        self.assertEqual(self.who(src=HVAC, dst=C2, mac="de:ad:00:00:00:01")[0], [])

    async def test_never_blocked(self):
        for src, mac in (("192.168.30.1", ROUTER_MAC), ("192.168.30.2", ROUTER_MAC), ("192.168.30.3", None),
                         ("192.168.30.10", None),                       # NTA itself
                         ("192.168.20.151", "0c:00:00:00:00:20"),       # not IoT
                         (KALI, "0c:00:00:00:00:20"),                   # a worker forging an IoT address
                         (C2, ROUTER_MAC), (None, None)):
            with self.subTest(src=src, mac=mac):
                self.assertEqual(self.who(src=src, mac=mac)[0], [])

    async def test_exempt_from_config(self):
        self.assertEqual(self.who(q=self.new(never=["0C:F8:72:1E:00:00"]))[0], [])
        self.inventory.sent(KALI, KALI_MAC, time.time())
        self.assertEqual(self.who(mac=ROUTER_MAC, q=self.new(never=[KALI_MAC]))[0], [])
        self.assertEqual(self.who(q=self.new(never=[KALI]))[0], [])

    async def test_level_and_type(self):
        self.assertEqual(self.who(level="medium")[0], [])
        self.assertEqual(self.who(kind="IP_FRAGMENT_OVERLAP")[0], [])

    async def test_answers_of_the_victim_are_not_an_attack(self):
        self.who(kind="ICMP_FLOOD_FROM_SOURCE")
        self.assertEqual(self.who(src=HVAC, mac=HVAC_MAC, dst=KALI, kind="ICMP_FLOOD_FROM_SOURCE")[0], [])
        self.assertEqual(self.who(src=HVAC, mac=HVAC_MAC, dst=C2)[0], [HVAC])

    async def test_mac_known_only_from_dhcp_leases(self):
        self.q.leases = {"192.168.30.160": "0c:00:00:00:00:99"}
        self.assertEqual(self.who(src="8.8.8.8", mac="0c:00:00:00:00:99")[0], ["192.168.30.160"])


class TestBlocking(Base):
    async def test_block_on_both_routers_and_record(self):
        await self.feed(alert())
        self.assertEqual((self.r1.blocked, self.r2.blocked), ([KALI], [KALI]))
        row, = await self.rows()
        self.assertEqual((row["ip"], row["mac"], row["status"]), (KALI, KALI_MAC, "blocked"))
        self.assertIsNotNone(row["latency_ms"])
        self.assertLess(self.r1.calls.index(("block", KALI)), self.r1.calls.index(("snapshot", KALI)))
        db = await db_tools_async.get_db()
        async with db.execute("SELECT device, attackers, content FROM router_snapshots") as c:
            self.assertEqual(await c.fetchall(), [("R1", KALI, "logs"), ("R2", KALI, "logs")])

    async def test_repeated_alerts_block_once(self):
        await self.feed(alert(), alert(kind="TCP_NULL_SCAN"))
        await self.feed(alert(dst=C2))
        self.assertEqual(self.r1.calls.count(("block", KALI)), 1)
        self.assertEqual(len(await self.rows()), 1)

    async def test_many_attackers_in_one_session(self):
        await self.feed(alert(), alert(src=HVAC, mac=HVAC_MAC, dst=C2))
        self.assertIn(("block", KALI, HVAC), self.r1.calls)

    async def test_failed_router_is_retried(self):
        self.r2.ok = False
        await self.feed(alert())
        self.assertEqual((await self.rows())[0]["status"], "pending")
        self.assertEqual(self.r1.blocked, [KALI])
        self.r2.ok = True
        await self.q.sync()
        self.assertEqual(self.r2.blocked, [KALI])
        self.assertEqual((await self.rows())[0]["status"], "blocked")

    async def test_restarted_router_gets_the_block_back(self):
        await self.feed(alert())
        self.r1.blocked.clear()
        await self.new().sync()                                  # also after a restart of NTA
        self.assertEqual(self.r1.blocked, [KALI])

    async def test_never_unblocks(self):
        self.r1.blocked = ["192.168.30.77"]                      # added by hand on the router
        await self.feed(alert())
        for _ in range(3):
            await self.q.sync()
        self.assertEqual(self.r1.blocked, ["192.168.30.77", KALI])
        self.assertFalse([c for c in self.r1.calls + self.r2.calls if c[0] == "unblock"])

    async def test_new_address_of_a_quarantined_device(self):
        await self.feed(alert())
        self.inventory.learn("192.168.30.160", KALI_MAC, time.time())
        await self.q.sync()
        self.assertEqual(self.r2.blocked, [KALI, "192.168.30.160"])

    async def test_forged_addresses_cannot_cut_off_the_network(self):
        victims = [f"192.168.30.{n}" for n in range(60, 70)]
        for n, ip in enumerate(victims):
            self.inventory.learn(ip, f"0c:00:00:00:01:{n:02x}", time.time())
        await self.feed(*(alert(src=ip, mac=f"de:ad:00:00:00:{n:02x}", dst=C2) for n, ip in enumerate(victims)))
        self.assertEqual(self.r1.blocked, [])

    async def test_block_points_to_its_alert(self):
        a = alert()
        await AlertManager(warmup_sec=0, log_alerts=False).emit(a)
        await self.feed(a)
        self.inventory.learn("192.168.30.160", KALI_MAC, time.time())
        await self.q.sync()                                      # the new address = the same alert
        await quarantine_db.add(HVAC, None, "MANUAL", "", "manual", "pending")
        db = await db_tools_async.get_db()
        async with db.execute("SELECT id, alert_type FROM ids_alerts") as c:
            (alert_id, kind), = await c.fetchall()
        self.assertEqual(kind, "TCP_PORT_SCAN")
        self.assertEqual([r["alert_id"] for r in await self.rows()], [alert_id, alert_id, None])

    async def test_older_database_gets_the_alert_column(self):
        db = await db_tools_async.get_db()
        await db.execute("ALTER TABLE quarantine DROP COLUMN alert_id")
        await quarantine_db.init()
        await self.feed(alert())
        self.assertEqual((await self.rows())[0]["status"], "blocked")

    async def test_counters_and_leases_are_stored(self):
        self.r1.leases = {KALI: KALI_MAC}
        await self.q.sync()
        db = await db_tools_async.get_db()
        async with db.execute("SELECT device, packets FROM quarantine_counters") as c:
            self.assertEqual(await c.fetchall(), [("R1", 6), ("R2", 6)])
        async with db.execute("SELECT device, ip, mac FROM dhcp_leases") as c:
            self.assertEqual(await c.fetchall(), [("R1", KALI, KALI_MAC)])

    async def test_running_tasks(self):
        await self.q.start()
        self.q.submit(alert())
        for _ in range(100):
            if self.r1.blocked:
                break
            await asyncio.sleep(0.02)
        await self.q.stop()
        self.assertEqual(self.r1.blocked, [KALI])


class TestObserveAndOff(Base):
    mode = "observe"

    async def test_nothing_is_changed_on_the_routers(self):
        await self.feed(alert())
        await self.feed(alert(dst=C2))
        await self.q.sync()
        self.assertEqual({c[0] for c in self.r1.calls + self.r2.calls}, {"snapshot", "read_state"})
        self.assertEqual([r["status"] for r in await self.rows()], ["observed"])

    async def test_off(self):
        q = self.new(mode="off")
        await q.start()
        q.submit(alert())
        self.assertTrue(q.queue.empty())
        self.assertEqual(self.r1.calls, [])

    async def test_wrong_mode_is_refused(self):
        with self.assertRaises(ValueError):
            self.new(mode="blok")


class TestManualCommands(Base):
    async def run_cli(self, coroutine):
        async def on_all(command, *ips):
            return all(r.ok for r in [await getattr(d, command)(*ips) for d in (self.r1, self.r2)])
        with mock.patch.object(cli, "on_all", on_all), redirect_stdout(io.StringIO()):
            return await coroutine

    async def test_unblock_releases_the_whole_device_for_good(self):
        self.inventory.learn("192.168.30.160", KALI_MAC, time.time())
        await self.feed(alert())
        self.assertEqual(len(self.r1.blocked), 2)
        self.assertTrue(await self.run_cli(cli.unblock(KALI)))
        await self.q.sync()
        self.assertEqual((self.r1.blocked, self.r2.blocked), ([], []))
        self.assertEqual({r["status"] for r in await self.rows()}, {"released"})
        await self.feed(alert())                                 # a new attack = a new block
        self.assertIn(KALI, self.r1.blocked)

    async def test_failed_unblock_stays_recorded(self):
        await self.feed(alert())
        self.r2.ok = False
        self.assertFalse(await self.run_cli(cli.unblock(KALI)))
        self.assertEqual((await self.rows())[0]["status"], "blocked")

    async def test_manual_block_is_kept_by_nta(self):
        self.assertTrue(await self.run_cli(cli.block(KALI)))
        self.r1.blocked.clear()
        await self.q.sync()
        self.assertEqual(self.r1.blocked, [KALI])


if __name__ == "__main__":
    unittest.main()
