# Automatic quarantine: an alert about an IoT device -> its IP goes on the block list of all routers.
#
# Rules: only IoT addresses, never a gateway, a DHCP server or the NTA itself, and NTA never removes
# a block. Packet analysis never waits for SSH: submit() only puts the alert in a queue.
import asyncio
import contextlib
import logging
import time

from startup_config import (QUARANTINE_DEVICES, QUARANTINE_IGNORED_ALERTS, QUARANTINE_LEVELS, QUARANTINE_MODE,
                            QUARANTINE_NEVER, QUARANTINE_SYNC_SEC)
from _DB import quarantine_db
from _NetTrafic.deviceInventory import PROTECTED_IPS, normalize_mac
from _Response.ssh_driver import SSHDriver, own_ips, validate_target

logger = logging.getLogger("NTA.quarantine")

MODES = ("off", "observe", "block")
QUEUE_SIZE = 1000
REPLY_WINDOW_SEC = 60             # the victim's answers to an attack may look like an attack as well
OBSERVED_AGAIN_SEC = 600          # "observe": the same address is written down once per 10 minutes


class Quarantine:
    def __init__(self, inventory, drivers=None, mode=QUARANTINE_MODE, never=None):
        if mode not in MODES:
            raise ValueError(f"QUARANTINE_MODE must be one of {MODES}, not '{mode}'")
        self.mode = mode
        self.inventory = inventory
        self.drivers = [SSHDriver(d) for d in QUARANTINE_DEVICES] if drivers is None else drivers
        never = QUARANTINE_NEVER if never is None else never
        self.never_macs = {normalize_mac(entry) for entry in never if "." not in entry}
        self.protected = {entry for entry in never if "." in entry}
        self.queue = asyncio.Queue(QUEUE_SIZE)
        self.leases = {}                  # ip -> mac, from the DHCP servers on the routers
        self.recent = {}                  # (attacker, target) -> time, to recognise answers
        self.observed = {}                # ip -> time
        self.warned = set()
        self.in_progress = set()          # addresses being blocked right now, sync() leaves them alone
        self.counters = {}                # device -> last stored counters
        self.tasks = []

    # --- start / stop ---------------------------------------------------------------------
    async def start(self):
        if self.mode == "off":
            logger.warning("Quarantine is off")
            return
        self.protected |= own_ips()
        await quarantine_db.init()
        logger.info("Quarantine mode: %s, devices: %s", self.mode, ", ".join(d.name for d in self.drivers) or "none")
        self.tasks = [asyncio.create_task(self._forever(self._handle_alerts, 0)),
                      asyncio.create_task(self._forever(self.sync, QUARANTINE_SYNC_SEC))]

    async def stop(self):
        for task in self.tasks:
            task.cancel()
        for task in self.tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self.tasks = []

    async def _forever(self, work, pause):
        while True:
            try:
                await work()
            except Exception:
                logger.exception("Quarantine error")
                await asyncio.sleep(1)
            await asyncio.sleep(pause)

    def submit(self, alert):
        """Called for every accepted alert, returns at once"""
        if self.mode == "off":
            return
        try:
            self.queue.put_nowait((alert, time.time()))
        except asyncio.QueueFull:
            logger.error("Quarantine queue is full, alert %s skipped", alert["type"])

    # --- decision -------------------------------------------------------------------------
    def _allowed(self, ip):
        try:
            return validate_target(ip, self.protected) == ip
        except ValueError:
            return False

    def _ips_of(self, mac):
        """Addresses the MAC uses now (ARP / DHCP traffic); if none was seen, its DHCP leases"""
        return self.inventory.ips_of(mac) or [ip for ip, owner in self.leases.items() if owner == mac]

    def targets(self, alert, now):
        """([ip], mac, identity) to block, [] = nobody. Only a device recognised by its MAC is blocked
        (identity "mac"), because the source IP is easy to forge. If the frame does not show the MAC of the
        attacker (a copy of the packet from behind the router), the MAC is taken from the original packets.
        No single MAC = not certain who attacks, so nobody is blocked."""
        kind, src, dst = alert["type"], alert.get("src_ip"), alert.get("ip")
        self.recent = {k: t for k, t in self.recent.items() if now - t < REPLY_WINDOW_SEC}
        is_reply = (dst, src) in self.recent and src != dst
        if not is_reply:
            self.recent[(src, dst)] = now
        if (is_reply or alert.get("threatLevel") not in QUARANTINE_LEVELS or kind in QUARANTINE_IGNORED_ALERTS):
            return [], None, None

        mac = normalize_mac(alert.get("src_mac"))
        used = self._ips_of(mac) if mac else []
        routed = any(ip in PROTECTED_IPS for ip in used) and not any(self._allowed(ip) for ip in used)
        if mac not in self.never_macs and (routed or not used) and self._allowed(src):
            senders = self.inventory.senders_of(src, alert.get("packet_time") or now)
            mac = senders[0] if len(senders) == 1 else None
            used = self._ips_of(mac) if mac else []
            if not used:
                logger.warning("%s NOT blocked because of %s: it is not certain which device sent the packets (%s)",
                               src, kind, ", ".join(senders) or "no original packet seen")
        if mac in self.never_macs:
            return [], mac, None
        return [ip for ip in used if self._allowed(ip)], mac, "mac" if used else None    # [] = not an IoT device

    async def _handle_alerts(self):
        batch = [await self.queue.get()]
        while not self.queue.empty():
            batch.append(self.queue.get_nowait())       # many attackers = still one SSH session
        since, blocked = {}, {row["ip"] for row in await quarantine_db.active()}
        for alert, received in batch:
            ips, mac, identity = self.targets(alert, received)
            for ip in ips:
                if ip in blocked or ip in since or not self._may_block(ip, received):
                    continue
                status = "pending" if self.mode == "block" else "observed"
                if await quarantine_db.add(ip, mac, alert["type"], alert["message"], identity, status,
                                           alert.get("id")):
                    since[ip] = self._attack_time(alert, received)
                    logger.critical("%s %s (%s) because of %s", "Blocking" if self.mode == "block" else
                                    "Observe mode, would block", ip, mac or "MAC unknown", alert["type"])
        if not since:
            return
        if self.mode == "block":
            self.in_progress = set(since)
            try:
                await self._block(list(since), since)
            finally:
                self.in_progress = set()
        await self._snapshot(list(since))

    def _may_block(self, ip, now):
        if self.mode == "observe":
            if now - self.observed.get(ip, 0) < OBSERVED_AGAIN_SEC:
                return False
            self.observed[ip] = now
        return True

    @staticmethod
    def _attack_time(alert, received):
        seen = alert.get("packet_time") or received
        return seen if 0 <= received - seen < 3600 else received

    # --- devices --------------------------------------------------------------------------
    async def _on_all(self, command, *args):
        return await asyncio.gather(*(getattr(d, command)(*args) for d in self.drivers))

    async def _block(self, ips, since=None):
        # A human may have released an address a moment ago
        wanted = {row["ip"] for row in await quarantine_db.active()}
        ips = [ip for ip in ips if ip in wanted]
        if not ips:
            return
        results = await self._on_all("block", *ips)
        if results and all(r.ok for r in results):
            now = time.time()
            latency = {ip: round((now - t) * 1000) for ip, t in (since or {}).items()}
            await quarantine_db.set_blocked(ips, latency)
            logger.critical("Quarantined on all devices: %s", ", ".join(ips))
        else:
            logger.error("Not blocked on all devices: %s. Next attempt within %d s",
                         ", ".join(ips), QUARANTINE_SYNC_SEC)

    async def _snapshot(self, ips):
        for result in await self._on_all("snapshot", *ips):
            if result.ok and result.data.get("text"):
                await quarantine_db.store_snapshot(result.device, ips, result.data["text"])

    async def sync(self):
        """Read the state of the devices and add blocks that are missing there. Never removes any."""
        # Blocks made while the lists are being read must not look like missing ones
        older = {row["ip"] for row in await quarantine_db.active()} - self.in_progress
        states = [r for r in await self._on_all("read_state") if r.ok]
        for state in states:
            self.leases.update(state.data["leases"])
            counters = state.data["counters"]
            changed = counters if counters != self.counters.get(state.device) else {}
            self.counters[state.device] = counters
            await quarantine_db.store_state(state.device, changed, state.data["leases"])
        rows = await quarantine_db.active()
        self._report_differences(states, rows)
        if self.mode != "block":
            return

        # A quarantined device that changed its IP stays quarantined
        known = {row["ip"] for row in rows}
        for row in rows:
            for ip in self._ips_of(row["mac"]) if row["mac"] and row["identity"] != "disputed" else ():
                if ip not in known and self._allowed(ip) and await quarantine_db.add(
                        ip, row["mac"], row["alert_type"], f"New address of the quarantined {row['ip']}", "mac", "pending",
                        row["alert_id"]):
                    logger.critical("Quarantined device %s changed its address to %s", row["mac"], ip)
                    known.add(ip)
                    older.add(ip)

        missing = [row["ip"] for row in await quarantine_db.active() if row["ip"] in older and (
                   row["status"] == "pending" or any(row["ip"] not in s.data["blocked"] for s in states))]
        # NEVER lists or networks may have changed in the config since the block was made
        missing = [ip for ip in missing if self._allowed(ip)]
        if missing:
            await self._block(missing)

    def _report_differences(self, states, rows):
        recorded = {row["ip"]: row["mac"] for row in rows}
        messages = {f"{ip} is blocked on {s.device}, but not by NTA" for s in states
                    for ip in s.data["blocked"] if ip not in recorded}
        for ip, mac in recorded.items():
            owner = self.inventory.owner_of(ip) or self.leases.get(ip)
            if mac and owner and owner != mac:
                messages.add(f"Blocked {ip} belonged to {mac}, now it is used by {owner}. "
                             f"Consider: python3 -m _Response unblock {ip}")
        for message in messages - self.warned:
            logger.warning(message)
        self.warned = messages
