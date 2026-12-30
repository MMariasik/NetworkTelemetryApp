import asyncio
import logging
import multiprocessing
import queue
import time

from _Alerts.AlertManager import AlertManager
from _DB import devices
from _DB.db_tools_async import store_inventory_async
from _NetTrafic.iotDetectors import ALL_DETECTORS as IOT_DETECTORS, NetworkMap
from _NetTrafic.inventoryDetectors import UnknownDeviceDetector, INVENTORY_DETECTORS
from _NetTrafic.roleProfileDetectors import ROLE_PROFILE_DETECTORS
from _NetTrafic.volumetricDetectors import VOLUMETRIC_DETECTORS

logger = logging.getLogger("NTA.PacketAnalyzerManager")


class PacketAnalyzerManager:
    BATCH_SIZE = 500                           # packets taken from the queue per thread hop
    PRUNE_EVERY = 5000                         # packets between cleanups of detector state
    DEVICES_RELOAD_SEC = 5                     # how often known devices and role profiles are read again

    def __init__(self, packetanalyzer_queue: multiprocessing.Queue):
        self.queue = packetanalyzer_queue
        self.running = True
        devices.init()
        self.netmap = NetworkMap()
        self.detectors = [detector(self.netmap) for detector in
                            INVENTORY_DETECTORS + IOT_DETECTORS + VOLUMETRIC_DETECTORS + ROLE_PROFILE_DETECTORS]
        self.inventory_detector = next(d for d in self.detectors if isinstance(d, UnknownDeviceDetector))
        self.alerts = AlertManager()
        self.on_alert = None                   # called with every accepted alert (main.py: the quarantine)
        self.processed = 0
        self.start_loop_task = asyncio.create_task(self.start_loop())
        self.reload_task = asyncio.create_task(self.reload_devices())

    def _get_batch(self):
        """Blocking read of one packet, then non-blocking drain - one thread hop per batch, not per packet"""
        batch = [self.queue.get(True, 1.0)]
        try:
            while len(batch) < self.BATCH_SIZE:
                batch.append(self.queue.get_nowait())
        except queue.Empty:
            pass
        return batch

    async def start_loop(self):
        logger.info("Packet analyzer manager started, waiting for packets...")

        try:
            while self.running:
                self.alerts.check_warmup() 
                try:
                    batch = await asyncio.to_thread(self._get_batch)
                except queue.Empty:
                    continue
                for packet_data in batch:
                    try:
                        await self._process_rules(packet_data)
                    except Exception:
                        logger.exception("Error processing packet: %s", packet_data)

        except asyncio.CancelledError:
            logger.info("The packet analyzer manager loop has been stopped")

    async def reload_devices(self):
        # Takes over changes made with _DB.devices and _DB.roles. If they cannot be read, the previous ones stay
        inventory, failure = self.netmap.inventory, None
        while True:
            await asyncio.sleep(self.DEVICES_RELOAD_SEC)
            try:
                current = await asyncio.to_thread(devices.load)
                changed = current != inventory.loaded
                if changed:
                    inventory.set_devices(*current)
            except Exception as e:
                if str(e) != failure:
                    failure = str(e)
                    logger.error("Cannot read known devices and roles, the previous ones stay in use: %s", e)
                continue
            failure = None
            if changed:
                logger.info("Known devices or roles changed: %d device(s), %d with a role, %d role(s)",
                            len(inventory.devices), len(inventory.roles), len(inventory.profiles))

    async def _raise(self, alert):
        if await self.alerts.emit(alert) and self.on_alert is not None:
            self.on_alert(alert)

    async def process_scan(self, hosts):
        # Result of the NTA's own ARP scan: finds devices whose traffic never reached the mirror port
        now = time.time()
        for host in hosts:
            for alert in self.inventory_detector.observe(host["ip"], host["mac"], now):
                await self._raise(alert)

        inventory = self.netmap.inventory
        devices = []
        for host in hosts:
            mac = inventory.owner_of(host["ip"]) or host["mac"]      # not a spoofed answer to the scan
            devices.append((host["ip"], mac, int(inventory.is_known(mac)) if inventory.enabled else None))
        await store_inventory_async(devices)

    def stop(self):
        self.running = False
        self.start_loop_task.cancel()
        self.reload_task.cancel()

    async def _process_rules(self, pkt: dict):
        # Every packet goes through every detector (inventoryDetectors.py first, then iotDetectors.py
        # + volumetricDetectors.py + roleProfileDetectors.py).
        for detector in self.detectors:
            for alert in detector.process(pkt):
                await self._raise(alert)

        self.processed += 1
        if self.processed % self.PRUNE_EVERY == 0:
            now = pkt.get("packet_time") or time.time()
            for detector in self.detectors:
                detector.prune(now)
            self.alerts.prune(now)
