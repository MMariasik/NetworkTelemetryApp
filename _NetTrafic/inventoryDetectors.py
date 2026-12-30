import logging

from startup_config import TRUSTED_DHCP_SERVERS
from _NetTrafic.deviceInventory import normalize_mac
from _NetTrafic.iotDetectors import Detector, make_alert

logger = logging.getLogger("NTA.Inventory")

REPORT_WINDOW_SEC = 60
MAX_REPORTS_PER_WINDOW = 10       # so that an ARP flood with random MACs does not flood the log / database
FORGET_AFTER_SEC = 3600           # a device absent for this long is reported again when it returns


class UnknownDeviceDetector(Detector):
    name = "unknown_device"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.inventory = netmap.inventory
        self.reported = {}                    # (mac, ip) -> last seen
        self.window_start, self.window_count = None, 0
        if not self.inventory.enabled:
            logger.warning("Unknown devices raise no alerts, they are only logged (UNKNOWN_DEVICE_MODE is "
                            "'observe' or the list of known devices is empty)")

    def process(self, pkt):
        now = pkt["packet_time"]
        if pkt.get("src_mac") and self.net.is_iot(pkt.get("src_ip")):
            self.inventory.sent(pkt["src_ip"], pkt["src_mac"], now)
        if pkt.get("protocol") == "ARP":
            return self.observe(pkt.get("arp_psrc"), pkt.get("arp_hwsrc"), now)
        if pkt.get("dhcp_type") == "ack":
            server = pkt.get("dhcp_server_id") or pkt.get("src_ip")
            if server in TRUSTED_DHCP_SERVERS:
                return self.observe(pkt.get("dhcp_your_ip"), pkt.get("dhcp_client_mac"), now, confirmed=True)
        return []

    def observe(self, ip, mac, now, confirmed=False):
        mac = normalize_mac(mac)
        if not mac or not self.net.is_internal(ip) or mac in self.net.ids_macs:
            return []
        owns_ip = self.inventory.learn(ip, mac, now, confirmed)
        if self.inventory.is_known(mac):
            return []

        # A contested address belongs to somebody else, so it must not be named as this device's IP
        own_ip = ip if owns_ip else self.inventory.attacker_ip(mac)
        if own_ip == "0.0.0.0" and any(m == mac for m, _ in self.reported):
            return []                         # already reported, nothing new to say
        key = (mac, own_ip)
        if key in self.reported:
            self.reported[key] = now
            return []
        if self.window_start is None or now - self.window_start >= REPORT_WINDOW_SEC:
            self.window_start, self.window_count = now, 0
        if self.window_count >= MAX_REPORTS_PER_WINDOW:
            return []                         # not marked as reported, so it is retried later
        self.window_count += 1
        self.reported[key] = now

        if not self.inventory.enabled:
            logger.info("Unknown device %s (%s). To add it: sudo ./NTA/bin/python3 -m _DB.devices add %s \"name\"",
                        mac, own_ip, mac)
            return []
        claim = "" if owns_ip else f" It uses {ip}, which belongs to {self.inventory.owner_of(ip)}."
        alert = make_alert("UNKNOWN_DEVICE", "high", {"src_mac": mac, "packet_time": now},
            f"Unknown device in the network: {own_ip} ({mac}) is not on the list of known devices. "
            f"It may be an unauthorised (shadow) device.{claim}",
            target="0.0.0.0" if owns_ip else ip, attacker_ip=own_ip)
        # Sent once, and it does not depend on trained baselines - the warm-up must not swallow it
        alert["ignore_warmup"] = True
        return [alert]

    def prune(self, now):
        super().prune(now)
        self.inventory.prune(now)
        self.reported = {k: t for k, t in self.reported.items() if now - t < FORGET_AFTER_SEC}


INVENTORY_DETECTORS = [UnknownDeviceDetector]
