import ipaddress
import logging

from startup_config import ROLE_PROFILE_MODE
from _NetTrafic.iotDetectors import Detector, make_alert

logger = logging.getLogger("NTA.RoleProfile")

REPORT_WINDOW_SEC = 60
MAX_TARGETS_PER_WINDOW = 10       # per device, so that a network scan does not flood the log / database


def normalize_mac(mac):
    return (mac or "").strip().lower().replace("-", ":")


class RoleProfileDetector(Detector):
    """Device with a declared role opening a TCP connection its role profile does not allow.

    The device is recognised by its source MAC. After routing the frame carries the router's MAC,
    so only the copy from the device's own VLAN is evaluated (no duplicates from the mirror)."""
    name = "role_profile"

    def __init__(self, netmap, mode=None):
        super().__init__(netmap)
        self.mode = ROLE_PROFILE_MODE if mode is None else mode
        if self.mode not in ("observe", "alert"):
            raise ValueError(f"ROLE_PROFILE_MODE must be 'observe' or 'alert', got {self.mode!r}")

        self.reported = {}                    # mac -> (window start, targets reported in that window)
        logger.info("Role profiles active in '%s' mode for %d device(s)", self.mode, len(self.net.inventory.roles))

    def _allowed(self, role, dst, port):
        addr = ipaddress.ip_address(dst)
        return any(port == allowed and addr in net for net, allowed in self.net.inventory.profiles[role])

    def _should_report(self, mac, target, now):
        """Limits distinct targets per device and window. A new window starts every REPORT_WINDOW_SEC,
        so a long-lasting scan is reported again and never goes permanently silent."""
        start, targets = self.reported.get(mac, (None, None))
        if start is None or now - start >= REPORT_WINDOW_SEC:
            targets = set()
            self.reported[mac] = (now, targets)
        if target in targets:
            return self.mode == "alert"       # repeats are de-duplicated by AlertManager (cooldown)
        if len(targets) >= MAX_TARGETS_PER_WINDOW:
            return False
        targets.add(target)
        return True

    def process(self, pkt):
        roles = self.net.inventory.roles      # may change while NTA is running
        if not roles or pkt.get("protocol") != "TCP":
            return []
        flags = pkt.get("tcp_flags") or ""
        if "S" not in flags or "A" in flags or "F" in flags:
            return []                         # only the first packet of a connection (SYN, also with ECN bits)
        mac = normalize_mac(pkt.get("src_mac"))
        role = roles.get(mac)
        if role is None:
            return []
        src, dst, port = pkt["src_ip"], pkt["dst_ip"], pkt["dst_port"]
        if self._allowed(role, dst, port):
            return []

        # AlertManager works per target host, the observation log needs the port as well
        target = dst if self.mode == "alert" else (dst, port)
        if not self._should_report(mac, target, pkt["packet_time"]):
            return []
        if self.mode == "observe":
            logger.info("[observe] %s %s (%s) -> %s:%s is outside the role profile", role, src, mac, dst, port)
            return []
        return [make_alert("ROLE_PROFILE_VIOLATION", "high", pkt,
            f"Device {src} ({mac}) declared as '{role}' opened a TCP connection to {dst}:{port}, which its "
            f"role profile does not allow. The device may be compromised or is not what it claims to be.")]

    def prune(self, now):
        super().prune(now)
        self.reported = {m: r for m, r in self.reported.items() if now - r[0] < REPORT_WINDOW_SEC}


ROLE_PROFILE_DETECTORS = [RoleProfileDetector]
