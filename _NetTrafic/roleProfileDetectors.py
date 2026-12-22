import ipaddress
import logging

from startup_config import DEVICE_ROLES, ROLE_PROFILE_MODE, ROLE_PROFILES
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

    def __init__(self, netmap, roles=None, profiles=None, mode=None):
        super().__init__(netmap)
        roles = DEVICE_ROLES if roles is None else roles
        profiles = ROLE_PROFILES if profiles is None else profiles
        self.mode = ROLE_PROFILE_MODE if mode is None else mode
        if self.mode not in ("observe", "alert"):
            raise ValueError(f"ROLE_PROFILE_MODE must be 'observe' or 'alert', got {self.mode!r}")

        self.roles = {normalize_mac(mac): role for mac, role in roles.items()}
        unknown = sorted(set(self.roles.values()) - set(profiles))
        if unknown:
            raise ValueError(f"DEVICE_ROLES uses roles missing from ROLE_PROFILES: {', '.join(unknown)}")
        self.profiles = {
            role: [(ipaddress.ip_network(rule["to"], strict=False), frozenset(rule["tcp_ports"])) for rule in rules]
            for role, rules in profiles.items()
        }
        self.reported = {}                    # mac -> (window start, targets reported in that window)
        if self.roles:
            logger.info("Role profiles active in '%s' mode for %d device(s)", self.mode, len(self.roles))

    def _allowed(self, role, dst, port):
        addr = ipaddress.ip_address(dst)
        return any(port in ports and addr in net for net, ports in self.profiles[role])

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
        if not self.roles or pkt.get("protocol") != "TCP":
            return []
        flags = pkt.get("tcp_flags") or ""
        if "S" not in flags or "A" in flags or "F" in flags:
            return []                         # only the first packet of a connection (SYN, also with ECN bits)
        mac = normalize_mac(pkt.get("src_mac"))
        role = self.roles.get(mac)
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
