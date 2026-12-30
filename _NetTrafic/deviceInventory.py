import ipaddress

from startup_config import TRUSTED_DHCP_SERVERS, TRUSTED_ICMP_SOURCES, UNKNOWN_DEVICE_MODE
from _DB.devices import load as load_devices

BINDING_TIMEOUT_SEC = 300         # an address silent for this long may be taken over by another MAC
SENDER_WINDOW_SEC = 10            # how long a MAC counts as a sender using an address

# Gateways answer for many hosts, so they are never named as the attacker (or quarantined)
PROTECTED_IPS = frozenset(TRUSTED_ICMP_SOURCES) | frozenset(TRUSTED_DHCP_SERVERS)


def normalize_mac(mac):
    return (mac or "").strip().lower().replace("-", ":")


class DeviceInventory:

    def __init__(self, devices=None, profiles=None):
        if UNKNOWN_DEVICE_MODE not in ("observe", "alert"):
            raise ValueError(f"UNKNOWN_DEVICE_MODE must be 'observe' or 'alert', got {UNKNOWN_DEVICE_MODE!r}")
        self.owners = {}                      # ip -> (mac, last seen)
        self.senders = {}                     # source ip -> {mac: last packet}, to trace routed packets
        self.set_devices(*(load_devices() if devices is None else (devices, profiles or {})))

    def set_devices(self, devices, profiles):
        # All known devices {mac: (name, role or None)} and role profiles {role: [(network, tcp port)]};
        # also called while NTA is running
        self.profiles = {role: [(ipaddress.ip_network(network), port) for network, port in rules]
                            for role, rules in profiles.items()}
        self.loaded = (devices, profiles)     # to recognise a change
        self.devices = {normalize_mac(mac): entry for mac, entry in devices.items()}
        self.roles = {mac: role for mac, (_, role) in self.devices.items() if role}
        # Empty list = nothing to compare with
        self.enabled = UNKNOWN_DEVICE_MODE == "alert" and bool(self.devices)

    def is_known(self, mac):
        return normalize_mac(mac) in self.devices

    def learn(self, ip, mac, now, confirmed=False):
        # Returns True if `mac` is the owner of `ip` after this observation
        mac = normalize_mac(mac)
        owner, seen = self.owners.get(ip, (None, None))
        if owner not in (None, mac) and not confirmed:
            expired = now - seen > BINDING_TIMEOUT_SEC
            if not expired and not (self.is_known(mac) and not self.is_known(owner)):
                return False
        self.owners[ip] = (mac, now)
        return True

    def owner_of(self, ip):
        return self.owners.get(ip, (None, None))[0]

    def ips_of(self, mac):
        # All current IPs of a MAC, the most recently seen first (input for the quarantine)
        mac = normalize_mac(mac)
        found = [(seen, ip) for ip, (owner, seen) in self.owners.items() if owner == mac]
        return [ip for _, ip in sorted(found, reverse=True)]

    def sent(self, ip, mac, now):
        self.senders.setdefault(ip, {})[normalize_mac(mac)] = now

    def senders_of(self, ip, now):
        # MACs that sent packets with this source IP around `now`, routers (forwarded packets) excluded
        return [mac for mac, seen in self.senders.get(ip, {}).items()
                if abs(now - seen) <= SENDER_WINDOW_SEC and not PROTECTED_IPS.intersection(self.ips_of(mac))]

    def attacker_ip(self, mac):
        # IP to put in an alert about `mac`; 0.0.0.0 = not known, never a gateway address
        ips = self.ips_of(mac)
        if not ips or PROTECTED_IPS.intersection(ips):
            return "0.0.0.0"
        return ips[0]

    def prune(self, now):
        self.owners = {ip: b for ip, b in self.owners.items() if now - b[1] <= BINDING_TIMEOUT_SEC}
        for ip, macs in list(self.senders.items()):
            self.senders[ip] = {mac: seen for mac, seen in macs.items() if now - seen <= BINDING_TIMEOUT_SEC}
            if not self.senders[ip]:
                del self.senders[ip]
