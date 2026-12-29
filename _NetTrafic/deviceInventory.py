from startup_config import DEVICE_ROLES, KNOWN_DEVICES, TRUSTED_DHCP_SERVERS, TRUSTED_ICMP_SOURCES

BINDING_TIMEOUT_SEC = 300         # an address silent for this long may be taken over by another MAC

# Gateways answer for many hosts, so they are never named as the attacker (or quarantined)
PROTECTED_IPS = frozenset(TRUSTED_ICMP_SOURCES) | frozenset(TRUSTED_DHCP_SERVERS)


def normalize_mac(mac):
    return (mac or "").strip().lower().replace("-", ":")


class DeviceInventory:

    def __init__(self, known=None):
        known = KNOWN_DEVICES if known is None else known
        self.names = {normalize_mac(mac): name for mac, name in known.items()}
        self.enabled = bool(self.names)       # empty list = nothing to compare with
        # A device with a declared role is known as well
        self.known_macs = set(self.names) | {normalize_mac(mac) for mac in DEVICE_ROLES}
        self.owners = {}                      # ip -> (mac, last seen)

    def is_known(self, mac):
        return normalize_mac(mac) in self.known_macs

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

    def attacker_ip(self, mac):
        # IP to put in an alert about `mac`; 0.0.0.0 = not known, never a gateway address
        ips = self.ips_of(mac)
        if not ips or PROTECTED_IPS.intersection(ips):
            return "0.0.0.0"
        return ips[0]

    def prune(self, now):
        self.owners = {ip: b for ip, b in self.owners.items() if now - b[1] <= BINDING_TIMEOUT_SEC}
