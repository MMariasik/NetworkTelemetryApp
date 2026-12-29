import ipaddress
import statistics
from collections import Counter, defaultdict, deque

from startup_config import (IDS_THRESHOLDS, IOT_NETWORKS, MGMT_NETWORKS, VLAN_NETWORKS,
                            TRUSTED_DHCP_SERVERS, TRUSTED_ICMP_SOURCES, LATERAL_PORTS, BEACON_ALLOWLIST,
                            SCANNER_IPS, SCANNER_MACS, SCANNER_IDENTITIES,
                            AUTODETECT_OWN_MACS, SPAN_INTERFACE)
from _NetTrafic.deviceInventory import DeviceInventory
from _NetTrafic.MySnifferClass import shannon_entropy

T = IDS_THRESHOLDS
_TRUSTED_ICMP = set(TRUSTED_ICMP_SOURCES)   # bramy HSRP: nie alarmuj ICMP_FLOOD na nie


# ============================================================================
#  HELPERS
# ============================================================================

def make_alert(alert_type, level, pkt, message, target=None, attacker_ip=None):
    """Builds a uniform alert. threatLevel: low / medium / high / critical"""
    return {
        "type": alert_type,
        "threatLevel": level,
        "src_ip": attacker_ip if attacker_ip is not None else pkt.get("src_ip"),
        "src_mac": pkt.get("src_mac"),
        "ip": target if target is not None else (pkt.get("dst_ip") or "0.0.0.0"),
        "message": message,
        "packet_time": pkt.get("packet_time"),
    }


class NetworkMap:
    """Answers 'where is this address' questions (IoT VLAN, MGMT, internal, external)"""
    def __init__(self):
        self.internal = [ipaddress.ip_network(n) for n in VLAN_NETWORKS.values()]
        self.iot = [ipaddress.ip_network(n) for n in IOT_NETWORKS]
        self.mgmt = [ipaddress.ip_network(n) for n in MGMT_NETWORKS]
        self._cache = {}
        self.inventory = DeviceInventory()    # MAC -> IP, filled by UnknownDeviceDetector
        self.scanner_ips = set(SCANNER_IPS)
        self.scanner_macs = {m.lower() for m in SCANNER_MACS}
        # Tight identities: full (ip, mac) pairs of the NTA and pinned admin scanners
        self.identities = {(ip, m.lower()) for ip, m in SCANNER_IDENTITIES}
        if AUTODETECT_OWN_MACS:
            self.identities |= self._own_identities()
        self.ids_ips = {ip for ip, _ in self.identities}
        self.ids_macs = {m for _, m in self.identities}

    @staticmethod
    def _own_identities():
        """The NTA's own per-interface (IP, MAC) pairs - its discovery is legitimate, not an attack"""
        ids = set()
        try:
            from scapy.all import get_if_hwaddr, get_if_addr
            for iface in list(VLAN_NETWORKS) + [SPAN_INTERFACE]:
                try:
                    ip, mac = get_if_addr(iface), get_if_hwaddr(iface).lower()
                    if ip and ip != "0.0.0.0":
                        ids.add((ip, mac))
                except Exception:
                    pass
        except Exception:
            pass
        return ids

    def is_scanner(self, ip=None, mac=None):
        """True only for an exact allowed (ip, mac) pair - a partial clone is not trusted.
        The looser scanner_ips / scanner_macs remain as an explicit opt-in fallback."""
        m = mac.lower() if mac else None
        if ip is not None and m is not None and (ip, m) in self.identities:
            return True
        if ip is not None and ip in self.scanner_ips:
            return True
        if m is not None and m in self.scanner_macs:
            return True
        return False

    def _addr(self, ip):
        if ip in self._cache:
            return self._cache[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            addr = None
        if len(self._cache) > 50000:
            self._cache.clear()
        self._cache[ip] = addr
        return addr

    def _in(self, ip, nets):
        addr = self._addr(ip)
        return addr is not None and any(addr in n for n in nets)

    def is_internal(self, ip):
        return self._in(ip, self.internal)

    def is_iot(self, ip):
        return self._in(ip, self.iot)

    def is_mgmt(self, ip):
        return self._in(ip, self.mgmt)

    def vlan_of(self, ip):
        addr = self._addr(ip)
        if addr is None:
            return None
        for n in self.internal:
            if addr in n:
                return n
        return None


class WindowedUnique:
    """Per key: values seen in the last `window` seconds and how many distinct ones"""
    def __init__(self, window):
        self.window = window
        self.events = defaultdict(deque)      # key -> deque[(t, value)]
        self.counts = defaultdict(Counter)    # key -> Counter(value)

    def add(self, key, value, now):
        ev, cnt = self.events[key], self.counts[key]
        ev.append((now, value))
        cnt[value] += 1
        while ev and ev[0][0] < now - self.window:
            _, old = ev.popleft()
            cnt[old] -= 1
            if cnt[old] <= 0:
                del cnt[old]
        return len(cnt), len(ev)              # (unique values, all events)

    def prune(self, now):
        for key in [k for k, ev in self.events.items() if not ev or ev[-1][0] < now - self.window]:
            del self.events[key]
            del self.counts[key]


class WindowedSum:
    """Per key: sum of values in the last `window` seconds"""
    def __init__(self, window):
        self.window = window
        self.events = defaultdict(deque)
        self.sums = defaultdict(float)

    def add(self, key, value, now):
        ev = self.events[key]
        ev.append((now, value))
        self.sums[key] += value
        while ev and ev[0][0] < now - self.window:
            self.sums[key] -= ev.popleft()[1]
        return self.sums[key]

    def prune(self, now):
        for key in [k for k, ev in self.events.items() if not ev or ev[-1][0] < now - self.window]:
            del self.events[key]
            del self.sums[key]


def split_domain(qname):
    """'abc123.tunnel.example.lab' -> ('abc123.tunnel', 'example.lab')"""
    labels = qname.split(".")
    if len(labels) <= 2:
        return "", qname
    return ".".join(labels[:-2]), ".".join(labels[-2:])


def ip_to_int(ip):
    try:
        return int(ipaddress.ip_address(ip))
    except (ValueError, TypeError):
        return None


# ============================================================================
#  DETECTORS
# ============================================================================

class Detector:
    name = "base"

    def __init__(self, netmap: NetworkMap):
        self.net = netmap

    def process(self, pkt):
        return []

    def prune(self, now):
        for value in self.__dict__.values():
            if isinstance(value, (WindowedUnique, WindowedSum)):
                value.prune(now)


class TcpFlagDetector(Detector):
    """Stealth scans built from impossible TCP flag combinations (nmap -sX / -sN / -sF)"""
    name = "tcp_flags"

    def process(self, pkt):
        if pkt.get("protocol") != "TCP":
            return []
        flags = pkt.get("tcp_flags", "")
        where = f"{pkt['dst_ip']}:{pkt['dst_port']} from {pkt['src_ip']}:{pkt['src_port']}"
        if "F" in flags and "P" in flags and "U" in flags:
            return [make_alert("TCP_XMAS_SCAN", "high", pkt,
                f"XMAS scan detected targeting {where}. TCP packet has FIN, PSH and URG flags set "
                f"simultaneously, which is commonly used for stealth port scanning.")]
        if not flags or flags == "0":
            return [make_alert("TCP_NULL_SCAN", "high", pkt,
                f"NULL scan detected targeting {where}. TCP packet was sent with no flags set, "
                f"which is used for stealth port scanning and firewall rule reconnaissance.")]
        if "S" in flags and "F" in flags:
            return [make_alert("TCP_SYN_FIN_ANOMALY", "high", pkt,
                f"SYN-FIN anomaly detected targeting {where}. SYN and FIN together are invalid in "
                f"normal communication and indicate scanning or packet manipulation.")]
        if flags == "F":
            return [make_alert("TCP_FIN_SCAN", "high", pkt,
                f"FIN scan detected targeting {where}. A lone FIN without an established "
                f"session is used for stealth port scanning.")]
        return []


class MiraiScanDetector(Detector):
    """Original Mirai scanner sets the TCP sequence number equal to the destination IP"""
    name = "mirai_scan"

    def process(self, pkt):
        if pkt.get("protocol") != "TCP" or pkt.get("tcp_flags") != "S":
            return []
        if pkt.get("tcp_seq") is not None and pkt["tcp_seq"] == ip_to_int(pkt.get("dst_ip")):
            return [make_alert("MIRAI_SCAN_FINGERPRINT", "critical", pkt,
                f"Mirai-style stateless scan from {pkt['src_ip']} to {pkt['dst_ip']}:{pkt['dst_port']}. "
                f"TCP sequence number equals the destination IP address - a fingerprint of the "
                f"Mirai botnet scanner. The source is very likely an infected device.")]
        return []


class PortScanDetector(Detector):
    """Vertical scan (many ports on one host) and horizontal scan (one port on many hosts)"""
    name = "port_scan"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.ports = WindowedUnique(T["scan_window"])   # (src, dst) -> dst ports
        self.hosts = WindowedUnique(T["scan_window"])   # (src, port) -> dst hosts

    def process(self, pkt):
        proto = pkt.get("protocol")
        is_probe = (proto == "TCP" and pkt.get("tcp_flags") == "S") or proto == "UDP"
        if not is_probe or pkt.get("dst_port") is None or pkt.get("dns_qname"):
            return []
        src, dst, port, now = pkt["src_ip"], pkt["dst_ip"], pkt["dst_port"], pkt["packet_time"]
        if self.net.is_scanner(ip=src, mac=pkt.get("src_mac")):
            return []                    # the NTA's own / admin discovery - not an attack
        alerts = []
        unique_ports, _ = self.ports.add((src, dst, proto), port, now)
        if unique_ports == T["scan_unique_ports"]:
            alerts.append(make_alert(f"{proto}_PORT_SCAN", "high", pkt,
                f"{proto} port scan: {src} probed {unique_ports} different ports on {dst} "
                f"within {T['scan_window']}s."))
        unique_hosts, _ = self.hosts.add((src, port, proto), dst, now)
        if unique_hosts == T["scan_unique_hosts"]:
            alerts.append(make_alert(f"{proto}_HOST_SWEEP", "high", pkt,
                f"{proto} sweep: {src} probed port {port} on {unique_hosts} different hosts "
                f"within {T['scan_window']}s (worm-like propagation / service discovery).",
                target="0.0.0.0"))
        return alerts


class BruteForceDetector(Detector):
    """Repeated connection attempts to admin services (Telnet/SSH/FTP/SMB).
    Traffic from internal VLANs is analysed too (compromised IoT device), only with a higher threshold."""
    name = "bruteforce"
    TELNET_PORTS = {23, 2323}

    def __init__(self, netmap):
        super().__init__(netmap)
        self.ports = set(T["bruteforce_ports"])
        self.attempts = WindowedUnique(T["bruteforce_window"])
        self.logins = WindowedUnique(T["bruteforce_window"])   # telnet: cleartext login attempts

    def _limit(self, src):
        local = self.net.is_internal(src)
        limit = T["bruteforce_local"] if local else T["bruteforce_external"]
        if self.net.is_mgmt(src):
            limit *= 3                         # admins legitimately open many sessions
        return limit, local

    def process(self, pkt):
        if pkt.get("protocol") != "TCP":
            return []
        src, dst, port, now = pkt.get("src_ip"), pkt.get("dst_ip"), pkt.get("dst_port"), pkt.get("packet_time")

        # Telnet (cleartext): one attempt can reuse a single connection, so SYN-counting
        # under-reports it. Count the client's actual credential submissions instead.
        if port in self.TELNET_PORTS and pkt.get("payload_head"):
            limit, local = self._limit(src)
            _, submissions = self.logins.add((src, dst, port), pkt.get("src_port"), now)
            if submissions == limit:
                origin = "internal host (possibly compromised IoT device)" if local else "external host"
                return [make_alert("TELNET_BRUTE_FORCE", "high", pkt,
                    f"Telnet brute force suspected: {submissions} login attempts from {origin} "
                    f"{src} to {dst}:{port} within {T['bruteforce_window']}s.")]
            return []

        # SSH / FTP / SMB: connection-based (payload encrypted/binary - attempts not visible)
        if pkt.get("tcp_flags") != "S" or port not in self.ports or port in self.TELNET_PORTS:
            return []
        _, attempts = self.attempts.add((src, dst, port), pkt.get("src_port"), now)
        limit, local = self._limit(src)
        if attempts == limit:
            service = {21: "FTP", 22: "SSH", 445: "SMB"}.get(port, str(port))
            origin = "internal host (possibly compromised IoT device)" if local else "external host"
            return [make_alert(f"{service.upper()}_BRUTE_FORCE", "high", pkt,
                f"{service} brute force suspected: {attempts} connection attempts from {origin} "
                f"{src} to {dst}:{port} within {T['bruteforce_window']}s.")]
        return []


class LateralMovementDetector(Detector):
    """IoT device opening admin/remote services in another VLAN (East-West movement)"""
    name = "lateral"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.ports = set(LATERAL_PORTS)

    def process(self, pkt):
        if pkt.get("protocol") != "TCP" or pkt.get("tcp_flags") != "S" or pkt.get("dst_port") not in self.ports:
            return []
        src, dst = pkt["src_ip"], pkt["dst_ip"]
        if self.net.is_iot(src) and self.net.is_internal(dst) and self.net.vlan_of(src) != self.net.vlan_of(dst):
            return [make_alert("IOT_LATERAL_MOVEMENT", "critical", pkt,
                f"East-West movement: IoT device {src} tries to open {dst}:{pkt['dst_port']} in "
                f"another VLAN. IoT devices should never use admin services across VLANs.")]
        return []


class ArpDetector(Detector):
    """ARP spoofing (IP changes MAC) and ARP sweep (one host asking for many IPs)"""
    name = "arp"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.arp_cache = defaultdict(lambda: deque(maxlen=2))
        self.sweep = WindowedUnique(T["scan_window"])

    def process(self, pkt):
        if pkt.get("protocol") != "ARP":
            return []
        op, psrc, hwsrc = pkt.get("arp_op"), pkt.get("arp_psrc"), pkt.get("arp_hwsrc")
        alerts = []
        if op == 2:   # ARP Reply
            history = self.arp_cache[psrc]
            # The real owner answering again after a spoofed reply is not an attacker
            is_owner = self.net.inventory.owner_of(psrc) == (hwsrc or "").lower()
            if history and history[-1] != hwsrc and not is_owner:
                attacker_ip = self.net.inventory.attacker_ip(pkt.get("src_mac"))
                alerts.append(make_alert("ARP_SPOOFING_DETECTED", "critical", pkt,
                    f"ARP spoofing detected for IP {psrc}. MAC address changed from {history[-1]} "
                    f"to {hwsrc}, indicating a man-in-the-middle attempt.",
                    target=psrc, attacker_ip=attacker_ip))
            history.append(hwsrc)
        elif op == 1:  # ARP Request
            if self.net.is_scanner(ip=psrc, mac=hwsrc):
                return alerts            # the NTA's own / admin discovery - not an attack
            unique, _ = self.sweep.add(hwsrc, pkt.get("arp_pdst"), pkt["packet_time"])
            if unique == T["arp_sweep_unique_targets"]:
                alerts.append(make_alert("ARP_SWEEP", "medium", pkt,
                    f"ARP sweep: {hwsrc} ({psrc}) asked for {unique} different IP addresses within "
                    f"{T['scan_window']}s (host discovery in the local segment).",
                    target="0.0.0.0", attacker_ip=psrc))
        return alerts


class MacFloodDetector(Detector):
    """CAM table overflow: burst of never-seen source MAC addresses"""
    name = "mac_flood"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.known = {}
        self.new_macs = deque()
        self.alerted_until = 0

    def process(self, pkt):
        mac, now = pkt.get("src_mac"), pkt["packet_time"]
        if not mac:
            return []
        if mac in self.known:
            self.known[mac] = now
            return []
        self.known[mac] = now
        self.new_macs.append(now)
        while self.new_macs and self.new_macs[0] < now - T["mac_flood_window"]:
            self.new_macs.popleft()
        if len(self.new_macs) >= T["mac_flood_new_macs"] and now > self.alerted_until:
            self.alerted_until = now + T["mac_flood_window"]
            return [make_alert("MAC_FLOOD_CAM_OVERFLOW", "critical", pkt,
                f"MAC flooding: {len(self.new_macs)} previously unseen source MAC addresses within "
                f"{T['mac_flood_window']}s. The switch CAM table may overflow and start flooding traffic.",
                target="0.0.0.0", attacker_ip="0.0.0.0")]
        return []

    def prune(self, now):
        cutoff = now - 3600
        if len(self.known) > 100000:
            self.known = {m: t for m, t in self.known.items() if t > cutoff}


class DhcpDetector(Detector):
    """DHCP starvation (many DISCOVERs from random MACs) and rogue DHCP server"""
    name = "dhcp"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.trusted = set(TRUSTED_DHCP_SERVERS)
        self.discovers = WindowedUnique(T["dhcp_window"])

    def process(self, pkt):
        msg = pkt.get("dhcp_type")
        if not msg:
            return []
        alerts = []
        if msg == "discover":
            unique, _ = self.discovers.add("all", pkt.get("dhcp_client_mac"), pkt["packet_time"])
            if unique == T["dhcp_starvation_discovers"]:
                alerts.append(make_alert("DHCP_STARVATION", "critical", pkt,
                    f"DHCP starvation: {unique} DISCOVER messages with different client MAC addresses "
                    f"within {T['dhcp_window']}s. The address pool is being exhausted.",
                    target="0.0.0.0", attacker_ip=self.net.inventory.attacker_ip(pkt.get("src_mac"))))
        elif msg in ("offer", "ack"):
            server = pkt.get("dhcp_server_id") or pkt.get("src_ip")
            if not self.trusted:
                self.trusted.add(server)       # learn the first legitimate server
            elif server not in self.trusted:
                alerts.append(make_alert("ROGUE_DHCP_SERVER", "critical", pkt,
                    f"Rogue DHCP server: {server} ({pkt.get('src_mac')}) sent DHCP {msg.upper()}. "
                    f"Trusted servers: {', '.join(sorted(self.trusted))}.",
                    target=pkt.get("dst_ip"), attacker_ip=server))
        return alerts


class FloodDetector(Detector):
    """Per-source floods - attributes the DoS to a concrete attacker.
    Spoofed (--rand-source) floods are attributed by source MAC instead."""
    name = "flood"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.by_ip = WindowedUnique(T["flood_window"])
        self.by_mac = WindowedUnique(T["flood_window"])
        self.ttl = WindowedUnique(T["flood_window"])
        self.http = WindowedUnique(T["flood_window"])

    @staticmethod
    def _kind(pkt):
        proto = pkt.get("protocol")
        if proto == "TCP" and pkt.get("tcp_flags") == "S":
            return "SYN"
        if proto in ("UDP", "ICMP", "GRE", "IPIP"):
            return proto
        return None

    def process(self, pkt):
        now, src, dst = pkt["packet_time"], pkt.get("src_ip"), pkt.get("dst_ip")
        alerts = []
        kind = self._kind(pkt)
        if kind and not pkt.get("dns_qname"):
            _, count = self.by_ip.add((src, dst, kind), 1, now)
            if count == T["flood_pkts_per_src"] and not (kind == "ICMP" and src in _TRUSTED_ICMP):
                alerts.append(make_alert(f"{kind}_FLOOD_FROM_SOURCE", "high", pkt,
                    f"{kind} flood: {count} packets from {src} to {dst} within {T['flood_window']}s."))
            # Spoofed sources: many IPs behind one MAC in the local segment
            n_ips, count_mac = self.by_mac.add((pkt.get("src_mac"), dst, kind), src, now)
            if count_mac == T["flood_pkts_per_src"] and n_ips > 50:
                alerts.append(make_alert(f"{kind}_FLOOD_SPOOFED", "critical", pkt,
                    f"Spoofed {kind} flood: {count_mac} packets with {n_ips} different source IPs sent by "
                    f"one MAC {pkt.get('src_mac')} to {dst} within {T['flood_window']}s.",
                    attacker_ip=self.net.inventory.attacker_ip(pkt.get("src_mac"))))
        # Control-plane flood: packets that expire on the first router
        if pkt.get("ip_ttl") is not None and pkt["ip_ttl"] <= 1:
            _, count = self.ttl.add(src, 1, now)
            if count == T["ttl_expiry_pkts"]:
                alerts.append(make_alert("TTL_EXPIRY_FLOOD", "high", pkt,
                    f"TTL expiry flood: {count} packets with TTL<=1 from {src} within "
                    f"{T['flood_window']}s. Each one forces the router CPU to generate ICMP Time Exceeded."))
        # L7 HTTP request flood
        head = pkt.get("payload_head") or b""
        if pkt.get("protocol") == "TCP" and head[:4] in (b"GET ", b"POST", b"HEAD"):
            _, count = self.http.add((src, dst), 1, now)
            if count == T["http_flood_requests"]:
                alerts.append(make_alert("HTTP_FLOOD", "high", pkt,
                    f"HTTP flood: {count} HTTP requests from {src} to {dst}:{pkt['dst_port']} "
                    f"within {T['flood_window']}s."))
        return alerts


class FragmentDetector(Detector):
    """Overlapping IP fragments (Teardrop-like, Ripple20 CVE-2020-11896 class)"""
    name = "fragments"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.frags = {}                       # (src, dst, id, proto) -> (time, [(start, end)])

    def process(self, pkt):
        if not pkt.get("ip_mf") and not pkt.get("ip_frag"):
            return []
        key = (pkt["src_ip"], pkt["dst_ip"], pkt.get("ip_id"))
        start = pkt["ip_frag"] * 8
        end = start + max(pkt.get("ip_payload_len", 0), 1)
        _, ranges = self.frags.get(key, (0, []))
        overlap = any(start < r_end and r_start < end for r_start, r_end in ranges)
        ranges.append((start, end))
        self.frags[key] = (pkt["packet_time"], ranges)
        if overlap:
            return [make_alert("IP_FRAGMENT_OVERLAP", "high", pkt,
                f"Overlapping IP fragments from {pkt['src_ip']} to {pkt['dst_ip']} (IP ID {pkt.get('ip_id')}, "
                f"offset {start}). Overlaps are used to crash fragile TCP/IP stacks and to evade IDS.")]
        return []

    def prune(self, now):
        self.frags = {k: v for k, v in self.frags.items() if v[0] > now - 60}


class TunnelDetector(Detector):
    """IP-in-IP / GRE / 6in4 from inside the LAN - IoT devices have no reason to tunnel"""
    name = "tunnel"
    PROTOS = {4: "IP-in-IP", 41: "IPv6-in-IPv4", 47: "GRE"}

    def process(self, pkt):
        proto = pkt.get("ip_proto_num")
        if proto in self.PROTOS and self.net.is_internal(pkt.get("src_ip")):
            level = "critical" if self.net.is_iot(pkt["src_ip"]) else "medium"
            return [make_alert(f"{self.PROTOS[proto].upper().replace('-', '_')}_TUNNEL", level, pkt,
                f"{self.PROTOS[proto]} (IP protocol {proto}) traffic from {pkt['src_ip']} to {pkt['dst_ip']}. "
                f"Unexpected tunnel - used for evasion, tunnelled attacks or GRE floods.")]
        return []


class IcmpTunnelDetector(Detector):
    name = "icmp_tunnel"

    def process(self, pkt):
        if pkt.get("protocol") != "ICMP":
            return []
        length, entropy = pkt.get("payload_len", 0), pkt.get("payload_entropy", 0.0)
        # A standard ping has a small, low-entropy payload
        if length > 200 and entropy > 5.5:
            return [make_alert("ICMP_TUNNELING_SUSPECTED", "high", pkt,
                f"Potential ICMP tunnelling / exfiltration from {pkt['src_ip']} to {pkt['dst_ip']}. "
                f"Payload {length}B with entropy {entropy:.2f}/8 suggests encoded data instead of a ping.")]
        return []


class DnsDetector(Detector):
    """DNS tunnelling (long, high-entropy labels) and DNS Water Torture (random subdomains flood)"""
    name = "dns"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.subdomains = WindowedUnique(T["dns_window"])   # (src, domain) -> subdomains
        self.suspicious = WindowedUnique(T["dns_window"])   # (src, domain) -> suspicious queries

    def process(self, pkt):
        qname = pkt.get("dns_qname")
        if not qname or pkt.get("dns_is_response"):
            return []
        sub, domain = split_domain(qname)
        if not sub:
            return []
        now, src = pkt["packet_time"], pkt["src_ip"]
        alerts = []
        longest = max(len(label) for label in sub.split("."))
        entropy = shannon_entropy(sub.replace(".", ""))
        if longest >= T["dns_tunnel_label_len"] or (len(sub) > 25 and entropy >= T["dns_tunnel_entropy"]) \
                or pkt.get("dns_qtype") in (10, 16) and len(sub) > 25:   # NULL / TXT records
            _, count = self.suspicious.add((src, domain), sub, now)
            if count == T["dns_tunnel_queries"]:
                alerts.append(make_alert("DNS_TUNNELING_SUSPECTED", "high", pkt,
                    f"DNS tunnelling: {src} sent {count} queries with long/high-entropy subdomains of "
                    f"'{domain}' within {T['dns_window']}s (longest label {longest}, entropy {entropy:.2f}).",
                    target=domain))
        unique, _ = self.subdomains.add((src, domain), sub, now)
        if unique == T["dns_water_torture_subdomains"]:
            alerts.append(make_alert("DNS_WATER_TORTURE", "high", pkt,
                f"DNS Water Torture: {src} queried {unique} different random subdomains of '{domain}' "
                f"within {T['dns_window']}s - attack on the authoritative DNS server of the domain.",
                target=domain))
        return alerts


class BeaconDetector(Detector):
    """C2 beaconing: new connections to the same peer at machine-regular intervals"""
    name = "beacon"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.starts = defaultdict(lambda: deque(maxlen=T["beacon_min_events"] + 1))
        self.alerted = set()

    def process(self, pkt):
        if pkt.get("protocol") != "TCP" or pkt.get("tcp_flags") != "S":
            return []
        src, dst = pkt["src_ip"], pkt["dst_ip"]
        if not self.net.is_internal(src) or self.net.is_internal(dst) or dst in BEACON_ALLOWLIST:
            return []                         # only internal -> external, minus known cloud peers
        key = (src, dst, pkt["dst_port"])
        times = self.starts[key]
        times.append(pkt["packet_time"])
        if len(times) <= T["beacon_min_events"] or key in self.alerted:
            return []
        intervals = [b - a for a, b in zip(times, list(times)[1:])]
        mean = statistics.mean(intervals)
        if mean < T["beacon_min_interval"]:
            return []
        cv = statistics.pstdev(intervals) / mean
        if cv <= T["beacon_max_cv"]:
            self.alerted.add(key)
            return [make_alert("C2_BEACONING", "critical", pkt,
                f"C2 beaconing: {src} connects to {dst}:{pkt['dst_port']} every {mean:.1f}s "
                f"(jitter {cv*100:.0f}% over {len(intervals)} connections). Regular, machine-like "
                f"check-ins are typical for malware contacting its command & control server.")]
        return []

    def prune(self, now):
        stale = [k for k, t in self.starts.items() if t and t[-1] < now - 3600]
        for k in stale:
            del self.starts[k]
            self.alerted.discard(k)


class ExfilDetector(Detector):
    """Large upload from an internal host to one external host"""
    name = "exfil"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.bytes = WindowedSum(T["exfil_window"])
        self.alerted_until = {}

    def process(self, pkt):
        src, dst = pkt.get("src_ip"), pkt.get("dst_ip")
        if not src or not self.net.is_internal(src) or self.net.is_internal(dst):
            return []
        key = (src, dst)
        total = self.bytes.add(key, pkt.get("packet_size", 0), pkt["packet_time"])
        if total >= T["exfil_bytes"] and pkt["packet_time"] > self.alerted_until.get(key, 0):
            self.alerted_until[key] = pkt["packet_time"] + T["exfil_window"]
            level = "critical" if self.net.is_iot(src) else "high"
            return [make_alert("DATA_EXFILTRATION_BURST", level, pkt,
                f"Data exfiltration: {src} sent {total/1024/1024:.1f} MB to external host {dst} "
                f"within {T['exfil_window']}s.")]
        return []


class IotProtocolDetector(Detector):
    """L7 signatures for IoT / OT protocols and post-compromise (Mirai loader) behaviour"""
    name = "iot_l7"

    LOADER_MARKERS = (b"/bin/busybox", b"wget http", b"tftp -g", b"tftp -r", b"chmod 777",
                        b"chmod +x", b"curl -o", b"/tmp/.", b"| sh", b"|sh")
    BINARY_EXT = (b".arm", b".arm5", b".arm6", b".arm7", b".mips", b".mpsl", b".x86", b".sh4", b".ppc", b".m68k")

    def __init__(self, netmap):
        super().__init__(netmap)
        self.udp_requests = WindowedUnique(T["iot_udp_window"])
        self.responder = WindowedUnique(T["dns_window"])

    def process(self, pkt):
        proto, head = pkt.get("protocol"), pkt.get("payload_head") or b""
        sport, dport = pkt.get("src_port"), pkt.get("dst_port")
        src, dst = pkt.get("src_ip"), pkt.get("dst_ip")
        alerts = []

        if proto == "TCP" and head:
            # MQTT: SUBSCRIBE (type 8) to the wildcard '#' = dumping every topic of the broker
            if dport == 1883 and head[0] >> 4 == 8 and (b"\x00\x01#" in head):
                alerts.append(make_alert("MQTT_WILDCARD_SUBSCRIBE", "high", pkt,
                    f"MQTT wildcard subscription: {src} subscribed to '#' on broker {dst}:1883 - "
                    f"reading every topic (sensor data, commands) of the IoT broker."))
            # MQTT CONNECT without username flag = anonymous login
            elif dport == 1883 and head[0] >> 4 == 1 and len(head) > 10:
                proto_len = int.from_bytes(head[2:4], "big") if head[1] < 128 else int.from_bytes(head[3:5], "big")
                offset = (4 if head[1] < 128 else 5) + proto_len + 1
                if offset < len(head) and not head[offset] & 0x80:
                    alerts.append(make_alert("MQTT_ANONYMOUS_CONNECT", "medium", pkt,
                        f"Anonymous MQTT login: {src} connected to broker {dst}:1883 without credentials."))
            # Modbus/TCP: Read Device Identification (0x2B/0x0E) or Report Server ID (0x11)
            elif dport == 502 and len(head) >= 8 and (head[7] == 0x11 or (head[7] == 0x2B and len(head) > 8 and head[8] == 0x0E)):
                alerts.append(make_alert("MODBUS_DEVICE_DISCOVERY", "high", pkt,
                    f"Modbus reconnaissance: {src} asked {dst}:502 for device identification "
                    f"(function 0x{head[7]:02X}) - typical first step of attacks on PLC/OT devices."))
            # RTSP probing of IP cameras
            elif dport == 554 and head[:8] in (b"OPTIONS ", b"DESCRIBE"):
                if not self.net.is_internal(src) or self.net.vlan_of(src) != self.net.vlan_of(dst):
                    alerts.append(make_alert("RTSP_CAMERA_PROBE", "medium", pkt,
                        f"RTSP probe: {src} sent {head.split(b' ')[0].decode(errors='ignore')} to camera "
                        f"{dst}:554 from outside its VLAN (stream discovery / credential attack)."))
            # Mirai loader: shell commands over Telnet or binary downloads over HTTP
            if dport in (23, 2323, 80, 8080) or sport in (23, 2323):
                low = head.lower()
                parts = low.split(b" ")
                binary_get = low[:4] == b"get " and len(parts) > 1 and parts[1].endswith(self.BINARY_EXT)
                if binary_get or any(m in low for m in self.LOADER_MARKERS):
                    alerts.append(make_alert("IOT_MALWARE_LOADER", "critical", pkt,
                        f"Malware loader activity between {src} and {dst}:{dport}: payload contains "
                        f"download/execute commands typical for Mirai-like infection of IoT devices."))

        elif proto == "UDP":
            # TFTP read request from an IoT device = downloading a binary (Mirai loader fallback)
            if dport == 69 and head[:2] == b"\x00\x01" and self.net.is_iot(src):
                alerts.append(make_alert("IOT_TFTP_DOWNLOAD", "high", pkt,
                    f"IoT device {src} downloads a file over TFTP from {dst} - typical for malware loaders."))
            # SSDP M-SEARCH / CoAP discovery bursts (amplification / reflection abuse)
            elif dport in (1900, 5683) and head:
                is_ssdp = dport == 1900 and head.startswith(b"M-SEARCH")
                is_coap = dport == 5683 and (head[0] >> 6) == 1 and b"well-known" in head
                if is_ssdp or is_coap:
                    name = "SSDP" if is_ssdp else "CoAP"
                    _, count = self.udp_requests.add((src, name), dst, pkt["packet_time"])
                    if count == T["iot_udp_requests"]:
                        alerts.append(make_alert(f"{name.upper()}_AMPLIFICATION_ABUSE", "high", pkt,
                            f"{name} amplification: {count} discovery requests from {src} within "
                            f"{T['iot_udp_window']}s. Small requests trigger large replies - reflection DDoS "
                            f"(source address may be the spoofed victim)."))
            # LLMNR / NBT-NS / mDNS poisoning (Responder answering every name)
            if sport in (5355, 137, 5353) and (pkt.get("dns_is_response") or sport == 137):
                unique, _ = self.responder.add(src, pkt.get("dns_qname") or dst, pkt["packet_time"])
                if unique == T["responder_names"]:
                    alerts.append(make_alert("NAME_RESOLUTION_POISONING", "high", pkt,
                        f"LLMNR/NBT-NS/mDNS poisoning: {src} answered {unique} different name queries "
                        f"within {T['dns_window']}s (Responder-style credential capture)."))
        return alerts


class TtlFingerprintDetector(Detector):
    """Shadow device / MAC cloning: the same local IP + MAC suddenly shows a different OS TTL class.

    Only unicast traffic is used: multicast / broadcast protocols use their own fixed TTL
    regardless of the OS (mDNS/RFC 6762 and VRRP = 255, IGMP/LLMNR = 1), so a normal Linux
    host (TTL 64) sending mDNS would otherwise look like a second device (TTL 255).
    The new TTL class must also repeat a few times in a row before an alert is raised."""
    name = "ttl_fingerprint"
    CONFIRM_PACKETS = 3
    IGNORED_UDP_PORTS = {5353, 5355, 137, 138, 1900, 67, 68}

    def __init__(self, netmap):
        super().__init__(netmap)
        self.baseline = {}                    # (ip, mac) -> initial ttl class
        self.pending = {}                     # (ip, mac) -> (new class, how many times in a row)

    @staticmethod
    def _initial_ttl(ttl):
        for base in (32, 64, 128, 255):
            if ttl <= base:
                return base
        return 255

    @staticmethod
    def _is_unicast(ip):
        try:
            first, last = int(ip.split(".")[0]), int(ip.split(".")[-1])
        except (AttributeError, ValueError, IndexError):
            return False
        return first < 224 and last != 255 and ip != "0.0.0.0"

    def process(self, pkt):
        ttl, src, dst = pkt.get("ip_ttl"), pkt.get("src_ip"), pkt.get("dst_ip")
        if ttl is None or ttl <= 1 or not self.net.is_internal(src) or not self._is_unicast(dst):
            return []
        if pkt.get("protocol") == "UDP" and (pkt.get("src_port") in self.IGNORED_UDP_PORTS
                                            or pkt.get("dst_port") in self.IGNORED_UDP_PORTS):
            return []
        base = self._initial_ttl(ttl)
        # Only hosts in the local segment: routed packets would already have a decremented TTL
        if base - ttl > 1:
            return []
        key = (src, pkt.get("src_mac"))
        known = self.baseline.get(key)
        if known is None:
            self.baseline[key] = base
            return []
        if known == base:
            self.pending.pop(key, None)
            return []
        new_class, seen = self.pending.get(key, (base, 0))
        seen = seen + 1 if new_class == base else 1
        self.pending[key] = (base, seen)
        if seen < self.CONFIRM_PACKETS:
            return []
        self.baseline[key] = base
        self.pending.pop(key, None)
        return [make_alert("DEVICE_FINGERPRINT_CHANGE", "high", pkt,
            f"Device fingerprint change for {src} ({pkt.get('src_mac')}): initial TTL of unicast traffic "
            f"changed from {known} to {base} for {seen} packets in a row. A different operating system is "
            f"using this IP/MAC - possible MAC cloning / shadow IoT device.", target=src)]


class IdsImpersonationDetector(Detector):
    """Someone using the NTA's identity: its MAC with a foreign IP, its IP with a foreign MAC,
    or an ARP reply claiming the NTA's IP from a foreign MAC. Catches a device that clones the
    NTA to hide its scans behind the scanner allowlist. An EXACT IP+MAC clone cannot be told
    apart at L2 - that residual is covered behaviourally by the TTL fingerprint detector."""
    name = "ids_impersonation"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.alerted = {}

    def _emit(self, pkt, ip, mac, why):
        key = (ip, mac)
        now = pkt.get("packet_time") or 0
        if now - self.alerted.get(key, -1e12) < 60:
            return []
        self.alerted[key] = now
        return [make_alert("IDS_IMPERSONATION", "critical", pkt,
            f"Host {ip} ({mac}) is impersonating the NTA sensor: {why}. A device cloning the "
            f"IDS identity could otherwise hide its reconnaissance behind the scanner allowlist.",
            attacker_ip=ip)]

    def process(self, pkt):
        ids_ips, ids_macs, identities = self.net.ids_ips, self.net.ids_macs, self.net.identities
        if not identities:
            return []
        # Identity carried by the frame: ARP uses psrc/hwsrc, IP traffic uses src_ip/src_mac
        if pkt.get("protocol") == "ARP":
            src_ip, src_mac = pkt.get("arp_psrc"), (pkt.get("arp_hwsrc") or "").lower()
            kind = "ARP reply" if pkt.get("arp_op") == 2 else "ARP request"
        else:
            src_ip, src_mac = pkt.get("src_ip"), (pkt.get("src_mac") or "").lower()
            kind = "traffic"
        if not src_ip or not src_mac or (src_ip, src_mac) in identities:
            return []                     # unknown / the real NTA
        if src_mac in ids_macs:
            return self._emit(pkt, src_ip, src_mac, f"{kind} uses the NTA's MAC with a different source IP")
        if src_ip in ids_ips:
            return self._emit(pkt, src_ip, src_mac, f"{kind} uses the NTA's IP with a different source MAC")
        return []


ALL_DETECTORS = [
    IdsImpersonationDetector,
    TcpFlagDetector, MiraiScanDetector, PortScanDetector, BruteForceDetector, LateralMovementDetector,
    ArpDetector, MacFloodDetector, DhcpDetector, FloodDetector, FragmentDetector, TunnelDetector,
    IcmpTunnelDetector, DnsDetector, BeaconDetector, ExfilDetector, IotProtocolDetector,
    TtlFingerprintDetector,
]
