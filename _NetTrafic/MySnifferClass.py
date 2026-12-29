import math
import logging
from collections import Counter
from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, BOOTP, DHCP, split_layers
from startup_config import L7_INSPECT_PORTS

# How many payload bytes are copied for L7 signatures (MQTT, HTTP, Modbus, CoAP...)
PAYLOAD_HEAD_LEN = 256
L7_PORTS = set(L7_INSPECT_PORTS)

# Real DNS / LLMNR / mDNS queries are small. Scapy auto-dissects EVERY UDP/53,5353,5355 payload
# as DNS, so a garbage UDP flood to :53 costs ~4 ms/packet to mis-parse (huge fake qdcount) and
# blinds the live sniffer. Unbind that auto-dissection and parse DNS ourselves, only for
# sanely-sized payloads.
DNS_PORTS = (53, 5353, 5355)
DNS_MAX_PARSE_LEN = 512          # classic DNS-over-UDP limit (RFC 1035); floods are larger
for _p in DNS_PORTS:
    split_layers(UDP, DNS, dport=_p)
    split_layers(UDP, DNS, sport=_p)

logger = logging.getLogger("NTA.sniffer")

DHCP_MSG_TYPES = {1: "discover", 2: "offer", 3: "request", 4: "decline",
                    5: "ack", 6: "nak", 7: "release", 8: "inform"}

def shannon_entropy(data) -> float:
    """Shannon entropy of bytes (0-8) or text. Higher = more random / encrypted / encoded data"""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())

class MySniffer:
    def __init__(self, interface, packetanalyzer_queue):
        self.packetanalyzer_queue = packetanalyzer_queue
        self.sniffer = AsyncSniffer(iface=interface, prn=self.detailed_callback, store=0)
        self.sniffer.start()
        logger.info("Listening on \"%s\"... Goes straight to the packet analyzer manager", interface)

    def __del__(self):
        try:
            self.sniffer.stop()
        except:
            pass

    @staticmethod
    def _dhcp_options(packet):
        msg_type, server_id = None, None
        for opt in packet[DHCP].options:
            if isinstance(opt, tuple):
                if opt[0] == "message-type":
                    msg_type = DHCP_MSG_TYPES.get(opt[1], str(opt[1]))
                elif opt[0] == "server_id":
                    server_id = opt[1]
        return msg_type, server_id

    @staticmethod
    def extract_features(packet):
        # L2
        src_mac = packet.src if hasattr(packet, "src") else None
        dst_mac = packet.dst if hasattr(packet, "dst") else None
        
        # L3/L4
        src_ip, dst_ip, protocol = None, None, "UNKNOWN"
        src_port, dst_port, tcp_flags, tcp_seq = None, None, "", None
        icmp_type, icmp_code = None, None
        arp_op, arp_psrc, arp_hwsrc, arp_pdst = None, None, None, None
        ip_ttl, ip_proto_num, ip_id, ip_mf, ip_frag = None, None, None, 0, 0
        ip_payload_len = 0
        payload_len = 0
        payload_entropy = 0.0
        payload_head = b""
        dns_qname, dns_qtype, dns_is_response = None, None, None
        dhcp_type, dhcp_server_id, dhcp_client_mac, dhcp_your_ip = None, None, None, None

        # L3
        if packet.haslayer(IP):
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            protocol = "IP"
            # Needed for TTL=1 floods, IP-in-IP / GRE tunnels, overlapping fragments, TTL fingerprint
            ip_ttl = ip_layer.ttl
            ip_proto_num = ip_layer.proto        # 4 = IP-in-IP, 41 = 6in4, 47 = GRE
            ip_id = ip_layer.id
            ip_mf = 1 if ip_layer.flags.MF else 0
            ip_frag = ip_layer.frag              # offset in 8-byte units
            ip_payload_len = len(ip_layer.payload)
            if ip_layer.payload:
                payload_len = len(ip_layer.payload)

            # Non-first fragments do not carry the L4 header - do not parse them as TCP/UDP
            if ip_frag == 0:
                # L4
                # Tunnels first: the OUTER IP protocol decides the class. A nested TCP/UDP/ICMP
                # inside a GRE / IP-in-IP packet must NOT reclassify it - otherwise a GRE flood
                # carrying an inner ICMP is mislabelled as an ICMP flood (and IP-in-IP as ICMP).
                if ip_proto_num == 47:
                    protocol = "GRE"
                elif ip_proto_num == 4:
                    protocol = "IPIP"
                elif packet.haslayer(TCP):
                    tcp_layer = packet[TCP]
                    protocol = "TCP"
                    src_port = tcp_layer.sport
                    dst_port = tcp_layer.dport
                    # Critical for IDS: We extract flags as strings (e.g. "S", "RA", "FPU")
                    tcp_flags = str(tcp_layer.flags)
                    tcp_seq = tcp_layer.seq          # Mirai fingerprint: seq == dst_ip
                    payload_len = len(tcp_layer.payload)
                    if payload_len and (dst_port in L7_PORTS or src_port in L7_PORTS):
                        payload_head = bytes(tcp_layer.payload)[:PAYLOAD_HEAD_LEN]

                elif packet.haslayer(UDP):
                    udp_layer = packet[UDP]
                    protocol = "UDP"
                    src_port = udp_layer.sport
                    dst_port = udp_layer.dport
                    payload_len = len(udp_layer.payload)

                    if (dst_port in DNS_PORTS or src_port in DNS_PORTS) and 0 < payload_len <= DNS_MAX_PARSE_LEN:
                        # DNS / LLMNR (5355) / mDNS (5353) share one header layout. Auto-dissection
                        # is unbound above for speed, so parse the payload as DNS ourselves here.
                        try:
                            dns = DNS(bytes(udp_layer.payload))
                        except Exception:
                            dns = None
                        if dns is not None and dns.haslayer(DNSQR):
                            try:
                                dns_qname = dns[DNSQR].qname.decode(errors="ignore").rstrip(".").lower()
                            except Exception:
                                dns_qname = None
                            dns_qtype = int(dns[DNSQR].qtype)
                            dns_is_response = int(dns.qr)
                    elif packet.haslayer(DHCP):
                        dhcp_type, dhcp_server_id = MySniffer._dhcp_options(packet)
                        chaddr = packet[BOOTP].chaddr[:6]
                        dhcp_client_mac = ":".join(f"{b:02x}" for b in chaddr)
                        dhcp_your_ip = packet[BOOTP].yiaddr      # address assigned to the client
                    elif payload_len and (dst_port in L7_PORTS or src_port in L7_PORTS):
                        payload_head = bytes(udp_layer.payload)[:PAYLOAD_HEAD_LEN]

                elif packet.haslayer(ICMP):
                    icmp_layer = packet[ICMP]
                    protocol = "ICMP"
                    # IDS Critical: Type and Code (detects ICMP Flooding/Smurf/Unreachable scans)
                    icmp_type = icmp_layer.type
                    icmp_code = icmp_layer.code
                    icmp_payload_bytes = bytes(icmp_layer.payload)
                    payload_len = len(icmp_payload_bytes)
                    payload_entropy = shannon_entropy(icmp_payload_bytes)

        elif packet.haslayer(ARP):
            arp_layer = packet[ARP]
            protocol = "ARP"
            arp_op = arp_layer.op
            arp_psrc = arp_layer.psrc
            arp_hwsrc = arp_layer.hwsrc
            arp_pdst = arp_layer.pdst            # target of ARP request (ARP sweep)

        return {
            "packet_time": float(packet.time),
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "src_port": src_port,
            "dst_port": dst_port,
            "tcp_flags": tcp_flags,
            "tcp_seq": tcp_seq,
            "icmp_type": icmp_type,
            "icmp_code": icmp_code,
            "arp_op": arp_op,
            "arp_psrc": arp_psrc,
            "arp_hwsrc": arp_hwsrc,
            "arp_pdst": arp_pdst,
            "ip_ttl": ip_ttl,
            "ip_proto_num": ip_proto_num,
            "ip_id": ip_id,
            "ip_mf": ip_mf,
            "ip_frag": ip_frag,
            "ip_payload_len": ip_payload_len,
            "payload_len": payload_len,
            "payload_entropy": payload_entropy,
            "payload_head": payload_head,
            "dns_qname": dns_qname,
            "dns_qtype": dns_qtype,
            "dns_is_response": dns_is_response,
            "dhcp_type": dhcp_type,
            "dhcp_server_id": dhcp_server_id,
            "dhcp_client_mac": dhcp_client_mac,
            "dhcp_your_ip": dhcp_your_ip,
            "packet_size": len(packet)
        }

    def detailed_callback(self, packet):
        try:
            self.packetanalyzer_queue.put_nowait(self.extract_features(packet))
        except Exception as e:
            logger.error("Callback died on packet: %s", e)
