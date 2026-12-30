# startup_config.py
# The ONE place that describes the network. interface_setup.sh creates the same
# interfaces on the host - keep the VLAN numbers and subnets of both files in sync.

VLAN_INTERFACES = {
    'tap0.10': {'network': '192.168.10.0/24', 'role': 'mgmt'},
    'tap0.20': {'network': '192.168.20.0/24', 'role': 'workers'},
    'tap0.30': {'network': '192.168.30.0/24', 'role': 'iot'},
}

# Derived from VLAN_INTERFACES - do not edit by hand
VLAN_NETWORKS = {iface: vlan['network'] for iface, vlan in VLAN_INTERFACES.items()}
IOT_NETWORKS = [vlan['network'] for vlan in VLAN_INTERFACES.values() if vlan['role'] == 'iot']
MGMT_NETWORKS = [vlan['network'] for vlan in VLAN_INTERFACES.values() if vlan['role'] == 'mgmt']

SPAN_INTERFACE = 'tap0.999'

# Device signatures (SNMP description -> Switch, Router...) are in NTA.db: python3 -m _DB.signatures

# UNIVERSAL CONFIGURATION
OIDS = {
    # Used ONLY during the Discovery (init) phase to avoid overloading the telemetry loop
    "base": {
        "sysDescr": "1.3.6.1.2.1.1.1.0", 
        "sysName": "1.3.6.1.2.1.1.5.0",
        "sysServices": "1.3.6.1.2.1.1.7.0",
        "snmpEngineID": "1.3.6.1.6.3.10.2.1.1.0"
    },
    
    # Performance and anomaly detection metrics (queried periodically at intervals)
    "performance": {
        "Cisco IOS/Nexus": {
            # CPU
            "cpu_5sec": "1.3.6.1.4.1.9.9.109.1.1.1.1.3.1",    
            "cpu_1min": "1.3.6.1.4.1.9.9.109.1.1.1.1.4.1",    
            "cpu_5min": "1.3.6.1.4.1.9.9.109.1.1.1.1.5.1",    
            
            # RAM
            "mem_pool_processor_used": "1.3.6.1.4.1.9.9.48.1.1.1.5.1", 
            "mem_pool_io_used": "1.3.6.1.4.1.9.9.48.1.1.1.5.2",        
        },
        
        "Linux/Unix Server": {
            # System Load (Load Average)
            "cpu_load_1m": "1.3.6.1.4.1.2021.10.1.3.1",    
            "cpu_load_5m": "1.3.6.1.4.1.2021.10.1.3.2",    
            
            # Kernel-level DDoS detection (System vs. User)
            "cpu_user": "1.3.6.1.4.1.2021.11.9.0",         # Application CPU (%)
            "cpu_system": "1.3.6.1.4.1.2021.11.10.0",       # Kernel CPU (%) - Key when DDoS
            "cpu_idle": "1.3.6.1.4.1.2021.11.11.0",         # Free space (%)
            
            # RAM and SWAP (Memory Leak / Buffer Overflow Detection)
            "ram_total": "1.3.6.1.4.1.2021.4.5.0",         
            "ram_free": "1.3.6.1.4.1.2021.4.6.0",          
            "ram_cached": "1.3.6.1.4.1.2021.4.13.0",       
            "ram_buffered": "1.3.6.1.4.1.2021.4.14.0",     
            "swap_total": "1.3.6.1.4.1.2021.4.3.0",        
            "swap_free": "1.3.6.1.4.1.2021.4.4.0",         
            
            # Disk Space and Processes (Fork-Bomb / Ransomware Detection)
            "total_processes": "1.3.6.1.2.1.25.1.6.0",       # Number of running processes (hrSystemProcesses)
            "tcp_in_errors": "1.3.6.1.2.1.6.12.0"            # TCP Corrupted Packet Counter (tcpInErrs)
        }
    },
    
    # Network Interface Statistics (Dynamically measured per port)
    "interfaces": {
        "ifNumber": "1.3.6.1.2.1.2.1.0",              
        "ifDescr": "1.3.6.1.2.1.2.2.1.2",             
        "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",         
        
        # Volumetric counters (Bits/Bytes)
        "ifInOctets": "1.3.6.1.2.1.2.2.1.10",         # Total Input Traffic (Bytes)
        "ifOutOctets": "1.3.6.1.2.1.2.2.1.16",        # Total Output Traffic (Bytes)
        
        # Packet counters (Key for small packet flooding, e.g. 64B SYN Flood)
        "ifInUcastPkts": "1.3.6.1.2.1.2.2.1.11",       # Unicast packets received (Fast hop = PPS flood)
        "ifOutUcastPkts": "1.3.6.1.2.1.2.2.1.17",      # Unicast packets sent
        
        # Error counters (NIC buffer overflows / L2 corrupted frames)
        "ifInErrors": "1.3.6.1.2.1.2.2.1.14",          # Interface Input Errors (Dropping by Overflow)
        "ifOutErrors": "1.3.6.1.2.1.2.2.1.20"          # Interface output errors
    }
}

VENDOR_MAP = {
    "Cisco": "Cisco IOS/Nexus",
    "Linux": "Linux/Unix Server",
    "MikroTik": "MikroTik RouterOS",
    "Windows": "Windows Server",
    "Huawei": "Huawei VRP Platform",
    "Juniper": "Juniper Junos"
}

BANNER = """
    ███╗   ██╗████████╗ █████╗               ███╗   ██╗██╗██████╗ ██████╗ ███████╗
    ████╗  ██║╚══██╔══╝██╔══██╗              ████╗  ██║██║██╔══██╗██╔══██╗██╔════╝
    ██╔██╗ ██║   ██║   ███████║    █████╗    ██╔██╗ ██║██║██║  ██║██████╔╝███████╗
    ██║╚██╗██║   ██║   ██╔══██║    ╚════╝    ██║╚██╗██║██║██║  ██║██╔══██╗╚════██║
    ██║ ╚████║   ██║   ██║  ██║              ██║ ╚████║██║██████╔╝██║  ██║███████║
    ╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝              ╚═╝  ╚═══╝╚═╝╚═════╝ ╚═╝  ╚═╝╚══════╝
    """

# ============================================================================
#  IDS - IoT ATTACK DETECTION (packet analysis)
# ============================================================================

# Authorised DHCP servers / relays (IP). Any other DHCP OFFER/ACK = rogue DHCP.
# Empty list = learn the first server seen and treat any other one as rogue.
# HSRP gateway owns .1/.2/.3 per subnet and may answer DHCP/ARP on all three,
# so all three are authorised to avoid false ROGUE_DHCP_SERVER alerts.
TRUSTED_DHCP_SERVERS = ['192.168.30.1', '192.168.30.2', '192.168.30.3']

# Bramy HSRP (.1/.2/.3 na kazda routowana podsiec) w trakcie routowania floodu legalnie
# generuja duzo ICMP (redirect, time-exceeded, unreachable, echo) - to SKUTEK ataku, nie
# nowy napastnik. Dla tych zrodel tlumimy ICMP_FLOOD_FROM_SOURCE (analogicznie do rogue-DHCP).
TRUSTED_ICMP_SOURCES = ['192.168.10.1', '192.168.10.2', '192.168.10.3',
                        '192.168.20.1', '192.168.20.2', '192.168.20.3',
                        '192.168.30.1', '192.168.30.2', '192.168.30.3']

# Same alert (type + attacker + target) is written at most once per cooldown
ALERT_COOLDOWN_SEC = 30

# Warm-up (seconds): right after start the sensor/scanner generates a big traffic burst,
# and the moving-average baseline is still empty, so everything looks like a 20x spike.
# During warm-up the detectors KEEP LEARNING (baselines, ARP cache, trusted DHCP, TTL),
# but alerts are NOT logged. One-off, affects only live capture (replay sets it to 0).
WARMUP_SEC = 30

# Detection thresholds. Window = seconds, count = events inside the window.
IDS_THRESHOLDS = {
    # Brute force on admin services (Mirai-style Telnet/SSH)
    "bruteforce_window": 30,
    "bruteforce_local": 10,         # attempts from internal VLANs
    "bruteforce_external": 4,       # attempts from outside the LAN
    "bruteforce_ports": [21, 22, 23, 2323, 445],

    # Reconnaissance
    "scan_window": 10,
    "scan_unique_ports": 30,        # vertical scan: ports on one host
    "scan_unique_hosts": 25,        # horizontal scan / sweep: hosts on one port
    "arp_sweep_unique_targets": 30,

    # Layer 2 / DHCP
    "mac_flood_window": 10,
    "mac_flood_new_macs": 200,
    "dhcp_window": 10,
    "dhcp_starvation_discovers": 30,  # DISCOVERs with distinct client MACs

    # Per-source floods (attributed to a concrete attacker)
    "flood_window": 5,
    "flood_pkts_per_src": 1000,     # SYN / UDP / ICMP / GRE from one source
    "http_flood_requests": 200,     # HTTP requests from one source to one target
    "ttl_expiry_pkts": 200,         # packets with TTL <= 1 from one source

    # DNS
    "dns_window": 30,
    "dns_water_torture_subdomains": 60,   # unique random subdomains of one domain
    "dns_tunnel_label_len": 40,           # long encoded label
    "dns_tunnel_entropy": 3.8,            # entropy of the subdomain part (0-~5.2 for DNS charset)
    "dns_tunnel_queries": 15,             # suspicious queries in the window

    # C2 beaconing (regular intervals to the same peer)
    "beacon_min_events": 8,
    "beacon_min_interval": 2.0,
    "beacon_max_cv": 0.15,          # coefficient of variation of intervals (low = machine-like)

    # Exfiltration (bytes from one internal host to one external host)
    "exfil_window": 10,
    "exfil_bytes": 5 * 1024 * 1024,

    # Abuse of IoT UDP services (SSDP / CoAP / LLMNR responders)
    "iot_udp_window": 10,
    "iot_udp_requests": 50,
    "responder_names": 3,

    # Volumetric / aggregate traffic (volumetricDetectors.py) - no single attacker
    "volume_long_window": 300,      # baseline: average PPS over the last 5 minutes
    "volume_short_window": 5,       # current rate: average PPS over the last 5 seconds
    "volume_multiplier": 20.0,      # spike = current rate > 20x baseline
    "volume_min_baseline_pps": 5,   # ignore spikes on an almost idle network
    "structure_window": 5,          # TCP structure is evaluated in 5-second windows
    "syn_flood_min_syn": 150,       # SYNs in the window before the SYN/ACK ratio matters
    "syn_ack_max_ratio": 5.0,       # more SYN than 5x ACK = connections are not answered
    "syn_flood_high_volume": 500,   # SYNs in the window even with a normal ratio
    "ddos_min_packets": 500,        # TCP packets in the window for the dispersion check
    "ddos_unique_src_ratio": 0.7,   # >70% of packets from different source IPs = botnet
}

# External peers (IP) that IoT devices legitimately poll at fixed intervals (vendor cloud,
# NTP, update servers). Excluded from C2 beaconing detection to avoid false positives.
BEACON_ALLOWLIST = []

# Hosts allowed to actively scan the network (the NTA's own ARP/host discovery,
# admin tools). This suppresses ONLY active-scan alerts (ARP sweep, TCP/UDP port
# scan, host sweep) for these hosts. Spoofing, floods, brute-force and all other
# detection stays FULLY active for them - so this is not a hole for ARP spoofing,
# which is detected on ARP replies (op=2), not on the sweep.
# Full IP+MAC pairs allowed to scan (tight: a partial clone of just the MAC or just
# the IP is NOT allowlisted and is flagged as impersonation of the NTA). The NTA's own
# per-interface (IP, MAC) pairs are auto-added at runtime when AUTODETECT_OWN_MACS.
SCANNER_IDENTITIES = []  # e.g. [('192.168.30.2', 'aa:bb:cc:dd:ee:ff')]
# Looser fallback for admin tools where you don't want to pin the pair (use sparingly):
SCANNER_IPS = []
SCANNER_MACS = []
AUTODETECT_OWN_MACS = True

# Ports of admin services that an IoT device should never connect to in another VLAN
LATERAL_PORTS = [22, 23, 135, 139, 445, 3389, 5985]

# Ports whose payload head (first bytes) is extracted by the sniffer for L7 signatures
L7_INSPECT_PORTS = [23, 2323, 69, 80, 8080, 1883, 502, 554, 1900, 5683]

# --- KNOWN DEVICES (_NetTrafic/inventoryDetectors.py) ---
# The list itself (MAC -> name, role) is in NTA.db (table known_devices) and may be changed while NTA is running:
# sudo ./NTA/bin/python3 -m _DB.devices list | add | remove. The NTA itself is always known.
#   "observe" - devices that are not on the list go only to the program log
#   "alert"   - they raise UNKNOWN_DEVICE (never when the list is empty). With QUARANTINE_MODE = "block"
#               such a device is also blocked, so complete the list first: routers and servers too
UNKNOWN_DEVICE_MODE = "observe"

# --- ROLE PROFILES (_NetTrafic/roleProfileDetectors.py) ---
# The administrator declares what a device is; NTA reports every TCP connection the device
# STARTS outside the profile of its role. Connections opened TO the device are not checked.
#   "observe" - violations go only to the program log (use it first, to complete the profile)
#   "alert"   - violations raise ROLE_PROFILE_VIOLATION (log + database)
# The profiles are in NTA.db and may be changed while NTA is running: python3 -m _DB.roles sets what
# a role may do, python3 -m _DB.devices sets which device has which role.
ROLE_PROFILE_MODE = "alert"

# --- WEB PANEL (_WebUI) ---
# Separate, read-only process: ./NTA/bin/python3 -m _WebUI (see _WebUI/__main__.py).
# It binds to the NTA address on `interface` (or `host`, if set) and answers only clients
# from `allowed_networks` (+ localhost). No login yet, so keep this list to MGMT only.
WEBUI = {
    'interface': 'tap0.10',
    'host': None,                       # explicit bind address, overrides `interface`
    'port': 8080,
    'allowed_networks': MGMT_NETWORKS,
    'https': False,                     # True = HTTPS with the files below
    'cert_file': 'certs/webui.crt',
    'key_file': 'certs/webui.key',
}

# --- QUARANTINE (_Response/quarantine.py) - starts together with NTA ---
#   "off"     - nothing happens, no SSH connections
#   "observe" - NTA only writes what it WOULD block (log + table quarantine); it still reads the
#               routers and saves their logs after an attack
#   "block"   - NTA blocks the device on all QUARANTINE_DEVICES
# Only addresses from IOT_NETWORKS are ever blocked. NTA never removes a block by itself: use
# ./NTA/bin/python3 -m _Response unblock IP (later: the web panel).
QUARANTINE_MODE = "block"

# Never blocked, IP or MAC. Gateways, DHCP servers (TRUSTED_*) and the NTA itself are always exempt.
QUARANTINE_NEVER = []

# Alerts that lead to a block: every alert of these levels ...
QUARANTINE_LEVELS = ["high", "critical"]
# ... except these types. Routed fragments reach the mirror port twice (before and after the
# router) and then look like overlapping ones, so this alert may name an innocent device.
QUARANTINE_IGNORED_ALERTS = ["IP_FRAGMENT_OVERLAP"]

# How often (seconds) NTA reads the counters, leases and lists from the devices and repairs
# missing blocks (e.g. after a restart of a router)
QUARANTINE_SYNC_SEC = 60

# --- QUARANTINE OVER SSH (_Response/ssh_driver.py) ---
# Manual control: ./NTA/bin/python3 -m _Response (see _Response/__main__.py).
# The devices have a permanent rule "drop everything from/to the list"; NTA only adds an
# address to that list and removes it. Every device gets every block: with HSRP either
# router may carry the traffic. Use the routers' own addresses, not the virtual .1.
# Login: 'password_file' or, on devices that support it, 'key_file' (private key).
QUARANTINE_DEVICES = [
    {'name': 'R1', 'host': '192.168.10.2', 'platform': 'cisco_ios', 'username': 'nta',
     'password_file': '/etc/nta/ssh_password'},
    {'name': 'R2', 'host': '192.168.10.3', 'platform': 'cisco_ios', 'username': 'nta',
     'password_file': '/etc/nta/ssh_password'},
]

# Host keys of the devices above, so that nobody can impersonate a router towards NTA
SSH_KNOWN_HOSTS = '/etc/nta/known_hosts'

# Everything vendor-specific, and at the same time the complete list of commands NTA may send:
# the driver refuses any other. A new vendor = a new entry here, no code changes.
#   prompt       - regex of the CLI prompt (end of a command's output)
#   setup        - commands sent right after login
#   rules        - (command, regex that must appear): the permanent rules are really in place
#   list         - command showing the blocked addresses
#   placeholders - addresses on that list which are not real blocks
#   block/unblock- commands, {ip} = the address
#   counters     - name: (command, regex; group 1 = packets dropped by the rule)
#   leases       - (command, regex of a row with groups ip and id): DHCP leases, MAC -> IP
#   snapshot     - commands whose output is saved after an attack, {ip} = the attacker
#   error        - regex of an error message (not a syslog line such as %SYS-5-CONFIG_I)
#   legacy_ssh   - True = allow old SSH algorithms (needed by IOS 12.4)
SSH_PLATFORMS = {
    'cisco_ios': {
        'legacy_ssh': True,
        'prompt': r'(?:^|[\r\n])[\w.\-]+(?:\([\w\-]+\))?[#>]\s*$',
        'setup': ['terminal length 0'],
        'rules': [
            ('show running-config interface BVI30', r'ip access-group NTA-IOT-IN in'),
            ('show running-config interface BVI30', r'ip access-group NTA-IOT-OUT out'),
            ('show ip access-lists NTA-IOT-IN', r'deny ip object-group KWARANTANNA any'),
            ('show ip access-lists NTA-IOT-OUT', r'deny ip any object-group KWARANTANNA'),
        ],
        'list': 'show object-group KWARANTANNA',
        'placeholders': ['192.0.2.1'],
        'block': ['configure terminal', 'object-group network KWARANTANNA', 'host {ip}', 'end'],
        'unblock': ['configure terminal', 'object-group network KWARANTANNA', 'no host {ip}', 'end'],
        'counters': {
            'from_quarantined': ('show ip access-lists NTA-IOT-IN',
                                 r'deny ip object-group KWARANTANNA any(?: \((\d+) match)?'),
            'to_quarantined': ('show ip access-lists NTA-IOT-OUT',
                               r'deny ip any object-group KWARANTANNA(?: \((\d+) match)?'),
        },
        'leases': ('show ip dhcp binding',
                   r'^\s*(?P<ip>\d+\.\d+\.\d+\.\d+)\s+(?P<id>[0-9a-fA-F.]+)\s'),
        'snapshot': ['show clock', 'show logging', 'show ip arp', 'show processes cpu | include CPU',
                     'show ip nat translations | include {ip}:'],
        'error': r'^\s*%(?!\w+-\d-).*$',
    },
}
