# config.py

VLAN_INTERFACES = {
    'tap0.10': '192.168.10.0/24',  # Management VLAN
    'tap0.20': '192.168.20.0/24',  # Workers VLAN
    'tap0.30': '192.168.30.0/24'   # IoT VLAN
}

SPAN_INTERFACE = 'tap0.999'

# Hardware Signature Dictionary
DEVICE_SIGNATURES = {
    "(C3640-A3JS-M)": "Switch",
    "(I86BI_LINUXL2-ADVENTERPRISEK9-M)": "Switch",
    "(C7200-ADVENTERPRISEK9-M)": "Router"
}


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
    "NX-OS": "Cisco Nexus",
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