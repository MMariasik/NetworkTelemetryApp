import logging
from scapy.all import ARP, Ether, srp

logger = logging.getLogger("NTA.scanner")

def scanForDevices(interface_map: dict) -> list:
    logger.info("Starting an ARP scan on %d subinterfaces", len(interface_map))
    clients = []
    
    for iface, target_cidr in interface_map.items():
        logger.info("Scanning network %s via native interface %s", target_cidr, iface)
        
        arp = ARP(pdst=target_cidr)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp
        
        result = srp(packet, timeout=2, verbose=0, iface=iface)[0]
        
        for sent, received in result:
            clients.append({'ip': received.psrc, 'mac': received.hwsrc})
    
    unique_clients = {client['ip']: client for client in clients}.values()
    
    logger.info("Scan completed. Found %d unique devices (L2)", len(unique_clients))
    return list(unique_clients)
