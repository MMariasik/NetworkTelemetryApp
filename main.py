from scapy.all import get_if_list
import asyncio
import multiprocessing
import queue
import contextlib

from _NetTrafic.MySnifferClass import MySniffer
from _Networks.SubnetScanner import scanForDevices
from _SNMP.PollerManager import PollerManager
from _SNMP.SnmpPoller import AsyncSNMPPoller
from _NetTrafic.packetAnalyzer import MyAnalyzer
from _SNMP.snmp_analyzer import SNMPTelemetryAnalyzer
from _DB.db_tools_async import init_db, close_db
from startup_config import VLAN_INTERFACES, SPAN_INTERFACE

    # Run with sudo!

def validateInterfaces():
    interface_error = 0
    
    for interface in VLAN_INTERFACES:
        if interface not in get_if_list():
            print(f"[NTA][!] Interface \"{interface}\" does not exist")
            interface_error = 1
                
    if SPAN_INTERFACE not in get_if_list():
        print(f"[NTA][!] Interface \"{SPAN_INTERFACE}\" does not exist")
        interface_error = 1
        
    return interface_error


def printBanner():
    print("\nWELCOME TO NTA - YOUR ACTIVE NETWORK MONITORING SOLUTION\n")
    print("""    ███╗   ██╗████████╗ █████╗               ███╗   ██╗██╗██████╗ ██████╗ ███████╗
    ████╗  ██║╚══██╔══╝██╔══██╗              ████╗  ██║██║██╔══██╗██╔══██╗██╔════╝
    ██╔██╗ ██║   ██║   ███████║    █████╗    ██╔██╗ ██║██║██║  ██║██████╔╝███████╗
    ██║╚██╗██║   ██║   ██╔══██║    ╚════╝    ██║╚██╗██║██║██║  ██║██╔══██╗╚════██║
    ██║ ╚████║   ██║   ██║  ██║              ██║ ╚████║██║██████╔╝██║  ██║███████║
    ╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝              ╚═╝  ╚═══╝╚═╝╚═════╝ ╚═╝  ╚═╝╚══════╝
                                                                              """)

async def start_app():
    # Variables needed to be closed later
    shared_queue = 0
    analyzer = 0
    mySniffer = 0
    # -----------------------------------
    
    printBanner()
    if validateInterfaces():
        return
    
    try:  
        await init_db()
        
        shared_queue = multiprocessing.Queue()
        mySniffer = MySniffer(SPAN_INTERFACE, shared_queue)
        analyzer = MyAnalyzer(shared_queue, safe_networks=VLAN_INTERFACES.values())
        
        poller = AsyncSNMPPoller()
        snmp_analyzer = SNMPTelemetryAnalyzer()
        
        raw_hosts = [{'test': {'ip': '2.1.3.7'}}]
        
        k = 0
        reset_k = 6
        pool_cooldown = 10
    
        while True:
            print("[NTA] Updating monitored devices and polling SNMP metrics")
            if k % reset_k == 0:
                print("[NTA] Rescanning the network")
                new_raw_hosts = await asyncio.to_thread(scanForDevices, VLAN_INTERFACES)
                
                added = [h for h in new_raw_hosts if h not in raw_hosts]
                removed = [h for h in raw_hosts if h not in new_raw_hosts]
                
                if added or removed:
                    print("[NTA] Network changes detected, updating list of monitored devices")
                    
                    print("Added:", added)
                    print("Removed:", removed)
                    
                    raw_hosts = new_raw_hosts
                    await PollerManager().poll_devices(poller, raw_hosts)
            
            await PollerManager().poll_metrics(poller, snmp_analyzer)
            await asyncio.sleep(pool_cooldown)
            k = (k + 1) % reset_k 
            
    except asyncio.CancelledError:
        print("\n[NTA] An interrupt signal was received. The asyncio loop was stopped")
    
    finally:
        print("[NTA] Graceful Shutdown has begun")
        
        print("[NTA] Stopping packet analyzer")
        analyzer.stop()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await analyzer.start_loop_task
        
        if 'mySniffer' in locals():
            print("[NTA] Stopping listening on SPAN port")
            try:
                mySniffer.sniffer.stop()
            except Exception:
                pass
        
        print("[NTA] Flushing data exchange buffers")
        try:
            while True:
                shared_queue.get_nowait()
        except queue.Empty:
            pass
        
        shared_queue.close()
        shared_queue.join_thread()
        
        print("[NTA] Closing database")
        await close_db()
        print("[NTA] System resources released successfully")


if __name__ == "__main__":
    try:
        asyncio.run(start_app())
    
    except KeyboardInterrupt:
        print("\nClosing NTA...")