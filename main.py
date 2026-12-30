from scapy.all import get_if_list
import asyncio
import logging
import multiprocessing
import queue
import contextlib

from _NetTrafic.MySnifferClass import MySniffer
from _Networks.SubnetScanner import scanForDevices
from _SNMP.PollerManager import PollerManager
from _SNMP.SnmpPoller import AsyncSNMPPoller
from _NetTrafic.PacketAnalyzerManager import PacketAnalyzerManager
from _SNMP.snmp_analyzer import SNMPTelemetryAnalyzer
from _DB import system_log
from _DB.db_tools_async import init_db, close_db
from _Response.quarantine import Quarantine
from startup_config import VLAN_NETWORKS, SPAN_INTERFACE, BANNER
from log_config import setup_logging

logger = logging.getLogger("NTA")

# Run with sudo!

def validateInterfaces():
    interface_error = 0
    
    for interface in VLAN_NETWORKS:
        if interface not in get_if_list():
            logger.error(f'Interface "{interface}" does not exist')
            interface_error = 1
                
    if SPAN_INTERFACE not in get_if_list():
        logger.error(f'Interface "{SPAN_INTERFACE}" does not exist')
        interface_error = 1
        
    return interface_error


def printBanner():
    print("\n\tWELCOME TO NTA - YOUR ACTIVE NETWORK MONITORING SOLUTION")
    print(BANNER)

async def start_app():
    # Created inside try - None until then, so the shutdown code knows what to close
    shared_queue = None
    packet_manager = None
    quarantine = None
    mySniffer = None
    
    setup_logging()
    printBanner()
    
    system_log.start()
    
    if validateInterfaces():
        system_log.stop()
        return
    
    try:  
        await init_db()
        
        shared_queue = multiprocessing.Queue()
        mySniffer = MySniffer(SPAN_INTERFACE, shared_queue)
        packet_manager = PacketAnalyzerManager(shared_queue)
        quarantine = Quarantine(packet_manager.netmap.inventory)
        await quarantine.start()
        packet_manager.on_alert = quarantine.submit
        
        poller = AsyncSNMPPoller()
        poller_manager = PollerManager()
        snmp_analyzer = SNMPTelemetryAnalyzer()
        
        raw_hosts = []
        
        k = 0
        reset_k = 6          # rescan the network every 6th polling round
        pool_cooldown = 10   # seconds between SNMP polling rounds
    
        while True:
            logger.info("Updating monitored devices and polling SNMP metrics")
            if k == 0:
                logger.info("Rescanning the network")
                new_raw_hosts = await asyncio.to_thread(scanForDevices, VLAN_NETWORKS)
                await packet_manager.process_scan(new_raw_hosts)
                
                added = [h for h in new_raw_hosts if h not in raw_hosts]
                removed = [h for h in raw_hosts if h not in new_raw_hosts]
                
                if added or removed:
                    logger.info("Network changes detected, updating list of monitored devices")
                    
                    logger.info("Added: %s", added)
                    logger.info("Removed: %s", removed)
                    
                    raw_hosts = new_raw_hosts
                    await poller_manager.poll_devices(poller, raw_hosts)
            
            await poller_manager.poll_metrics(poller, snmp_analyzer)
            await asyncio.sleep(pool_cooldown)
            k = (k + 1) % reset_k 
            
    except asyncio.CancelledError:
        logger.info("Interrupt signal received; the asyncio loop was stopped")
    
    except Exception:
        logger.critical("NTA stops because of an error", exc_info=True)
        raise
    
    finally:
        logger.info("Graceful shutdown has begun")
        
        if packet_manager is not None:
            logger.info("Stopping packet analyzer manager")
            packet_manager.stop()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await packet_manager.start_loop_task
        
        if quarantine is not None:
            logger.info("Stopping quarantine (existing blocks stay on the devices)")
            await quarantine.stop()
        
        if mySniffer is not None:
            logger.info("Stopping listening on SPAN port")
            try:
                mySniffer.sniffer.stop()
            except Exception:
                pass
        
        if shared_queue is not None:
            logger.info("Flushing data exchange buffers")
            try:
                while True:
                    shared_queue.get_nowait()
            except queue.Empty:
                pass
            shared_queue.close()
            shared_queue.join_thread()
        
        logger.info("Closing database")
        await close_db()
        system_log.stop()
        logger.info("System resources released successfully")


if __name__ == "__main__":
    try:
        asyncio.run(start_app())
    
    except KeyboardInterrupt:
        logger.info("Closing NTA...")