import asyncio
import logging

from _DB import signatures
from _DB.db_tools_async import store_device_async, store_full_metrics_async

logger = logging.getLogger("NTA.snmp.poller")

monitored_devices = {}

def resolve_device_type(sys_descr, known_signatures):
    sys_descr = sys_descr.lower()
    for key, value in known_signatures:
        if key.lower() in sys_descr:
            return value


class PollerManager:
    def __init__(self):
        self.signatures = []

    async def _load_signatures(self):
        try:
            self.signatures = await asyncio.to_thread(signatures.load)
        except Exception as e:
            logger.error("Cannot read device signatures, the previous ones stay in use: %s", e)

    async def update_device_types(self):
        # Takes over signatures changed with `python3 -m _DB.signatures` while NTA is running
        await self._load_signatures()
        for ip, data in list(monitored_devices.items()):
            device_type = resolve_device_type(data['sysDescr'], self.signatures)
            # A device whose signature was removed keeps its type until the next start
            if device_type and device_type != data['device_type']:
                data['device_type'] = device_type
                logger.info("Device type of %s: %s", ip, device_type)
                await store_device_async(ip=ip, general_info=data)

    async def poll_devices(self, poller, raw_hosts):
        await self._load_signatures()
        discovery_tasks = [poller.get_device_identity(host['ip']) for host in raw_hosts]
        discovered_data = await asyncio.gather(*discovery_tasks)
            
        seen_engines = {
            dev.get('snmpEngineID') 
            for dev in monitored_devices.values() 
            if dev.get('snmpEngineID')
        }
        
        for data in discovered_data:
            if data['status'] == 'up':
                engine_id = data.get('snmpEngineID')
                
                # If this EngineID is already in monitoring, we skip this IP address
                if engine_id and engine_id in seen_engines:
                    logger.info("Skipped duplicate: %s (same EngineID: %s)", data['ip'], engine_id)
                    continue
                
                if engine_id:
                    seen_engines.add(engine_id)
                
                data.update({'device_type': resolve_device_type(data['sysDescr'], self.signatures)})
                if data['device_type'] is None:
                    logger.info("Unknown type of device %s, its description: \"%s\". To add it: sudo "
                                "./NTA/bin/python3 -m _DB.signatures add \"part of the description\" Type",
                                data['ip'], " ".join(data['sysDescr'].split()))
                monitored_devices[data['ip']] = data
                logger.info("Added to monitor: %s [%s]", data['ip'], data['vendor'])
                await store_device_async(ip=data["ip"], general_info=data)
            else:
                logger.warning("Device %s is unavailable (status: %s)", data['ip'], data['status'])
                await store_device_async(ip=data["ip"], general_info={"status": data['status']})

    def debug_print_device_info(self, ip, result):
        logger.debug("=== ALL DEVICE METRICS: %s ===", ip)
        device_info = monitored_devices.get(ip, {})
        logger.debug("[BASE INFO] Name: %s, Vendor: %s, Type: %s, Engine ID: %s", device_info.get('sysName'), device_info.get('vendor'), device_info.get('device_type'), device_info.get('snmpEngineID'))
        logger.debug("[PERFORMANCE]: %s", result.get('performance'))
        logger.debug("[INTERFACES] (Collected: %d):", len(result.get('interfaces', [])))
        for iface in result.get("interfaces", []):
            if_num = iface.get('if_number')
            if_descr = iface.get('ifDescr', 'Unknown')
            status = iface.get('ifOperStatus', 'Unknown')
            
            in_bytes = iface.get('ifInOctets', '0')
            out_bytes = iface.get('ifOutOctets', '0')
            in_pkts = iface.get('ifInUcastPkts', '0')
            out_pkts = iface.get('ifOutUcastPkts', '0')
            in_errs = iface.get('ifInErrors', '0')
            out_errs = iface.get('ifOutErrors', '0')
            
            logger.debug(
                "    - Port %s (%s) -> Status: %s | Rx: %sB (%s pkts), Errors: %s | "
                "Tx: %sB (%s pkts), Errors: %s",
                if_num, if_descr, status, in_bytes, in_pkts, in_errs, out_bytes, out_pkts, out_errs
            )

    async def poll_metrics(self, poller, snmp_analyzer=None):
        if not monitored_devices:
            logger.warning("No monitored devices")
            return
            
        await self.update_device_types()
        logger.info("Downloading performance metrics for monitored devices")
        
        devices_snapshot = list(monitored_devices.items())
        metric_tasks = [poller.get_device_metrics(data) for _, data in devices_snapshot]
        metrics_results = await asyncio.gather(*metric_tasks, return_exceptions=True)
        
        analysis_tasks = []
        
        for (ip, _), result in zip(devices_snapshot, metrics_results):
            if isinstance(result, Exception):
                logger.error("Error polling %s: %s", ip, result)
                await store_device_async(ip=ip, general_info={"status": "down"})
                continue
            
            if result:
                await store_device_async(ip=ip, general_info={"status": "up"})
                
                await store_full_metrics_async(
                    ip=ip,
                    performance=result.get("performance", {}),
                    interfaces=result.get("interfaces", [])
                )
                
                self.debug_print_device_info(ip, result)
                
                if snmp_analyzer:
                    task = asyncio.create_task(snmp_analyzer.analyze_metrics(result))
                    analysis_tasks.append(task)
            else:
                await store_device_async(ip=ip, general_info={"status": "down"})
        
        if analysis_tasks:
            await asyncio.gather(*analysis_tasks, return_exceptions=True)
        
        logger.info("End of performance metrics download")