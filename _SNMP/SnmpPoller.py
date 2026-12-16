import asyncio
import logging
from pysnmp.hlapi.asyncio import (
    SnmpEngine, 
    CommunityData, 
    UdpTransportTarget, 
    ContextData, 
    ObjectType, 
    ObjectIdentity, 
    get_cmd
)
from startup_config import OIDS, VENDOR_MAP

logger = logging.getLogger("NTA.snmp")

class AsyncSNMPPoller:
    # Interface counters read for every port, in this order
    PORT_METRICS = ("ifDescr", "ifOperStatus", "ifInOctets", "ifOutOctets",
                    "ifInUcastPkts", "ifOutUcastPkts", "ifInErrors", "ifOutErrors")

    def __init__(self, communities=("public", "cisco", "admin"), port=161, timeout=2, retries=1):
        self.communities = list(communities)
        self.port = port
        self.timeout = timeout
        self.retries = retries
        self.engine = SnmpEngine()
        self.auth_cache = {}  

    async def get_device_identity(self, ip):
        for community in self.communities:
            response = await self._try_query(ip, community)
            if response:
                self.auth_cache[ip] = {
                    'community': community,
                    'transport': response['transport']
                }
                vendor = self._identify_vendor(response['sysDescr'])
                
                try:
                    if_count = int(response.get('ifNumber', 0))
                except ValueError:
                    if_count = 0
                
                engine_id = response.get('snmpEngineID')
                if not engine_id or 'No Such' in engine_id:
                    engine_id = None
                
                return {
                    'ip': ip,
                    'status': 'up',
                    'vendor': vendor,
                    'community': community,
                    'sysName': response['sysName'],
                    'sysDescr': response['sysDescr'],
                    'sysServices': response.get('sysServices', '0'),
                    'snmpEngineID': engine_id,
                    'ifNumber': if_count  
                }
        return {'ip': ip, 'status': 'down'}
    
    async def _try_query(self, ip, community):
        try:
            transport = await UdpTransportTarget.create(
                (ip, self.port), 
                timeout=self.timeout, 
                retries=self.retries
            )
            
            errorIndication, errorStatus, errorIndex, varBinds = await get_cmd(
                self.engine,
                CommunityData(community, mpModel=1),
                transport,
                ContextData(),
                ObjectType(ObjectIdentity(OIDS["base"]["sysName"])),
                ObjectType(ObjectIdentity(OIDS["base"]["sysDescr"])),
                ObjectType(ObjectIdentity(OIDS["base"]["sysServices"])),
                ObjectType(ObjectIdentity(OIDS["base"]["snmpEngineID"])),
                ObjectType(ObjectIdentity(OIDS["interfaces"]["ifNumber"])) 
            )
            
            if not errorIndication and not errorStatus:
                return {
                    'transport': transport,
                    'sysName': str(varBinds[0][1]),
                    'sysDescr': str(varBinds[1][1]),
                    'sysServices': str(varBinds[2][1]),
                    'snmpEngineID': varBinds[3][1].prettyPrint(),
                    'ifNumber': str(varBinds[4][1])
                }
        except Exception:
            pass
        return None

    def _identify_vendor(self, description):
        desc_lower = description.lower()
        for key, name in VENDOR_MAP.items():
            if key.lower() in desc_lower:
                return name
        return "Generic/Unknown"

    async def _query_single_port(self, transport, community, port_idx):
        query_objects = [ObjectType(ObjectIdentity(f"{OIDS['interfaces'][k]}.{port_idx}")) for k in self.PORT_METRICS]
        
        try:
            errorIndication, errorStatus, errorIndex, varBinds = await get_cmd(
                self.engine,
                CommunityData(community, mpModel=1),
                transport,
                ContextData(),
                *query_objects
            )
            if not errorIndication and not errorStatus:
                res_descr = varBinds[0][1].prettyPrint()
                if "No Such" in res_descr or not res_descr:
                    return None
                    
                return {
                    "port_idx": port_idx,
                    "data": {name: bind[1].prettyPrint() for name, bind in zip(self.PORT_METRICS, varBinds)}
                }
        except Exception:
            pass
        return None

    async def get_device_metrics(self, device_data):
        if not device_data or device_data.get('status') != 'up':
            return None
        
        ip = device_data['ip']
        vendor = device_data['vendor']
        if_count = device_data.get('ifNumber', 0) 
        
        if ip in self.auth_cache:
            transport = self.auth_cache[ip]['transport']
            community = self.auth_cache[ip]['community']
        else:
            community = device_data.get('community', 'public')
            try:
                transport = await UdpTransportTarget.create((ip, self.port), timeout=self.timeout, retries=self.retries)
                self.auth_cache[ip] = {'community': community, 'transport': transport}
            except Exception:
                return None
        
        results = {
            'ip': ip,
            'performance': {},
            'interfaces': []
        }
        
        # Downloading system metrics (CPU/RAM)
        vendor_metrics = OIDS["performance"].get(vendor, {})
        if vendor_metrics:
            metric_names = list(vendor_metrics.keys())
            query_objects = [ObjectType(ObjectIdentity(oid)) for oid in vendor_metrics.values()]
            try:
                errorIndication, errorStatus, errorIndex, varBinds = await get_cmd(
                    self.engine, CommunityData(community, mpModel=1), transport, ContextData(), *query_objects
                )
                if not errorIndication and not errorStatus:
                    for i in range(len(varBinds)):
                        val = varBinds[i][1].prettyPrint()
                        if "No Such" not in val:
                            results['performance'][metric_names[i]] = val
                        else:
                            results['performance'][metric_names[i]] = None
            except Exception as e:
                logger.error("CPU/RAM query failed for %s: %s", ip, e)
        
        # Generate base ports (1-24) for classic routers
        target_indices = list(range(1, min(if_count, 24) + 1))
        
        if "cisco" in vendor.lower():
            # NM-16ESW maps physical ports in slot 1 as indexes 101 to 116
            target_indices.extend(range(101, 117))
            # Sometimes management VLANs end up on high indexes (e.g. 5001 for Vlan1)
            target_indices.append(5001)
        
        target_indices = sorted(set(target_indices))
        
        # Query all potential ports at the same time
        port_tasks = [self._query_single_port(transport, community, idx) for idx in target_indices]
        port_results = await asyncio.gather(*port_tasks, return_exceptions=True)
        
        for port_res in port_results:
            # Ignore errors and empty responses from inactive indexes
            if not port_res or isinstance(port_res, Exception):
                continue
                
            p_idx = port_res["port_idx"]
            results['interfaces'].append({
                "if_number": p_idx,
                **port_res["data"]
            })
        
        return results