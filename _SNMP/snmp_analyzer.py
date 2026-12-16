"""
Rules on SNMP telemetry (CPU / RAM / processes / interfaces) of the monitored devices.
Every alert goes through the shared AlertManager (same log format, cooldown and DB write
as the packet detectors), with source = "snmp".
"""
import asyncio
from collections import defaultdict

from _Alerts.AlertManager import AlertManager


def snmp_alert(alert_type, level, ip, message):
    """Alert about a monitored device - the device itself is the target, the attacker is unknown"""
    return {
        "type": alert_type,
        "threatLevel": level,
        "src_ip": None,
        "src_mac": None,
        "ip": ip,
        "message": message,
        "packet_time": None,              # SNMP has no packet clock -> AlertManager uses now
    }


def number(values: dict, key, cast=float):
    """Metric value as a number, None if missing or 'No Such ...'"""
    try:
        return cast(values[key])
    except (KeyError, TypeError, ValueError):
        return None


class SNMPTelemetryAnalyzer:
    def __init__(self, alerts: AlertManager = None):
        # SNMP is polled every few seconds and has no start-up burst -> no warm-up needed
        self.alerts = alerts or AlertManager(source="snmp", warmup_sec=0)
        self.states = defaultdict(lambda: {"performance": {}, "interfaces": {}})

    async def analyze_metrics(self, metrics: dict):
        if not metrics or "ip" not in metrics:
            return

        ip = metrics["ip"]
        await asyncio.gather(
            self._analyze_performance(ip, metrics.get("performance", {})),
            self._analyze_interfaces(ip, metrics.get("interfaces", []))
        )

    async def _emit_all(self, alerts):
        for alert in alerts:
            await self.alerts.emit(alert)

    async def _analyze_performance(self, ip: str, perf: dict):
        if not perf:
            return
        prev_perf = self.states[ip]["performance"]

        if "cpu_load_1m" in perf:
            await self._emit_all(self._linux_rules(ip, perf, prev_perf))
        elif "cpu_5sec" in perf:
            await self._emit_all(self._cisco_rules(ip, perf, prev_perf))

        self.states[ip]["performance"] = perf

    @staticmethod
    def _linux_rules(ip, perf, prev_perf):
        alerts = []
        load_1m = number(perf, "cpu_load_1m")
        total_procs = number(perf, "total_processes", int)

        # Fork-bomb / scripted DoS
        if (total_procs is not None and total_procs > 2000) or (load_1m is not None and load_1m > 12.0):
            alerts.append(snmp_alert("RESOURCE_EXHAUSTION", "critical", ip,
                f"The device is running an unusually large number of processes "
                f"({total_procs} processes, load average: {load_1m}). "
                f"This may indicate a resource exhaustion attack or a malfunctioning application."))

        # Aggressive RAM starvation (cache and buffers count as free - the kernel releases them)
        ram_total = number(perf, "ram_total", int)
        ram_free = number(perf, "ram_free", int)
        if ram_total and ram_free is not None:
            ram_cached = number(perf, "ram_cached", int) or 0
            ram_buffered = number(perf, "ram_buffered", int) or 0
            used_percent = (ram_total - ram_free - ram_cached - ram_buffered) / ram_total * 100
            if used_percent > 90.0 or (ram_free + ram_cached) < 55000:
                swap_now, swap_before = number(perf, "swap_free", int), number(prev_perf, "swap_free", int)
                swapping = swap_now is not None and swap_before is not None and swap_now < swap_before
                alerts.append(snmp_alert("RESOURCE_STARVATION", "critical", ip,
                    f"The device is running out of memory. RAM usage is {used_percent:.1f}% "
                    f"with only {ram_free // 1024} MB of free memory remaining. "
                    f"Disk swapping is currently {'active' if swapping else 'inactive'}. "
                    f"This may indicate a resource exhaustion attack or a malfunctioning application."))
        return alerts

    @staticmethod
    def _cisco_rules(ip, perf, prev_perf):
        alerts = []
        cpu_5s = number(perf, "cpu_5sec", int)
        if cpu_5s is None:
            return alerts

        # Control plane exhaustion
        if cpu_5s > 60:
            alerts.append(snmp_alert("CONTROL_PLANE_EXHAUSTION", "critical", ip,
                f"The network device is under very high processing load. "
                f"CPU usage has reached {cpu_5s}% on the last measurement. "
                f"This may affect network stability and cause delays or packet loss."))

        # Buffer overflow / process memory leak: memory grows while the CPU is quiet
        mem_now = number(perf, "mem_pool_processor_used", int)
        mem_before = number(prev_perf, "mem_pool_processor_used", int)
        if mem_now is not None and mem_before is not None:
            mem_delta = mem_now - mem_before
            if mem_delta > 12_000_000 and cpu_5s < 15:
                alerts.append(snmp_alert("MEMORY_LEAK_SUSPECTED", "high", ip,
                    f"Unusual memory usage increase detected on the device. Processor memory usage "
                    f"has grown by approximately {mem_delta / 1_000_000:.2f} MB since the previous poll "
                    f"while CPU usage remains low ({cpu_5s}%). "
                    f"This may indicate a memory leak or abnormal process behavior."))
        return alerts

    async def _analyze_interfaces(self, ip: str, interfaces: list):
        alerts = []
        previous = self.states[ip]["interfaces"]
        current = {}

        for iface in interfaces:
            if_num = number(iface, "if_number", int)
            out_bytes = number(iface, "ifOutOctets", int)
            if if_num is None or out_bytes is None:
                continue
            if_descr = iface.get("ifDescr", f"Port-{if_num}")
            oper_status = iface.get("ifOperStatus")
            prev_iface = previous.get(if_num)

            if prev_iface:
                # Link flapping (sabotage / interface failure)
                if prev_iface["status"] != oper_status:
                    alerts.append(snmp_alert("LINK_FLAPPING", "medium", ip,
                        f"Network interface '{if_descr}' is changing its status frequently. "
                        f"It switched from '{prev_iface['status']}' to '{oper_status}'. "
                        f"This may cause temporary network interruptions or instability."))

                # Data exfiltration / tunnelling (unnatural outbound traffic increase)
                delta_out = out_bytes - prev_iface["out_bytes"]
                if delta_out > 15_000_000 and "lo" not in if_descr.lower():
                    alerts.append(snmp_alert("ANOMALOUS_OUTBOUND_TRAFFIC", "high", ip,
                        f"Unusually high outgoing network traffic detected on interface '{if_descr}'. "
                        f"Approximately {delta_out / 1_000_000:.2f} MB of data was sent in a short period. "
                        f"This may indicate large data transfer or possible unauthorized data movement."))

            current[if_num] = {"status": oper_status, "out_bytes": out_bytes}

        self.states[ip]["interfaces"] = current
        await self._emit_all(alerts)
