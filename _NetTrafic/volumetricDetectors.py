"""
Volumetric (aggregate) detectors: they look at the traffic as a whole, not at one attacker.

They catch what the per-source detectors in iotDetectors.py cannot: a distributed attack
where every single bot stays below the per-source thresholds, but the sum is a flood.
The alert therefore names no attacker (src_ip / src_mac = None).

Same interface as every other detector (process(pkt) -> list of alerts) and the same clock:
the packet timestamp. Time windows are closed when the first packet of the NEXT window
arrives, so the code works identically on live traffic and on replayed PCAP files.
"""
from collections import deque

from _NetTrafic.iotDetectors import Detector, T, make_alert


def aggregate_alert(alert_type, level, now, message):
    """Alert about the traffic as a whole: make_alert() on an empty packet gives
    src_ip = src_mac = None (no single attacker) and target 0.0.0.0"""
    return make_alert(alert_type, level, {"packet_time": now}, message)


class VolumetricSpikeDetector(Detector):
    """Sudden traffic spike: packets per second in the short window are many times higher
    than the long-term average (formerly MovingAverageDetector)."""
    name = "volumetric_spike"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.long_window = T["volume_long_window"]
        self.short_window = T["volume_short_window"]
        self.multiplier = T["volume_multiplier"]
        self.min_baseline_pps = T["volume_min_baseline_pps"]
        self.buckets = deque()                # [second, packets in that second]
        self.long_total = 0                   # packets in all buckets (running sum)
        self.start = None                     # first second seen
        self.alerting = False                 # hysteresis: one alert per spike

    def process(self, pkt):
        now = pkt["packet_time"]
        second = int(now)
        if self.start is None:
            self.start = second
        alerts = []
        # A new second started -> the previous ones are complete, evaluate them
        if self.buckets and second > self.buckets[-1][0]:
            alerts = self._evaluate(second, now)
        if self.buckets and self.buckets[-1][0] == second:
            self.buckets[-1][1] += 1
        else:
            self.buckets.append([second, 1])
        self.long_total += 1
        return alerts

    def _evaluate(self, second, now):
        # Drop seconds that fell out of the long window
        while self.buckets and self.buckets[0][0] < second - self.long_window:
            self.long_total -= self.buckets.popleft()[1]
        short_total = sum(count for sec, count in self.buckets if sec >= second - self.short_window)

        # Until the long window is full, divide by the time actually observed
        effective_long = max(1.0, min(self.long_window, second - self.start))
        avg_long_pps = self.long_total / effective_long
        avg_short_pps = short_total / self.short_window

        spike = avg_long_pps > self.min_baseline_pps and avg_short_pps > avg_long_pps * self.multiplier
        if not spike:
            self.alerting = False
            return []
        if self.alerting:
            return []
        self.alerting = True
        return [aggregate_alert("VOLUMETRIC_DDOS_DETECTED", "high", now,
            f"Volumetric traffic anomaly detected. Current traffic rate is {avg_short_pps:.1f} PPS, "
            f"which exceeds the baseline rate of {avg_long_pps:.1f} PPS by a factor of "
            f"{self.multiplier:.2f}. This indicates a sudden surge in network traffic volume, "
            f"which may represent a distributed denial-of-service attack or burst traffic event.")]


class TrafficStructureDetector(Detector):
    """TCP traffic structure in fixed windows (formerly StructuralAnomalyDetector):
    - SYN/ACK asymmetry: many connection attempts the server does not answer (SYN flood)
    - SYN volume: huge number of SYNs even when the server still answers them
    - source dispersion: most packets come from different IPs (botnet / spoofed DDoS)"""
    name = "traffic_structure"

    def __init__(self, netmap):
        super().__init__(netmap)
        self.window = T["structure_window"]
        self.current = None                   # index of the window being counted
        self._reset()
        # hysteresis per condition: alert once, re-arm when the condition clears
        self.alerting = {"asymmetry": False, "volume": False, "dispersion": False}

    def _reset(self):
        self.syn = 0
        self.ack = 0
        self.total = 0
        self.sources = set()

    def process(self, pkt):
        now = pkt["packet_time"]
        index = int(now // self.window)
        alerts = []
        if self.current is None:
            self.current = index
        elif index != self.current:
            alerts = self._evaluate(now)      # the previous window is complete
            self._reset()
            self.current = index
        if pkt.get("protocol") == "TCP" and pkt.get("src_ip"):
            self.total += 1
            self.sources.add(pkt["src_ip"])
            flags = pkt.get("tcp_flags") or ""
            if "S" in flags:
                self.syn += 1
            if "A" in flags:
                self.ack += 1
        return alerts

    def _once(self, condition, active):
        """True only on the first window in which the condition holds"""
        if not active:
            self.alerting[condition] = False
            return False
        if self.alerting[condition]:
            return False
        self.alerting[condition] = True
        return True

    def _evaluate(self, now):
        if self.total == 0:
            for condition in self.alerting:
                self.alerting[condition] = False
            return []
        alerts = []
        ratio = self.syn / self.ack if self.ack else float("inf")
        enough_syn = self.syn >= T["syn_flood_min_syn"]

        asymmetry = enough_syn and ratio > T["syn_ack_max_ratio"]
        if self._once("asymmetry", asymmetry):
            alerts.append(aggregate_alert("SYN_FLOOD_DETECTED", "high", now,
                f"A possible SYN Flood attack has been detected. The observed SYN/ACK ratio is "
                f"{ratio:.2f}, with {self.syn} SYN packets recorded during the {self.window}s "
                f"monitoring interval. This indicates that the server may be receiving a large "
                f"number of connection requests without corresponding acknowledgements, which can "
                f"lead to resource exhaustion and denial of service."))

        # Only when the ratio looks normal - otherwise it is already the alert above
        volume = not asymmetry and self.syn > T["syn_flood_high_volume"]
        if self._once("volume", volume):
            alerts.append(aggregate_alert("SYN_FLOOD_HIGH_VOLUME", "high", now,
                f"A high-volume SYN Flood attack may be in progress. The detector observed "
                f"{self.syn} SYN packets during the last {self.window}s interval. Although the "
                f"SYN/ACK ratio remains within normal limits ({ratio:.2f}), the unusually high "
                f"number of connection requests suggests an aggressive flood of TCP SYN packets "
                f"that may exhaust network or server resources."))

        dispersion_ratio = len(self.sources) / self.total
        dispersion = self.total > T["ddos_min_packets"] and dispersion_ratio > T["ddos_unique_src_ratio"]
        if self._once("dispersion", dispersion):
            alerts.append(aggregate_alert("DISTRIBUTED_DENIAL_OF_SERVICE", "critical", now,
                f"Potential distributed denial-of-service attack detected. Unique source IP "
                f"addresses accounted for {dispersion_ratio * 100:.1f}% of the observed TCP traffic "
                f"during the {self.window}s interval, with a total of {self.total} packets. This "
                f"high level of source diversity indicates that the traffic may originate from "
                f"multiple coordinated hosts or a botnet."))
        return alerts


VOLUMETRIC_DETECTORS = [VolumetricSpikeDetector, TrafficStructureDetector]
