# The ONE place every alert goes through - packet detectors and SNMP telemetry alike

import logging
import time
from collections import defaultdict
from datetime import datetime, timezone

from _DB.db_tools_async import store_log_async
from startup_config import ALERT_COOLDOWN_SEC, WARMUP_SEC

logger = logging.getLogger("NTA.AlertManager")
alert_logger = logging.getLogger("NTA.IDS")


class AlertManager:
    def __init__(self, source="packet_analysis", cooldown_sec=ALERT_COOLDOWN_SEC, warmup_sec=WARMUP_SEC,
                    store=True, log_alerts=True):
        self.source = source
        self.cooldown_sec = cooldown_sec
        self.warmup_sec = warmup_sec
        self.store = store
        self.log_alerts = log_alerts
        self.start_monotonic = time.monotonic()
        self.warmup_done = (warmup_sec <= 0)
        self.suppressed_in_warmup = 0
        self.last_sent = {}
        self.stats = defaultdict(int)          # alert type -> how many raised (for tests / thesis)

    def _in_warmup(self):
        if self.warmup_done:
            return False
        if time.monotonic() - self.start_monotonic < self.warmup_sec:
            return True
        self.warmup_done = True
        alert_logger.info("Warm-up (%ss) complete - baselines trained, alerting enabled "
                            "(suppressed %d start-up alert(s)).", self.warmup_sec, self.suppressed_in_warmup)
        return False

    def check_warmup(self):
        """Evaluate the warm-up timeout even when no alert is emitted, so the completion
        log fires on time (the flag flips in _in_warmup) instead of lazily at the first alert."""
        self._in_warmup()

    def accept(self, alert: dict) -> bool:
        if not alert.get("ignore_warmup") and self._in_warmup():
            self.suppressed_in_warmup += 1
            return False
        key = (alert["type"], alert.get("src_ip"), alert.get("ip"))
        now = alert.get("packet_time") or time.time()
        if now - self.last_sent.get(key, -1e12) < self.cooldown_sec:
            return False
        self.last_sent[key] = now
        self.stats[alert["type"]] += 1
        return True

    async def emit(self, alert: dict) -> bool:
        if not self.accept(alert):
            return False

        level = alert.get("threatLevel", "info")
        if self.log_alerts:
            log = alert_logger.critical if level == "critical" else alert_logger.warning
            log("%s | attacker %s (%s) -> %s", alert["type"], alert.get("src_ip") or "n/a",
                alert.get("src_mac") or "n/a", alert.get("ip"))

        if self.store:
            event = {
                "timestamp": datetime.now(timezone.utc),
                "type": alert["type"],
                "source": self.source,
                "threatLevel": level,
                "ip": alert.get("ip") or "0.0.0.0",
                "src_ip": alert.get("src_ip"),
                "src_mac": alert.get("src_mac"),
                "message": alert["message"],
            }
            try:
                alert["id"] = await store_log_async(event)      # lets the quarantine point to this alert
            except Exception:
                logger.exception("Failed to save alert")
        return True

    def prune(self, now):
        self.last_sent = {k: t for k, t in self.last_sent.items() if now - t < self.cooldown_sec}
