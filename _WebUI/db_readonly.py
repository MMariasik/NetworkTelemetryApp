import os
import sqlite3
from datetime import datetime, timedelta, timezone

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DB = os.path.join(REPO_DIR, "_DB", "NTA.db")


class ReadOnlyDB:
    def __init__(self, path=None):
        self.path = os.path.abspath(path or DEFAULT_DB)

    def exists(self):
        return os.path.exists(self.path)

    def _connect(self):
        conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=2)
        conn.execute("PRAGMA query_only = ON")
        conn.row_factory = sqlite3.Row
        return conn

    def query(self, sql, params=(), limit=None):
        if not self.exists():
            return []
        conn = self._connect()
        try:
            cur = conn.execute(sql, params)
            rows = cur.fetchmany(limit) if limit else cur.fetchall()
            return [dict(r) for r in rows]
        except sqlite3.OperationalError as e:
            if "no such table" in str(e) or "no such column" in str(e):
                return []                     # engine has not created it yet
            raise
        finally:
            conn.close()

    def one(self, sql, params=()):
        rows = self.query(sql, params, limit=1)
        return rows[0] if rows else None

    def count(self, sql, params=()):
        return (self.one(sql, params) or {}).get("n") or 0

    # ------------------------------------------------------------ alerts
    def alerts(self, limit=50, offset=0, alert_type=None, level=None, ip=None, since=None):
        where, params = [], []
        if alert_type:
            where.append("alert_type = ?"); params.append(alert_type)
        if level:
            where.append("threat_level = ?"); params.append(level)
        if ip:
            where.append("(src_ip = ? OR target_ip = ?)"); params += [ip, ip]
        if since:
            where.append("timestamp >= ?"); params.append(since)
        sql = "SELECT * FROM ids_alerts"
        if where:
            sql += " WHERE " + " AND ".join(where)
        total = self.count(sql.replace("SELECT *", "SELECT COUNT(*) AS n", 1), params)
        rows = self.query(sql + " ORDER BY id DESC LIMIT ? OFFSET ?", params + [min(limit, 500), offset])
        return rows, total

    def alert(self, alert_id):
        return self.one("SELECT * FROM ids_alerts WHERE id = ?", (alert_id,))

    def alert_types(self):
        return [r["alert_type"] for r in self.query("SELECT DISTINCT alert_type FROM ids_alerts ORDER BY 1")]

    def alerts_by_type(self, since):
        return self.query("SELECT alert_type, COUNT(*) AS n FROM ids_alerts WHERE timestamp >= ? "
                            "GROUP BY alert_type ORDER BY n DESC LIMIT 20", (since,))

    def alerts_by_level(self, since):
        return self.query("SELECT threat_level, COUNT(*) AS n FROM ids_alerts WHERE timestamp >= ? "
                            "GROUP BY threat_level", (since,))

    def alerts_timeline(self, since, bucket):
        """Alert counts per time bucket: 'minute', 'hour' or 'day' (prefix of the ISO timestamp)"""
        length = {"minute": 16, "hour": 13, "day": 10}[bucket]
        return self.query("SELECT substr(timestamp, 1, ?) AS t, COUNT(*) AS n FROM ids_alerts "
                            "WHERE timestamp >= ? GROUP BY t ORDER BY t LIMIT 2000", (length, since))

    def top_sources(self, since, limit=10):
        return self.query("SELECT src_ip, COUNT(*) AS n FROM ids_alerts WHERE timestamp >= ? AND src_ip IS NOT NULL "
                            "AND src_ip != '' GROUP BY src_ip ORDER BY n DESC LIMIT ?", (since, limit))

    def last_alert(self):
        return self.one("SELECT * FROM ids_alerts ORDER BY id DESC LIMIT 1")

    def total_alerts(self):
        return self.count("SELECT COUNT(*) AS n FROM ids_alerts")

    # ------------------------------------------------------------ inventory and metrics
    def devices(self):
        return self.query("SELECT * FROM devices ORDER BY ip LIMIT 1000")

    def device_counts(self):
        return {r["status"]: r["n"] for r in
                self.query("SELECT status, COUNT(*) AS n FROM devices GROUP BY status")}

    def performance(self, ip, since, limit=5000):
        return self.query("SELECT * FROM performance_metrics WHERE ip = ? AND timestamp >= ? "
                            "ORDER BY timestamp LIMIT ?", (ip, since, limit))

    def interfaces(self, ip, since, limit=20000):
        return self.query("SELECT * FROM interface_metrics WHERE ip = ? AND timestamp >= ? "
                            "ORDER BY timestamp LIMIT ?", (ip, since, limit))

    def metric_devices(self):
        return [r["ip"] for r in self.query("SELECT DISTINCT ip FROM performance_metrics "
                                            "UNION SELECT DISTINCT ip FROM interface_metrics ORDER BY 1")]


def iso_since(hours):
    # ISO timestamp `hours` ago in UTC, comparable as text with the stored ISO strings
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).replace(tzinfo=None).isoformat()


def short_ts(ts):
    # Stored UTC ISO time -> local time of this machine for display
    if not ts:
        return ""
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return str(ts)[:19].replace("T", " ")
    if dt.tzinfo is None:                      # old rows without an offset are UTC too
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")
