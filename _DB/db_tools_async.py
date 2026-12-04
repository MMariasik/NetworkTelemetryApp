from __future__ import annotations

import aiosqlite
import asyncio
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

logger = logging.getLogger("nta.db")

DEFAULT_DB_PATH = "_DB/NTA.db"


def now_iso() -> str:
    """Jedno, spójne źródło znacznika czasu: zawsze UTC, zawsze aware, zawsze ten sam format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _to_number(value) -> Optional[float]:
    """SNMP zwraca wszystko jako string (prettyPrint()); konwertujemy tam, gdzie się da,
    zamiast milcząco wrzucać tekst do kolumny REAL/INTEGER."""
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


class Database:
    """
    Cienka warstwa nad aiosqlite trzymająca JEDNO długożyjące połączenie (zamiast
    otwierania nowego pliku bazy przy każdym pojedynczym zapisie) i serializująca
    zapisy asyncio.Lock-iem — SQLite i tak akceptuje tylko jednego pisarza naraz,
    więc lepiej to zrobić jawnie niż liczyć na przypadek.
    """

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        self.db_path = db_path
        self._conn: Optional[aiosqlite.Connection] = None
        self._write_lock = asyncio.Lock()

    async def connect(self) -> "Database":
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self.db_path)
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute("PRAGMA synchronous=NORMAL;")
        await self._conn.execute("PRAGMA foreign_keys=ON;")  # bez tego FK nie są w ogóle pilnowane
        await self._create_schema()
        return self

    async def close(self):
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    async def _create_schema(self):
        await self._conn.executescript(
            """
            -- Rejestr urządzeń: asset inventory, punkt odniesienia dla alertów i telemetrii.
            CREATE TABLE IF NOT EXISTS devices (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                mac             TEXT UNIQUE,
                snmp_engine_id  TEXT UNIQUE,
                ip              TEXT NOT NULL,
                vendor          TEXT,
                device_type     TEXT,
                sys_name        TEXT,
                status          TEXT NOT NULL DEFAULT 'unknown'
                                    CHECK (status IN ('up', 'down', 'unknown')),
                first_seen      TEXT NOT NULL,
                last_seen       TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip);

            -- Log alertów IDS — jedyna tabela, którą silnik faktycznie czyta/interpretuje
            -- (progi i korelacje trzymane są w pamięci procesu, nie odczytywane stąd).
            CREATE TABLE IF NOT EXISTS alerts (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                ts            TEXT NOT NULL,
                alert_type    TEXT NOT NULL,
                source        TEXT NOT NULL,
                threat_level  TEXT NOT NULL
                                  CHECK (threat_level IN ('info', 'low', 'medium', 'high', 'critical')),
                device_id     INTEGER REFERENCES devices(id) ON DELETE SET NULL,
                target_ip     TEXT NOT NULL,
                message       TEXT NOT NULL,
                details       TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_ts     ON alerts(ts);
            CREATE INDEX IF NOT EXISTS idx_alerts_type   ON alerts(alert_type);
            CREATE INDEX IF NOT EXISTS idx_alerts_device ON alerts(device_id);

            -- Telemetria wydajnościowa, EAV-owo: device_id/ts/metric_name/value.
            -- Zamiast sztywnych kolumn per-vendor (co w oryginale dawało połowę NULL-i
            -- zależnie czy to Cisco czy Linux) — nowa metryka to nowy wiersz, nie migracja
            -- schematu. Nikt tu tego nie czyta w silniku; to pod zewnętrzne GUI.
            CREATE TABLE IF NOT EXISTS metrics (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id   INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                ts          TEXT NOT NULL,
                metric_name TEXT NOT NULL,
                value       REAL,
                UNIQUE(device_id, ts, metric_name)
            );
            CREATE INDEX IF NOT EXISTS idx_metrics_device_name_ts
                ON metrics(device_id, metric_name, ts);
            CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics(ts);

            -- Liczniki per-interfejs (ifTable) — baseline ruchu i błędów per port,
            -- pod wykresy w GUI (styl Arbor/Zabbix), nie pod analizę w silniku.
            CREATE TABLE IF NOT EXISTS interface_metrics (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id      INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                ts             TEXT NOT NULL,
                if_number      INTEGER NOT NULL,
                if_descr       TEXT,
                oper_status    TEXT,
                in_octets      INTEGER,
                out_octets     INTEGER,
                in_ucast_pkts  INTEGER,
                out_ucast_pkts INTEGER,
                in_errors      INTEGER,
                out_errors     INTEGER,
                UNIQUE(device_id, if_number, ts)
            );
            CREATE INDEX IF NOT EXISTS idx_ifmetrics_device_if_ts
                ON interface_metrics(device_id, if_number, ts);
            CREATE INDEX IF NOT EXISTS idx_ifmetrics_ts ON interface_metrics(ts);
            """
        )
        await self._conn.commit()

    # ---------------------------------------------------------------- devices

    async def upsert_device(
        self,
        ip: str,
        mac: Optional[str] = None,
        snmp_engine_id: Optional[str] = None,
        vendor: Optional[str] = None,
        device_type: Optional[str] = None,
        sys_name: Optional[str] = None,
        status: str = "unknown",
    ) -> Optional[int]:
        ts = now_iso()
        async with self._write_lock:
            device_id = None

            if mac:
                async with self._conn.execute(
                    "SELECT id FROM devices WHERE mac = ?", (mac,)
                ) as cur:
                    row = await cur.fetchone()
                    if row:
                        device_id = row[0]

            if device_id is None and snmp_engine_id:
                async with self._conn.execute(
                    "SELECT id FROM devices WHERE snmp_engine_id = ?", (snmp_engine_id,)
                ) as cur:
                    row = await cur.fetchone()
                    if row:
                        device_id = row[0]

            try:
                if device_id is not None:
                    await self._conn.execute(
                        """
                        UPDATE devices SET
                            ip = ?,
                            vendor = COALESCE(?, vendor),
                            device_type = COALESCE(?, device_type),
                            sys_name = COALESCE(?, sys_name),
                            status = ?,
                            last_seen = ?,
                            snmp_engine_id = COALESCE(snmp_engine_id, ?),
                            mac = COALESCE(mac, ?)
                        WHERE id = ?
                        """,
                        (ip, vendor, device_type, sys_name, status, ts,
                         snmp_engine_id, mac, device_id),
                    )
                else:
                    cur = await self._conn.execute(
                        """
                        INSERT INTO devices
                            (mac, snmp_engine_id, ip, vendor, device_type, sys_name,
                             status, first_seen, last_seen)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (mac, snmp_engine_id, ip, vendor, device_type, sys_name,
                         status, ts, ts),
                    )
                    device_id = cur.lastrowid

                await self._conn.commit()
            except Exception:
                logger.exception("Błąd zapisu urządzenia (ip=%s, mac=%s)", ip, mac)
                return None

            return device_id

    async def get_device_id_by_ip(self, ip: str) -> Optional[int]:
        async with self._conn.execute(
            "SELECT id FROM devices WHERE ip = ? ORDER BY last_seen DESC LIMIT 1", (ip,)
        ) as cur:
            row = await cur.fetchone()
            return row[0] if row else None

    # ----------------------------------------------------------------- alerts

    async def log_alert(
        self,
        alert_type: str,
        source: str,
        threat_level: str,
        target_ip: str,
        message: str,
        details: Optional[dict] = None,
        timestamp=None,
    ) -> None:
        if isinstance(timestamp, datetime):
            ts = timestamp.astimezone(timezone.utc).isoformat(timespec="seconds")
        else:
            ts = timestamp or now_iso()

        device_id = await self.get_device_id_by_ip(target_ip)

        async with self._write_lock:
            try:
                await self._conn.execute(
                    """
                    INSERT INTO alerts
                        (ts, alert_type, source, threat_level, device_id, target_ip,
                         message, details)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ts, alert_type, source, threat_level, device_id, target_ip,
                     message, json.dumps(details) if details else None),
                )
                await self._conn.commit()
            except Exception:
                logger.exception(
                    "Błąd zapisu alertu IDS (type=%s, ip=%s)", alert_type, target_ip
                )

    # ---------------------------------------------------------------- metrics

    async def store_metrics(
        self, ip: str, performance: Optional[dict], interfaces: Optional[list]
    ) -> None:
        if not performance and not interfaces:
            return

        device_id = await self.get_device_id_by_ip(ip)
        if device_id is None:
            logger.warning("store_metrics: nieznane urządzenie ip=%s, pomijam zapis", ip)
            return

        ts = now_iso()

        async with self._write_lock:
            try:
                if performance:
                    rows = [
                        (device_id, ts, name, _to_number(value))
                        for name, value in performance.items()
                        if value is not None
                    ]
                    if rows:
                        await self._conn.executemany(
                            """
                            INSERT OR IGNORE INTO metrics (device_id, ts, metric_name, value)
                            VALUES (?, ?, ?, ?)
                            """,
                            rows,
                        )

                if interfaces:
                    iface_rows = []
                    for iface in interfaces:
                        if_number = iface.get("if_number")
                        if if_number is None:
                            continue
                        iface_rows.append(
                            (
                                device_id, ts, if_number,
                                iface.get("ifDescr"),
                                iface.get("ifOperStatus"),
                                _to_number(iface.get("ifInOctets")),
                                _to_number(iface.get("ifOutOctets")),
                                _to_number(iface.get("ifInUcastPkts")),
                                _to_number(iface.get("ifOutUcastPkts")),
                                _to_number(iface.get("ifInErrors")),
                                _to_number(iface.get("ifOutErrors")),
                            )
                        )
                    if iface_rows:
                        await self._conn.executemany(
                            """
                            INSERT OR IGNORE INTO interface_metrics
                                (device_id, ts, if_number, if_descr, oper_status,
                                 in_octets, out_octets, in_ucast_pkts, out_ucast_pkts,
                                 in_errors, out_errors)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            iface_rows,
                        )

                await self._conn.commit()
            except Exception:
                logger.exception("Błąd zapisu telemetrii dla %s", ip)

_db: Optional[Database] = None


async def init_db(db_path: str = DEFAULT_DB_PATH) -> Database:
    global _db
    _db = await Database(db_path).connect()
    return _db


async def store_device_async(ip: str, general_info: Optional[dict] = None):
    general_info = general_info or {}
    if _db is None:
        logger.error("store_device_async wywołane przed init_db()")
        return
    await _db.upsert_device(
        ip=ip,
        mac=general_info.get("mac"),
        snmp_engine_id=general_info.get("snmpEngineID"),
        vendor=general_info.get("vendor"),
        device_type=general_info.get("device_type"),
        sys_name=general_info.get("sysName"),
        status=general_info.get("status", "unknown"),
    )


async def store_log_async(event_data: dict):
    if _db is None:
        logger.error("store_log_async wywołane przed init_db()")
        return
    await _db.log_alert(
        alert_type=event_data.get("type", "UNKNOWN"),
        source=event_data.get("source", "unknown"),
        threat_level=event_data.get("threatLevel", "info"),
        target_ip=event_data.get("ip", "0.0.0.0"),
        message=event_data.get("message", ""),
        details=event_data.get("details"),
        timestamp=event_data.get("timestamp"),
    )


async def store_full_metrics_async(ip: str, performance: dict, interfaces: list):
    if _db is None:
        logger.error("store_full_metrics_async wywołane przed init_db()")
        return
    await _db.store_metrics(ip=ip, performance=performance, interfaces=interfaces)