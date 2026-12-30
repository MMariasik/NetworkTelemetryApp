import aiosqlite
import asyncio
import logging
from datetime import datetime, timezone

DB_PATH = "_DB/NTA.db"

_db: aiosqlite.Connection | None = None
_db_lock = asyncio.Lock()

logger = logging.getLogger("NTA.db")


async def get_db() -> aiosqlite.Connection:
    global _db
    if _db is None:
        async with _db_lock:
            if _db is None:
                conn = await aiosqlite.connect(DB_PATH)
                await conn.execute("PRAGMA journal_mode=WAL;")
                await conn.execute("PRAGMA synchronous=NORMAL;")
                _db = conn
    return _db


async def close_db():
    global _db
    if _db is not None:
        try:
            await _db.commit()
            await _db.close()
        except Exception as e:
            logger.error("Failed to close the database: %s", e)
        finally:
            _db = None


async def init_db():
    db = await get_db()

    await db.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            ip TEXT PRIMARY KEY, vendor TEXT, device_type TEXT,
            sys_name TEXT, status TEXT, last_seen TIMESTAMP,
            mac TEXT, known INTEGER
        )
    """)
    await db.execute("""
        CREATE TABLE IF NOT EXISTS ids_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TIMESTAMP,
            alert_type TEXT, source TEXT, threat_level TEXT,
            target_ip TEXT, message TEXT,
            src_ip TEXT, src_mac TEXT
        )
    """)
    # Migration of older databases created before the attacker columns existed
    async with db.execute("PRAGMA table_info(ids_alerts)") as cursor:
        alert_columns = {row[1] for row in await cursor.fetchall()}
    for column in ("src_ip", "src_mac"):
        if column not in alert_columns:
            await db.execute(f"ALTER TABLE ids_alerts ADD COLUMN {column} TEXT")
    # Same for device tables created before the MAC / known columns existed
    async with db.execute("PRAGMA table_info(devices)") as cursor:
        device_columns = {row[1] for row in await cursor.fetchall()}
    for column, sql_type in (("mac", "TEXT"), ("known", "INTEGER")):
        if column not in device_columns:
            await db.execute(f"ALTER TABLE devices ADD COLUMN {column} {sql_type}")
    await db.execute("""
        CREATE TABLE IF NOT EXISTS performance_metrics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            timestamp TIMESTAMP,
            cpu_5sec REAL, cpu_1min REAL, cpu_5min REAL,
            mem_pool_processor_used REAL, mem_pool_io_used REAL,
            cpu_load_1m REAL, cpu_load_5m REAL,
            cpu_user REAL, cpu_system REAL, cpu_idle REAL,
            ram_total REAL, ram_free REAL, ram_cached REAL, ram_buffered REAL,
            swap_total REAL, swap_free REAL,
            total_processes INTEGER, tcp_in_errors INTEGER,
            FOREIGN KEY(ip) REFERENCES devices(ip)
        )
    """)
    await db.execute("""
        CREATE TABLE IF NOT EXISTS interface_metrics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            timestamp TIMESTAMP,
            if_number INTEGER,
            if_descr TEXT,
            oper_status TEXT,
            in_octets INTEGER, out_octets INTEGER,
            in_ucast_pkts INTEGER, out_ucast_pkts INTEGER,
            in_errors INTEGER, out_errors INTEGER,
            FOREIGN KEY(ip) REFERENCES devices(ip)
        )
    """)
    await db.commit()


async def store_device_async(ip: str, general_info: dict = None):
    """Insert or update a device. Fields missing in general_info (e.g. a status-only update)
    keep their previous value instead of being overwritten with NULL."""
    db = await get_db()
    info = general_info or {}
    now = datetime.now(timezone.utc).isoformat()

    await db.execute("""
        INSERT INTO devices (ip, vendor, device_type, sys_name, status, last_seen)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(ip) DO UPDATE SET
            vendor=COALESCE(excluded.vendor, devices.vendor),
            device_type=COALESCE(excluded.device_type, devices.device_type),
            sys_name=COALESCE(excluded.sys_name, devices.sys_name),
            status=excluded.status,
            last_seen=excluded.last_seen
    """, (ip, info.get("vendor"), info.get("device_type"), info.get("sysName"),
            info.get("status", "unknown"), now))
    await db.commit()


async def store_inventory_async(devices: list):
    """Save the (ip, mac, known) entries found by the ARP scan. known: 1 / 0, None = no KNOWN_DEVICES list.
    SNMP fields and the status of a device are left untouched."""
    try:
        db = await get_db()
        now = datetime.now(timezone.utc).isoformat()
        await db.executemany("""
            INSERT INTO devices (ip, mac, known, status, last_seen) VALUES (?, ?, ?, 'unknown', ?)
            ON CONFLICT(ip) DO UPDATE SET
                mac=excluded.mac, known=excluded.known, last_seen=excluded.last_seen
        """, [(ip, mac, known, now) for ip, mac, known in devices])
        await db.commit()
    except asyncio.CancelledError:
        raise
    except Exception as e:
        logger.error("Failed to store the device inventory: %s", e)


async def store_log_async(event_data: dict):
    """Returns the id of the saved alert, None = not saved"""
    try:
        db = await get_db()

        ts = event_data.get("timestamp")
        if isinstance(ts, datetime):
            ts_str = ts.isoformat()
        else:
            ts_str = str(ts) if ts else datetime.now(timezone.utc).isoformat()

        cursor = await db.execute("""
            INSERT INTO ids_alerts (timestamp, alert_type, source, threat_level, target_ip, message, src_ip, src_mac)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            ts_str,
            event_data.get("type", "UNKNOWN"),
            event_data.get("source", "unknown"),
            event_data.get("threatLevel", "info"),
            event_data.get("ip", "0.0.0.0"),
            event_data.get("message", ""),
            event_data.get("src_ip"),
            event_data.get("src_mac")
        ))
        await db.commit()
        return cursor.lastrowid
    except asyncio.CancelledError:
        raise
    except Exception as e:
        logger.error("Failed to store IDS alert: %s", e)


async def store_full_metrics_async(ip: str, performance: dict, interfaces: list):
    if not performance and not interfaces:
        return

    now = datetime.now(timezone.utc).isoformat()

    try:
        db = await get_db()

        if performance:
            await db.execute("""
                INSERT INTO performance_metrics (
                    ip, timestamp, cpu_5sec, cpu_1min, cpu_5min, mem_pool_processor_used, mem_pool_io_used,
                    cpu_load_1m, cpu_load_5m, cpu_user, cpu_system, cpu_idle,
                    ram_total, ram_free, ram_cached, ram_buffered, swap_total, swap_free,
                    total_processes, tcp_in_errors
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                ip, now,
                performance.get("cpu_5sec"), performance.get("cpu_1min"), performance.get("cpu_5min"),
                performance.get("mem_pool_processor_used"), performance.get("mem_pool_io_used"),
                performance.get("cpu_load_1m"), performance.get("cpu_load_5m"),
                performance.get("cpu_user"), performance.get("cpu_system"), performance.get("cpu_idle"),
                performance.get("ram_total"), performance.get("ram_free"),
                performance.get("ram_cached"), performance.get("ram_buffered"),
                performance.get("swap_total"), performance.get("swap_free"),
                performance.get("total_processes"), performance.get("tcp_in_errors")
            ))

        if interfaces:
            iface_records = [
                (
                    ip, now,
                    iface.get("if_number"),
                    iface.get("ifDescr"),
                    iface.get("ifOperStatus"),
                    iface.get("ifInOctets"),
                    iface.get("ifOutOctets"),
                    iface.get("ifInUcastPkts"),
                    iface.get("ifOutUcastPkts"),
                    iface.get("ifInErrors"),
                    iface.get("ifOutErrors"),
                )
                for iface in interfaces
            ]

            await db.executemany("""
                INSERT INTO interface_metrics (
                    ip, timestamp, if_number, if_descr, oper_status,
                    in_octets, out_octets, in_ucast_pkts, out_ucast_pkts,
                    in_errors, out_errors
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, iface_records)

        await db.commit()
    except asyncio.CancelledError:
        raise
    except Exception as e:
        logger.error("Failed to store metrics for %s: %s", ip, e)