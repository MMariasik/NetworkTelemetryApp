# Tables of the quarantine. `quarantine` is the source of truth about what should be blocked:
#   observed - only noted (QUARANTINE_MODE = "observe"), nothing was blocked
#   pending  - should be blocked, not yet confirmed by all devices
#   blocked  - confirmed on all devices
#   released - taken off by a human
from datetime import datetime, timezone

from _DB.db_tools_async import get_db

ACTIVE = "('pending', 'blocked')"
COLUMNS = "id, ip, mac, status, alert_type, message, identity, created_at, blocked_at, latency_ms, released_at, alert_id"


def _now():
    return datetime.now(timezone.utc).isoformat()


async def init():
    db = await get_db()
    await db.execute("""
        CREATE TABLE IF NOT EXISTS quarantine (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL, mac TEXT, status TEXT NOT NULL,
            alert_type TEXT, message TEXT, identity TEXT,
            created_at TIMESTAMP, blocked_at TIMESTAMP, latency_ms INTEGER, released_at TIMESTAMP,
            alert_id INTEGER
        )
    """)
    # Migration of databases created before blocks were linked to alerts
    async with db.execute("PRAGMA table_info(quarantine)") as cursor:
        if "alert_id" not in {row[1] for row in await cursor.fetchall()}:
            await db.execute("ALTER TABLE quarantine ADD COLUMN alert_id INTEGER")
    # One address cannot be blocked twice at the same time
    await db.execute(f"CREATE UNIQUE INDEX IF NOT EXISTS quarantine_active ON quarantine(ip) WHERE status IN {ACTIVE}")
    await db.execute("""
        CREATE TABLE IF NOT EXISTS quarantine_counters (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TIMESTAMP,
            device TEXT, counter TEXT, packets INTEGER
        )
    """)
    await db.execute("""
        CREATE TABLE IF NOT EXISTS dhcp_leases (
            device TEXT, ip TEXT, mac TEXT, last_seen TIMESTAMP, PRIMARY KEY (device, ip)
        )
    """)
    await db.execute("""
        CREATE TABLE IF NOT EXISTS router_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TIMESTAMP,
            device TEXT, attackers TEXT, content TEXT
        )
    """)
    await db.commit()


async def add(ip, mac, alert_type, message, identity, status, alert_id=None):
    """False = the address is already pending or blocked. alert_id = ids_alerts.id of the alert that caused
    the block, None = no such alert (a manual block)"""
    db = await get_db()
    cursor = await db.execute(
        "INSERT OR IGNORE INTO quarantine (ip, mac, status, alert_type, message, identity, created_at, alert_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (ip, mac, status, alert_type, message, identity, _now(), alert_id))
    await db.commit()
    return cursor.rowcount > 0


async def active():
    return await _rows(f"WHERE status IN {ACTIVE} ORDER BY id")


async def set_blocked(ips, latency_ms=None):
    """latency_ms: {ip: ms}"""
    db = await get_db()
    await db.executemany(
        "UPDATE quarantine SET status='blocked', blocked_at=?, latency_ms=? WHERE ip=? AND status='pending'",
        [(_now(), (latency_ms or {}).get(ip), ip) for ip in ips])
    await db.commit()


async def release(ip):
    """Release the address and all other addresses of the same device; returns the released rows"""
    rows = await active()
    macs = {row["mac"] for row in rows if row["ip"] == ip and row["mac"]}
    rows = [row for row in rows if row["ip"] == ip or row["mac"] in macs]
    db = await get_db()
    await db.executemany("UPDATE quarantine SET status='released', released_at=? WHERE id=?",
                            [(_now(), row["id"]) for row in rows])
    await db.commit()
    return rows


async def restore(rows):
    """Undo `release` (the devices could not be reached)"""
    db = await get_db()
    await db.executemany("UPDATE OR IGNORE quarantine SET status=?, released_at=NULL WHERE id=?",
                            [(row["status"], row["id"]) for row in rows])
    await db.commit()


async def store_state(device, counters, leases):
    db = await get_db()
    now = _now()
    await db.executemany("INSERT INTO quarantine_counters (timestamp, device, counter, packets) VALUES (?, ?, ?, ?)",
                            [(now, device, name, packets) for name, packets in counters.items()])
    await db.executemany("INSERT OR REPLACE INTO dhcp_leases (device, ip, mac, last_seen) VALUES (?, ?, ?, ?)",
                            [(device, ip, mac, now) for ip, mac in leases.items()])
    await db.commit()


async def store_snapshot(device, ips, content):
    db = await get_db()
    await db.execute("INSERT INTO router_snapshots (timestamp, device, attackers, content) VALUES (?, ?, ?, ?)",
                        (_now(), device, ", ".join(ips), content))
    await db.commit()


async def _rows(where):
    db = await get_db()
    async with db.execute(f"SELECT {COLUMNS} FROM quarantine {where}") as cursor:
        names = [c[0] for c in cursor.description]
        return [dict(zip(names, row)) for row in await cursor.fetchall()]
