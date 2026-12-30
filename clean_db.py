"""Clean NTA.db before a new test. Stop NTA first: it writes the vendor and type of a device only when
it discovers it, so they would be missing until the next start.

    sudo ./NTA/bin/python3 clean_db.py

Deleted: alerts, metrics, scanned devices, router logs, problems of NTA (system_log),
finished quarantines.
Kept:
  * known devices (python3 -m _DB.devices) and role profiles (python3 -m _DB.roles)
  * device signatures (python3 -m _DB.signatures)
  * active blocks - they still exist on the routers, so NTA has to know about them. To remove one:
    python3 -m _Response unblock IP
Do not delete NTA.db by hand, all of these would be lost."""
import os
import sqlite3
import sys
from contextlib import closing

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_DB", "NTA.db")

# table -> rows that stay; every other table is emptied
KEEP = {
    "known_devices": "1",                     # 1 = all rows
    "roles": "1",
    "role_rules": "1",
    "device_signatures": "1",
    "quarantine": "status IN ('pending', 'blocked')",
}


def clean(path):
    """{table: (deleted, kept)}"""
    result = {}
    with closing(sqlite3.connect(path, timeout=10)) as db:
        with db:                              # all or nothing
            tables = [name for name, in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            for table in tables:
                where = f" WHERE NOT ({KEEP[table]})" if table in KEEP else ""
                deleted = db.execute(f'DELETE FROM "{table}"{where}').rowcount
                result[table] = (deleted, db.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0])
        try:
            db.execute("VACUUM")              # give the disk space back
        except sqlite3.OperationalError:
            print("Rows deleted, but the file was not made smaller: NTA is using the database")
    return result


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        sys.exit("NTA.db does not exist, nothing to clean")
    try:
        for name, (gone, left) in clean(DB_PATH).items():
            print(f"{name:<22} deleted {gone:>8}   kept {left}")
    except sqlite3.OperationalError as error:
        sys.exit(f"Nothing deleted: {error} (stop NTA and run it with sudo)")
