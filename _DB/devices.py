"""Devices the administrator knows: MAC address -> name and role. A running NTA picks up every change
within a few seconds. Run from the project root:

    sudo ./NTA/bin/python3 -m _DB.devices list
    sudo ./NTA/bin/python3 -m _DB.devices add 0c:cd:50:91:00:00 "printer on first floor" --role printer
    sudo ./NTA/bin/python3 -m _DB.devices add 0c:cd:50:91:00:00 "new name"      # the role stays
    sudo ./NTA/bin/python3 -m _DB.devices add 0c:cd:50:91:00:00 "new name" --role none
    sudo ./NTA/bin/python3 -m _DB.devices remove 0c:cd:50:91:00:00

What a role is allowed to do: python3 -m _DB.roles. Everything is stored in NTA.db. clean_db.py keeps
these tables; deleting the whole NTA.db does not."""
import argparse
import os
import re
import sqlite3
import sys
from contextlib import closing

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "NTA.db")


def parse_mac(text):
    """Accepts 0c:cd:50:91:00:00, 0C-CD-50-91-00-00 and 0ccd.5091.0000 (Cisco)"""
    digits = re.sub(r"[:.\-]", "", text.strip().lower())
    if not re.fullmatch(r"[0-9a-f]{12}", digits):
        raise ValueError(f"'{text}' is not a MAC address")
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def connect():
    db = sqlite3.connect(DB_PATH, timeout=5)
    db.execute("PRAGMA foreign_keys = ON")    # a device cannot have a role that does not exist
    return closing(db)


def init():
    """Create the tables of this module, roles.py and signatures.py"""
    with connect() as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS roles (name TEXT PRIMARY KEY)")
        db.execute("""
            CREATE TABLE IF NOT EXISTS role_rules (
                role TEXT NOT NULL REFERENCES roles(name) ON DELETE CASCADE,
                network TEXT NOT NULL, tcp_port INTEGER NOT NULL,
                PRIMARY KEY (role, network, tcp_port)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS known_devices (
                mac TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT REFERENCES roles(name)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS device_signatures (
                signature TEXT PRIMARY KEY COLLATE NOCASE, device_type TEXT NOT NULL
            )
        """)


def load():
    """({mac: (name, role or None)}, {role: [(network, tcp_port)]}). Raises an error instead of
    returning incomplete data."""
    if not os.path.exists(DB_PATH):
        raise FileNotFoundError(f"{DB_PATH} does not exist")
    with connect() as db:
        db.execute("BEGIN")                   # all tables as they were at the same moment
        profiles = {name: [] for name, in db.execute("SELECT name FROM roles ORDER BY name")}
        for role, network, port in db.execute("SELECT * FROM role_rules ORDER BY role, network, tcp_port"):
            profiles[role].append((network, port))
        devices = {parse_mac(mac): (name, role) for mac, name, role in
                   db.execute("SELECT mac, name, role FROM known_devices ORDER BY mac")}
    for mac, (_, role) in devices.items():
        if role is not None and role not in profiles:
            raise ValueError(f"device {mac} has the role '{role}', which does not exist")
    return devices, profiles


def add(mac, name, role=None, keep_role=False):
    """Add a device or replace its name and role. keep_role = leave the role it already has"""
    try:
        with connect() as db, db:
            db.execute("INSERT INTO known_devices (mac, name, role) VALUES (?, ?, ?) ON CONFLICT(mac) DO UPDATE SET "
                       "name=excluded.name" + ("" if keep_role else ", role=excluded.role"),
                       (parse_mac(mac), name, role))
    except sqlite3.IntegrityError:
        raise ValueError(f"role '{role}' does not exist, see: python3 -m _DB.roles list") from None


def remove(mac):
    """False = there was no such device"""
    with connect() as db, db:
        return db.execute("DELETE FROM known_devices WHERE mac=?", (parse_mac(mac),)).rowcount > 0


def show():
    devices, _ = load()
    for mac, (name, role) in devices.items():
        print(f"{mac}  {role or '-':<10} {name}")
    print(f"{len(devices)} device(s)")


def run_command(command):
    """Run a command of this module, roles.py or signatures.py; errors are shown without a traceback"""
    try:
        init()
        command()
    except ValueError as e:
        sys.exit(f"Error: {e}")
    except sqlite3.OperationalError as e:
        sys.exit(f"Error: {e} (run it with sudo?)")


def main():
    parser = argparse.ArgumentParser(prog="python3 -m _DB.devices", description="Known devices and their roles")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    adding = commands.add_parser("add")
    adding.add_argument("mac")
    adding.add_argument("name")
    adding.add_argument("--role", help="a role from python3 -m _DB.roles list, or none")
    commands.add_parser("remove").add_argument("mac")
    args = parser.parse_args()

    def command():
        if args.command == "add":
            add(args.mac, args.name, None if args.role == "none" else args.role, keep_role=args.role is None)
        elif args.command == "remove" and not remove(args.mac):
            raise ValueError(f"{args.mac} is not on the list")
        show()
    run_command(command)


if __name__ == "__main__":
    main()
