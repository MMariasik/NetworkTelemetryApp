"""Device signatures: a part of the SNMP description (sysDescr) -> type of the device. One signature fits
all devices of a model. A running NTA picks up every change within one SNMP polling round. NTA logs the
description of every device that fits no signature. Run from the project root:

    sudo ./NTA/bin/python3 -m _DB.signatures list
    sudo ./NTA/bin/python3 -m _DB.signatures add "(C7200-ADVENTERPRISEK9-M)" Router
    sudo ./NTA/bin/python3 -m _DB.signatures remove "(C7200-ADVENTERPRISEK9-M)"

Upper / lower case does not matter. If several signatures fit, the longest one wins."""
import argparse

from _DB.devices import connect, run_command


def load():
    """[(signature, device type)], the longest signature first"""
    with connect() as db:
        return db.execute("SELECT signature, device_type FROM device_signatures "
                          "ORDER BY LENGTH(signature) DESC, signature").fetchall()


def add(signature, device_type):
    """Add a signature or change the type it stands for"""
    if not signature.strip() or not device_type.strip():
        raise ValueError("the signature and the type must not be empty")      # an empty one would fit everything
    with connect() as db, db:
        db.execute("INSERT INTO device_signatures (signature, device_type) VALUES (?, ?) "
                   "ON CONFLICT(signature) DO UPDATE SET device_type=excluded.device_type",
                   (signature.strip(), device_type.strip()))


def remove(signature):
    """False = there was no such signature"""
    with connect() as db, db:
        return db.execute("DELETE FROM device_signatures WHERE signature=?", (signature.strip(),)).rowcount > 0


def main():
    parser = argparse.ArgumentParser(prog="python3 -m _DB.signatures", description="Device signatures")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    adding = commands.add_parser("add")
    adding.add_argument("signature")
    adding.add_argument("type")
    commands.add_parser("remove").add_argument("signature")
    args = parser.parse_args()

    def command():
        if args.command == "add":
            add(args.signature, args.type)
        elif args.command == "remove" and not remove(args.signature):
            raise ValueError(f"there is no signature '{args.signature}'")
        for signature, device_type in load():
            print(f"{device_type:<10} {signature}")
    run_command(command)


if __name__ == "__main__":
    main()
