"""Role profiles: which TCP connections a device with the given role may START. Every other one is
reported (ROLE_PROFILE_VIOLATION). A role without rules should never start any. A running NTA picks up
every change within a few seconds. Run from the project root:

    sudo ./NTA/bin/python3 -m _DB.roles list
    sudo ./NTA/bin/python3 -m _DB.roles add camera
    sudo ./NTA/bin/python3 -m _DB.roles allow camera 192.168.20.10 554     # one address or a network (x.x.x.x/24)
    sudo ./NTA/bin/python3 -m _DB.roles disallow camera 192.168.20.10 554
    sudo ./NTA/bin/python3 -m _DB.roles remove camera                      # only if no device has it

Which device has which role: python3 -m _DB.devices."""
import argparse
import ipaddress
import sqlite3

from _DB.devices import connect, load, run_command


def parse_rule(network, port):
    if not 1 <= int(port) <= 65535:
        raise ValueError(f"{port} is not a TCP port")
    return str(ipaddress.IPv4Network(network, strict=False)), int(port)


def add(role):
    if not role.strip() or role == "none":    # `devices add --role none` = without a role
        raise ValueError(f"'{role}' cannot be the name of a role")
    with connect() as db, db:
        db.execute("INSERT OR IGNORE INTO roles (name) VALUES (?)", (role,))


def remove(role):
    """Remove the role with its rules. False = there was no such role"""
    try:
        with connect() as db, db:
            return db.execute("DELETE FROM roles WHERE name=?", (role,)).rowcount > 0
    except sqlite3.IntegrityError:
        raise ValueError(f"role '{role}' is still used by a device, see: python3 -m _DB.devices list") from None


def allow(role, network, port):
    rule = parse_rule(network, port)
    if role not in load()[1]:
        raise ValueError(f"role '{role}' does not exist")
    with connect() as db, db:
        db.execute("INSERT OR IGNORE INTO role_rules (role, network, tcp_port) VALUES (?, ?, ?)", (role, *rule))


def disallow(role, network, port):
    """False = there was no such rule"""
    with connect() as db, db:
        return db.execute("DELETE FROM role_rules WHERE role=? AND network=? AND tcp_port=?",
                          (role, *parse_rule(network, port))).rowcount > 0


def show():
    for role, rules in load()[1].items():
        print(f"{role}: " + (", ".join(f"{network} port {port}" for network, port in rules) or "no connections allowed"))


def main():
    parser = argparse.ArgumentParser(prog="python3 -m _DB.roles", description="Role profiles")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    for name in ("add", "remove", "allow", "disallow"):
        sub = commands.add_parser(name)
        sub.add_argument("role")
        if "allow" in name:
            sub.add_argument("network")
            sub.add_argument("port", type=int)
    args = parser.parse_args()

    def command():
        if args.command == "add":
            add(args.role)
        elif args.command == "allow":
            allow(args.role, args.network, args.port)
        elif args.command == "remove" and not remove(args.role):
            raise ValueError(f"role '{args.role}' does not exist")
        elif args.command == "disallow" and not disallow(args.role, args.network, args.port):
            raise ValueError("there is no such rule")
        show()
    run_command(command)


if __name__ == "__main__":
    main()
