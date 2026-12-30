"""Manual control of the quarantine over SSH. The automatic one (quarantine.py) starts with NTA.
Run from the project root:

    sudo ./NTA/bin/python3 -m _Response set-password          # store the SSH password (asked, not shown)
    sudo ./NTA/bin/python3 -m _Response trust                 # remember the host keys of the devices
    sudo ./NTA/bin/python3 -m _Response check                 # login, rules and current list
    sudo ./NTA/bin/python3 -m _Response block 192.168.30.101
    sudo ./NTA/bin/python3 -m _Response unblock 192.168.30.101  # with every other IP of that device

Every command goes to all devices from QUARANTINE_DEVICES. Exit code 0 = all of them succeeded."""
import argparse
import asyncio
import getpass
import ipaddress
import os
import sys

import asyncssh

from log_config import setup_logging
from startup_config import QUARANTINE_DEVICES, SSH_KNOWN_HOSTS
from _DB import quarantine_db
from _DB.db_tools_async import close_db
from _Response.ssh_driver import LOGIN_TIMEOUT_SEC, SSHDriver, own_ips, validate_target


def write_private(path, text):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)                  # also when the file existed with wider permissions
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def set_password():
    for path in sorted({d["password_file"] for d in QUARANTINE_DEVICES if d.get("password_file")}):
        password = getpass.getpass(f"SSH password for {path}: ")
        if not password or password != getpass.getpass("Repeat: "):
            print("Empty or different passwords, nothing saved")
            return False
        write_private(path, password + "\n")
        print(f"Saved {path} (readable only by its owner)")
    return True


async def trust():
    lines, ok = [], True
    for device in QUARANTINE_DEVICES:
        host, port = device["host"], device.get("port", 22)
        algorithms = SSHDriver(device).algorithms()
        try:
            # This call ignores the first two when given only in `options`, and has no other
            # way to pass the ciphers, hence both
            options = asyncssh.SSHClientConnectionOptions(config=None, **algorithms)
            key = await asyncio.wait_for(asyncssh.get_server_host_key(
                host, port, kex_algs=algorithms.get("kex_algs", ()),
                server_host_key_algs=algorithms.get("server_host_key_algs", ()),
                config=None, options=options), LOGIN_TIMEOUT_SEC)
        except (asyncssh.Error, OSError, asyncio.TimeoutError) as e:
            print(f"{device['name']}: cannot read the host key ({e or type(e).__name__})")
            ok = False
            continue
        address = host if port == 22 else f"[{host}]:{port}"
        lines.append(f"{address} {key.export_public_key().decode().strip()}\n")
        print(f"{device['name']} {address} {key.get_fingerprint()}")
    if not ok:
        print("Nothing saved: all devices must answer")
    elif input("Save these keys as trusted? [y/N] ").strip().lower() == "y":
        write_private(SSH_KNOWN_HOSTS, "".join(lines))
        print(f"Saved {SSH_KNOWN_HOSTS}")
    else:
        print("Nothing saved")
        ok = False
    return ok


async def on_all(command, *ips):
    drivers = [SSHDriver(device) for device in QUARANTINE_DEVICES]
    results = await asyncio.gather(*(getattr(d, command)(*ips) for d in drivers))
    return bool(results) and all(r.ok for r in results)


async def block(ip):
    """Recorded in the database like an automatic block, so a running NTA keeps it on the devices"""
    try:
        await quarantine_db.init()
        await quarantine_db.add(ip, None, "MANUAL", "Blocked by hand", "manual", "pending")
        ok = await on_all("block", ip)
        if ok:
            await quarantine_db.set_blocked([ip])
        return ok
    finally:
        await close_db()


async def unblock(ip):
    """Released in the database first, otherwise a running NTA would put the address back"""
    try:
        await quarantine_db.init()
        rows = await quarantine_db.release(ip)
        ips = sorted({ip} | {row["ip"] for row in rows})
        ok = await on_all("unblock", *ips)
        if not ok:
            await quarantine_db.restore(rows)
            print("Not removed from every device, the block stays recorded - repeat the command")
        return ok
    finally:
        await close_db()


def main():
    parser = argparse.ArgumentParser(prog="python3 -m _Response", description="Quarantine over SSH")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("set-password", "trust", "check"):
        commands.add_parser(name)
    for name in ("block", "unblock"):
        commands.add_parser(name).add_argument("ip")
    args = parser.parse_args()
    setup_logging()

    if args.command == "set-password":
        ok = set_password()
    elif args.command == "trust":
        ok = asyncio.run(trust())
    elif args.command == "check":
        ok = asyncio.run(on_all("check"))
    else:
        try:
            # Any address may be taken OFF the list, e.g. one put there by hand by mistake
            ip = (validate_target(args.ip, own_ips()) if args.command == "block"
                  else str(ipaddress.IPv4Address(args.ip)))
        except ValueError as e:
            raise SystemExit(f"Refused: {e}")
        ok = asyncio.run(block(ip) if args.command == "block" else unblock(ip))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
