# Blocks / unblocks IP addresses on a router or firewall over SSH and reads what is needed for it:
# the counters of the block, the DHCP leases (MAC -> IP) and a snapshot of the logs after an attack.
#
# The code knows only "log in, send commands, read the answer". Everything that depends on the
# vendor (prompt, commands, error format) is in SSH_PLATFORMS in startup_config.py. A command
# that is not written there is never sent (see `allowed`).
import asyncio
import ipaddress
import logging
import os
import re
import stat
import time
from dataclasses import dataclass, field

import asyncssh

from startup_config import IOT_NETWORKS, SSH_KNOWN_HOSTS, SSH_PLATFORMS, VLAN_INTERFACES
from _NetTrafic.deviceInventory import PROTECTED_IPS

logger = logging.getLogger("NTA.quarantine.ssh")
asyncssh.set_log_level("WARNING")         # otherwise it logs every login

LOGIN_TIMEOUT_SEC = 30            # key exchange on an old or emulated router takes several seconds
COMMAND_TIMEOUT_SEC = 15
MAX_OUTPUT_CHARS = 200_000        # e.g. a NAT table during a flood; the rest is not worth waiting for

# Short fixed lists for devices that support only old algorithms ('legacy_ssh': True).
# Weak by today's standards, so they are never offered to a device without this flag.
LEGACY_ALGORITHMS = {
    "kex_algs": ["diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
                 "diffie-hellman-group1-sha1"],
    "server_host_key_algs": ["ssh-rsa"],
    "encryption_algs": ["aes256-ctr", "aes128-ctr", "aes256-cbc", "aes128-cbc", "3des-cbc"],
    "mac_algs": ["hmac-sha1", "hmac-md5"],
}


class DriverError(Exception):
    """The device could not be reached or did not do what it was told"""


class CommandRejected(DriverError):
    """The device answered with an error message"""


@dataclass
class Result:
    device: str
    ok: bool
    message: str
    latency_ms: int = 0
    data: dict = field(default_factory=dict)


def own_ips():
    from scapy.arch import get_if_addr
    return {get_if_addr(iface) for iface in VLAN_INTERFACES} - {"0.0.0.0"}


def validate_target(ip, protected=()):
    """Return the address in canonical form or raise ValueError if it must not be blocked.
    It also guarantees that nothing except an IPv4 address ever reaches the router's CLI."""
    address = ipaddress.IPv4Address(ip)
    network = next((n for n in map(ipaddress.ip_network, IOT_NETWORKS) if address in n), None)
    if network is None:
        raise ValueError(f"{address} is outside the IoT networks ({', '.join(IOT_NETWORKS)})")
    if address in (network.network_address, network.broadcast_address):
        raise ValueError(f"{address} is not a host address")
    if str(address) in PROTECTED_IPS or str(address) in protected:
        raise ValueError(f"{address} is protected (gateway, DHCP server or the NTA itself)")
    return str(address)


def parse_leases(pattern, output):
    """{ip: mac} from the DHCP lease table. `pattern` has the groups ip and id; the id is a MAC
    or a client identifier: 01 (= Ethernet) + MAC. Other identifiers contain no MAC, so they are skipped."""
    leases = {}
    for row in re.finditer(pattern, output, re.MULTILINE):
        digits = re.sub(r"[^0-9a-f]", "", row["id"].lower())
        if len(digits) == 14 and digits.startswith("01"):
            digits = digits[2:]
        if len(digits) == 12:
            leases[row["ip"]] = ":".join(digits[i:i + 2] for i in range(0, 12, 2))
    return leases


def read_password(path):
    try:
        mode = os.stat(path).st_mode
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise DriverError(f"{path} is readable by other users, run: sudo chmod 600 {path}")
        with open(path, encoding="utf-8") as f:
            password = f.read().rstrip("\r\n")
    except OSError as e:
        raise DriverError(f"cannot read the password file {path} ({e.strerror})") from e
    if not password:
        raise DriverError(f"the password file {path} is empty")
    return password


class SSHDriver:
    def __init__(self, device, platforms=None, known_hosts=None):
        self.name = device["name"]
        self.device = device
        self.platform = (SSH_PLATFORMS if platforms is None else platforms)[device["platform"]]
        self.known_hosts = known_hosts or SSH_KNOWN_HOSTS
        self.prompt = re.compile(self.platform["prompt"])
        self.error = re.compile(self.platform["error"], re.MULTILINE)
        self.allowed = self._allowed_commands()
        self._lock = asyncio.Lock()       # one session per device at a time

    def _allowed_commands(self):
        """Regex of every command NTA may send: only those from SSH_PLATFORMS, {ip} = IPv4 address"""
        p = self.platform
        templates = [*p.get("setup", ()), p["list"], *p["block"], *p["unblock"], *p.get("snapshot", ()),
                     *(command for command, _ in p["rules"]),
                     *(command for command, _ in p.get("counters", {}).values())]
        if p.get("leases"):
            templates.append(p["leases"][0])
        return re.compile("|".join(
            re.escape(t).replace(r"\{ip\}", r"\d{1,3}(?:\.\d{1,3}){3}") for t in templates))

    def algorithms(self):
        return LEGACY_ALGORITHMS if self.platform.get("legacy_ssh") else {}

    # --- operations -----------------------------------------------------------------------
    async def block(self, *ips):
        return await self._run(self._change, "block", ips, True)

    async def unblock(self, *ips):
        return await self._run(self._change, "unblock", ips, False)

    async def check(self):
        """Log in, verify that the rules using the list are in place and show the list"""
        async def work(shell):
            await self._verify_rules(shell)
            return "rules in place, list: " + (", ".join(await self._blocked(shell)) or "empty")
        return await self._run(work)

    async def read_state(self):
        """data = blocked: [ip], counters: {name: packets}, leases: {ip: mac}"""
        async def work(shell):
            await self._verify_rules(shell)
            data = {"blocked": await self._blocked(shell), "counters": {}, "leases": {}}
            for name, (command, pattern) in self.platform.get("counters", {}).items():
                found = re.search(pattern, await self._command(shell, command))
                if found:
                    data["counters"][name] = int(found.group(1) or 0)      # no number = no packet yet
            if self.platform.get("leases"):
                command, pattern = self.platform["leases"]
                data["leases"] = parse_leases(pattern, await self._command(shell, command))
            return "state read", data
        return await self._run(work, level=logging.DEBUG)

    async def snapshot(self, *ips):
        """data = text: answers of all 'snapshot' commands; those with {ip} are repeated per address"""
        async def work(shell):
            parts = []
            for template in self.platform.get("snapshot", ()):
                for command in dict.fromkeys(template.format(ip=ip) for ip in ips):
                    try:
                        answer = await self._command(shell, command)
                    except CommandRejected as e:          # one unsupported command must not lose the rest
                        answer = str(e)
                    # The last line is the prompt of the next command
                    parts.append(f"=== {command}\n{answer.rpartition(chr(10))[0].strip()}\n")
            return "snapshot saved", {"text": "\n".join(parts)}
        return await self._run(work)

    # --- internals ------------------------------------------------------------------------
    async def _run(self, work, *args, level=logging.INFO):
        start = time.monotonic()
        data = {}
        try:
            async with self._lock:
                ok, message = True, await self._session(work, *args)
            if isinstance(message, tuple):
                message, data = message
        except DriverError as e:
            ok, message = False, str(e)
        latency = round((time.monotonic() - start) * 1000)
        logger.log(level if ok else logging.ERROR, "%s: %s (%d ms)", self.name, message, latency)
        return Result(self.name, ok, message, latency, data)

    async def _change(self, shell, action, ips, wanted):
        names = ", ".join(ips)
        if wanted:
            await self._verify_rules(shell)       # an address on a list nobody uses blocks nothing
        blocked = await self._blocked(shell)
        todo = [ip for ip in ips if (ip in blocked) != wanted]
        if not todo:
            return f"{names} already {action}ed"
        for ip in todo:
            for command in self.platform[action]:
                await self._command(shell, command.format(ip=ip))
        blocked = await self._blocked(shell)
        failed = [ip for ip in todo if (ip in blocked) != wanted]
        if failed:
            raise DriverError(f"{action} {', '.join(failed)}: commands accepted, but the list did not change")
        return f"{names} {action}ed"

    async def _verify_rules(self, shell):
        for command, expected in self.platform["rules"]:
            if not re.search(expected, await self._command(shell, command)):
                raise DriverError(f"quarantine rule missing: '{expected}' not found in '{command}'")

    async def _blocked(self, shell):
        output = await self._command(shell, self.platform["list"])
        found = re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", output)
        return [ip for ip in found if ip not in self.platform.get("placeholders", ())]

    async def _session(self, work, *args):
        device = self.device
        if not os.path.exists(self.known_hosts):
            raise DriverError(f"{self.known_hosts} does not exist, run the 'trust' command first")
        # config / agent / default keys off: only what is written in startup_config is used
        login = {"username": device["username"], "config": None, "agent_path": None}
        if device.get("key_file"):
            login["client_keys"] = [device["key_file"]]
        else:
            login["client_keys"] = None
            login["password"] = read_password(device["password_file"])
        try:
            async with asyncssh.connect(device["host"], device.get("port", 22),
                                        known_hosts=self.known_hosts,
                                        connect_timeout=LOGIN_TIMEOUT_SEC,
                                        login_timeout=LOGIN_TIMEOUT_SEC,
                                        **login, **self.algorithms()) as connection:
                async with connection.create_process(term_type="vt100", term_size=(200, 50),
                                                     stderr=asyncssh.STDOUT) as shell:
                    await self._read(shell, "login")
                    for command in self.platform.get("setup", ()):
                        await self._command(shell, command)
                    return await work(shell, *args)
        except asyncssh.HostKeyNotVerifiable as e:
            raise DriverError("host key is unknown or has CHANGED (another device under this "
                              "address?). If expected, run the 'trust' command") from e
        except asyncssh.PermissionDenied as e:
            raise DriverError("login refused (user, password or key)") from e
        except (asyncssh.Error, OSError, asyncio.TimeoutError) as e:
            raise DriverError(f"SSH failed: {e or type(e).__name__}") from e

    async def _command(self, shell, command):
        if not self.allowed.fullmatch(command):
            raise DriverError(f"'{command}' is not on the list of commands NTA may send")
        shell.stdin.write(command + "\n")
        output = await self._read(shell, command)
        # Drop the echoed command, so that only the answer of the device is examined
        output = output.replace("\r", "").partition("\n")[2]
        if self.error.search(output):
            raise CommandRejected(f"'{command}' rejected: {self.error.search(output).group(0).strip()}")
        return output

    async def _read(self, shell, waiting_for):
        """Read until the device shows its prompt again"""
        output = ""
        try:
            async with asyncio.timeout(COMMAND_TIMEOUT_SEC):
                while not self.prompt.search(output):
                    chunk = await shell.stdout.read(4096)
                    if not chunk:
                        raise DriverError(f"the device closed the session after '{waiting_for}'")
                    output += chunk
                    if len(output) > MAX_OUTPUT_CHARS:
                        raise DriverError(f"answer to '{waiting_for}' is too long")
        except TimeoutError as e:
            raise DriverError(f"no prompt within {COMMAND_TIMEOUT_SEC} s after '{waiting_for}'") from e
        return output
