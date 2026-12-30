"""Tests of the SSH quarantine driver against a simulated Cisco router (a local SSH server that
speaks only the old algorithms of IOS 12.4 and imitates its CLI). No real device is touched.

    python3 -m unittest tests.test_ssh_driver -v
"""
import asyncio
import io
import logging
import os
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

import asyncssh

from _Response import __main__ as cli
from _Response import ssh_driver
from _Response.ssh_driver import SSHDriver, validate_target

PASSWORD = "lab-secret"
KALI = "192.168.30.101"
# Row 1: client identifier (01 + MAC), row 2: plain MAC, row 3: identifier without a MAC
LEASES = ("Bindings from all pools not associated with VRF:\r\n"
          "IP address          Client-ID/              Lease expiration        Type\r\n"
          "                    Hardware address/\r\n                    User name\r\n"
          "192.168.30.101      010c.f872.1e00.00       Dec 30 2026 07:20 PM    Automatic\r\n"
          "192.168.30.102      0ccd.5091.0000          Dec 30 2026 07:21 PM    Automatic\r\n"
          "192.168.30.103      ff56.50a4.6900.0200.    Dec 30 2026 07:22 PM    Automatic\r\n"
          "                    00ab.1184.\r\n")
OLD_CBC_ONLY = {"kex_algs": ["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"],
                "encryption_algs": ["aes256-cbc", "aes128-cbc", "3des-cbc"],
                "mac_algs": ["hmac-sha1", "hmac-md5"], "server_host_key_algs": ["ssh-rsa"]}


class FakeRouter(asyncssh.SSHServer):
    """State of one router; the CLI is in `session`"""

    def __init__(self):
        self.group = ["192.0.2.1"]
        self.rules = True
        self.ignore_changes = False       # accepts commands, changes nothing
        self.reject = None                # command answered with an error
        self.silent = False               # never answers after login
        self.commands = []

    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        return username == "nta" and password == PASSWORD

    def answer(self, line):
        if line == self.reject:
            return "          ^\r\n% Invalid input detected at '^' marker.\r\n"
        if line == "configure terminal":
            self.mode = "(config)"
            return "Enter configuration commands, one per line.  End with CNTL/Z.\r\n"
        if line == "end":
            self.mode = ""
        elif line == "object-group network KWARANTANNA" and self.mode:
            self.mode = "(config-network-group)"
        elif self.mode == "(config-network-group)" and not self.ignore_changes:
            if line.startswith("host "):
                self.group.append(line.split()[1])
            elif line.startswith("no host "):
                self.group.remove(line.split()[2])
        elif line == "show object-group KWARANTANNA":
            return "Network object group KWARANTANNA\r\n" + "".join(f" host {ip}\r\n" for ip in self.group)
        elif line == "show running-config interface BVI30":
            rules = " ip access-group NTA-IOT-IN in\r\n ip access-group NTA-IOT-OUT out\r\n"
            return "Building configuration...\r\n\r\ninterface BVI30\r\n" + (rules if self.rules else "") + "end\r\n\r\n"
        elif line == "show ip access-lists NTA-IOT-IN":
            return "Extended IP access list NTA-IOT-IN\r\n    40 deny ip object-group KWARANTANNA any (6 matches)\r\n"
        elif line == "show ip access-lists NTA-IOT-OUT":
            return "Extended IP access list NTA-IOT-OUT\r\n    10 deny ip any object-group KWARANTANNA\r\n"
        elif line == "show ip dhcp binding":
            return LEASES
        elif line == "show logging":
            return "Syslog logging: enabled\r\n%SYS-5-CONFIG_I: Configured from console by nta\r\n"
        elif line.startswith("show ip nat translations"):
            return "tcp 192.168.120.12:40000 192.168.30.101:40000 192.55.100.10:80 192.55.100.10:80\r\n"
        return ""

    async def session(self, process):
        self.mode = ""
        process.stdout.write("\r\nR1#")
        async for line in process.stdin:
            line = line.strip()
            self.commands.append(line)
            if self.silent:
                continue
            process.stdout.write(f"{line}\r\n{self.answer(line)}R1{self.mode}#")


class TestSSHDriver(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.host_key = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
        logging.disable(logging.CRITICAL)

    @classmethod
    def tearDownClass(cls):
        logging.disable(logging.NOTSET)

    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.password_file = os.path.join(self.tmp.name, "ssh_password")
        cli.write_private(self.password_file, PASSWORD + "\n")
        self.known_hosts = os.path.join(self.tmp.name, "known_hosts")
        self.router = FakeRouter()
        self.server = await asyncssh.listen(
            "127.0.0.1", 0, server_factory=lambda: self.router, server_host_keys=[self.host_key],
            process_factory=self.router.session, line_editor=False, **OLD_CBC_ONLY)
        self.addAsyncCleanup(self.stop)
        self.device = {"name": "R1", "host": "127.0.0.1", "port": self.server.get_port(),
                       "platform": "cisco_ios", "username": "nta", "password_file": self.password_file}
        self.trust_key(self.host_key)
        self.driver = SSHDriver(self.device, known_hosts=self.known_hosts)

    async def stop(self):
        self.server.close()
        await self.server.wait_closed()

    def trust_key(self, key):
        public = key.export_public_key().decode().strip()
        cli.write_private(self.known_hosts, f"[127.0.0.1]:{self.device['port']} {public}\n")

    async def test_block_and_unblock(self):
        result = await self.driver.block(KALI)
        self.assertTrue(result.ok, result.message)
        self.assertIn(KALI, self.router.group)
        result = await self.driver.unblock(KALI)
        self.assertTrue(result.ok, result.message)
        self.assertEqual(self.router.group, ["192.0.2.1"])

    async def test_never_saves_the_configuration(self):
        await self.driver.block(KALI)
        self.assertFalse([c for c in self.router.commands if re.match(r"wr|copy", c)])

    async def test_repeated_block_changes_nothing(self):
        await self.driver.block(KALI)
        self.router.commands.clear()
        result = await self.driver.block(KALI)
        self.assertTrue(result.ok)
        self.assertNotIn("configure terminal", self.router.commands)
        self.assertEqual(self.router.group.count(KALI), 1)

    async def test_unblock_of_an_address_not_on_the_list(self):
        self.assertTrue((await self.driver.unblock(KALI)).ok)
        self.assertNotIn("configure terminal", self.router.commands)

    async def test_similar_address_is_not_mistaken(self):
        self.router.group.append("192.168.30.10")
        await self.driver.block(KALI)
        self.assertIn(KALI, self.router.group)

    async def test_check_lists_blocked_without_placeholder(self):
        self.router.group.append(KALI)
        result = await self.driver.check()
        self.assertTrue(result.ok, result.message)
        self.assertIn(KALI, result.message)
        self.assertNotIn("192.0.2.1", result.message)

    async def test_missing_rules_are_an_error(self):
        self.router.rules = False                 # e.g. router restarted without 'write'
        result = await self.driver.block(KALI)
        self.assertFalse(result.ok)
        self.assertNotIn(KALI, self.router.group)

    async def test_rejected_command_is_an_error(self):
        self.router.reject = f"host {KALI}"
        result = await self.driver.block(KALI)
        self.assertFalse(result.ok)
        self.assertIn("Invalid input", result.message)

    async def test_accepted_but_ineffective_command_is_an_error(self):
        self.router.ignore_changes = True
        self.assertFalse((await self.driver.block(KALI)).ok)

    async def test_block_of_many_addresses_in_one_session(self):
        result = await self.driver.block(KALI, "192.168.30.102")
        self.assertTrue(result.ok, result.message)
        self.assertEqual(self.router.group, ["192.0.2.1", KALI, "192.168.30.102"])
        self.assertEqual(self.router.commands.count("terminal length 0"), 1)

    async def test_read_state(self):
        self.router.group.append(KALI)
        result = await self.driver.read_state()
        self.assertTrue(result.ok, result.message)
        self.assertEqual(result.data["blocked"], [KALI])
        self.assertEqual(result.data["counters"], {"from_quarantined": 6, "to_quarantined": 0})
        self.assertEqual(result.data["leases"], {KALI: "0c:f8:72:1e:00:00", "192.168.30.102": "0c:cd:50:91:00:00"})
        self.assertNotIn("configure terminal", self.router.commands)

    async def test_snapshot(self):
        self.router.reject = "show clock"         # one unsupported command does not lose the rest
        result = await self.driver.snapshot(KALI)
        self.assertTrue(result.ok, result.message)
        self.assertIn("%SYS-5-CONFIG_I", result.data["text"])
        self.assertIn("=== show ip nat translations | include 192.168.30.101:", result.data["text"])
        self.assertIn("192.55.100.10:80", result.data["text"])
        self.assertNotIn("R1#", result.data["text"])

    async def test_only_listed_commands_are_sent(self):
        async def work(shell):
            return await self.driver._command(shell, "reload")
        result = await self.driver._run(work)
        self.assertFalse(result.ok)
        self.assertNotIn("reload", self.router.commands)
        for command in ("show object-group KWARANTANNA ", "host 192.168.30.101 x", "no object-group network KWARANTANNA"):
            self.assertIsNone(self.driver.allowed.fullmatch(command))

    async def test_silent_device_times_out(self):
        self.router.silent = True
        with mock.patch.object(ssh_driver, "COMMAND_TIMEOUT_SEC", 0.3):
            result = await self.driver.block(KALI)
        self.assertFalse(result.ok)
        self.assertIn("no prompt", result.message)

    async def test_wrong_password(self):
        cli.write_private(self.password_file, "wrong\n")
        result = await self.driver.block(KALI)
        self.assertFalse(result.ok)
        self.assertIn("login refused", result.message)

    async def test_password_file_readable_by_others_is_refused(self):
        os.chmod(self.password_file, 0o644)
        result = await self.driver.block(KALI)
        self.assertFalse(result.ok)
        self.assertEqual(self.router.commands, [])

    async def test_changed_host_key_is_refused(self):
        self.trust_key(asyncssh.generate_private_key("ssh-rsa", key_size=2048))
        result = await self.driver.block(KALI)
        self.assertFalse(result.ok)
        self.assertIn("host key", result.message)
        self.assertEqual(self.router.commands, [])

    async def test_unreachable_device(self):
        self.server.close()
        await self.server.wait_closed()
        self.assertFalse((await self.driver.block(KALI)).ok)

    async def test_old_algorithms_only_with_the_flag(self):
        platforms = {"cisco_ios": {**self.driver.platform, "legacy_ssh": False}}
        driver = SSHDriver(self.device, platforms=platforms, known_hosts=self.known_hosts)
        self.assertFalse((await driver.check()).ok)

    async def test_trust_command_saves_a_usable_key(self):
        os.remove(self.known_hosts)
        self.assertFalse((await self.driver.check()).ok)
        with mock.patch.object(cli, "QUARANTINE_DEVICES", [self.device]), \
                mock.patch.object(cli, "SSH_KNOWN_HOSTS", self.known_hosts), \
                mock.patch("builtins.input", return_value="y"), redirect_stdout(io.StringIO()):
            self.assertTrue(await cli.trust())
        result = await self.driver.check()
        self.assertTrue(result.ok, result.message)


class TestTargetValidation(unittest.TestCase):
    def test_iot_address_is_accepted(self):
        self.assertEqual(validate_target(KALI), KALI)

    def test_refused_targets(self):
        for ip in ("192.168.30.1", "192.168.30.2", "192.168.30.3",      # gateways
                   "192.168.30.10",                                     # NTA itself
                   "192.168.10.5", "192.168.20.151", "8.8.8.8",         # not IoT
                   "192.168.30.0", "192.168.30.255",
                   "192.168.30.101\nreload", "192.168.30.101 any", "R1", ""):
            with self.subTest(ip=ip), self.assertRaises(ValueError):
                validate_target(ip, protected={"192.168.30.10"})


if __name__ == "__main__":
    unittest.main()
