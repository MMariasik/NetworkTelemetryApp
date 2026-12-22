# Detection Matrix — NTA (IoT IDS)

*As of 2026-12-22. Sources: the `playbook2_1.sh` attack playbook (35 attack scenarios), manual role profile tests, detector code (`_NetTrafic/iotDetectors.py`, `_NetTrafic/volumetricDetectors.py`, `_NetTrafic/roleProfileDetectors.py`), settings from `startup_config.py`, and alerts recorded in `NTA.db` during live runs on the GNS3 lab.*

## Summary

- **Attack playbook, live: 32 / 35 scenarios detected** (full run on 2026-12-21, not repeated after the role profiles were added; the existing detectors were not changed).
- **Role profiles, live: confirmed on 2026-12-22** for both declared roles (printer and HVAC), see Block 7.
- **Offline unit tests: 56 / 56 passing** (47 existing + 9 new for role profiles).
- The remaining **3** playbook scenarios (responder, dns-tunnel, rtsp-probe) are **not IDS defects**: the detectors exist, but attack-side infrastructure is missing or the alert is suppressed by design.

**Status legend:** ✅ confirmed live · 🧪 confirmed by offline unit tests only · ⚙️ detector ready, needs attack-side infrastructure · 🚫 suppressed by design (project decision) · ➖ implemented, no dedicated test yet.

**Two detection approaches:** Blocks 1–6 use signatures and thresholds ("does this look like a known attack?"). Block 7 uses role profiles ("should this device do it at all?"). Role profiles only add alerts; they never silence a signature.

---

## Test environment

All live results in this matrix were obtained on the GNS3 lab shown below. Device names in the diagram are in Polish (a thesis requirement); translations are in the table underneath.

![GNS3 lab topology used for testing](NETWORK_TOPOLOGY.png)

- **Network:** two floor switches (`Pietro-1`, `Pietro-2`) and two routers (`R1`, `R2`) acting as a redundant HSRP gateway. Every access switch is connected to both floor switches.
- **VLANs:** 10 – management (`192.168.10.0/24`), 20 – employees (`192.168.20.0/24`), 30 – IoT (`192.168.30.0/24`). Each VLAN has two access switches; the number in brackets in a switch name is the VLAN ID.
- **Sensor:** NTA is connected to `Pietro-1` over a trunk link and analyses a mirrored copy of the traffic (RSPAN).
- **Attacker:** a compromised host inside the IoT VLAN. The C2 server (`192.55.100.10`) is in the simulated WAN, outside the local network.

| Name in the diagram | English | Role in the tests |
|---|---|---|
| `Pietro-1`, `Pietro-2` | Floor 1, Floor 2 | main switch of each floor |
| `Switch-MGMT(10)`, `Switch-MGMT(10)1` | Management switch | access switches, VLAN 10 |
| `Switch-Pracownicy(20)`, `Switch-Pracownicy(20)1` | Employees switch | access switches, VLAN 20 |
| `Switch-IOT(30)`, `Switch-IOT(30)1` | IoT switch | access switches, VLAN 30 |
| `Atakujacy-skompromitowanyhost` | Attacker – compromised host | source of the playbook attacks, VLAN 30 |
| `Klimatyzacja-victim` | HVAC (air conditioning) – victim | main attack target and `hvac` role, `192.168.30.50` |
| `Drukarka` | Printer | `printer` role, `192.168.30.51` |
| `UrzadzenieIOT` | IoT device | additional IoT host, VLAN 30 |
| `Serwer` | Server | host in the management VLAN |
| `Serwer-EMAIL-prac` | Employees' e-mail server | host in the employees VLAN |
| `Pracownik-2`, `Pracownik-3`, `Pracownik-4` | Employee 2, 3, 4 | workstations, VLAN 20 |

---

## Block 1 — L2 / access layer

| Scenario | Reference | Detector | Alert | Threshold / condition | Status |
|---|---|---|---|---|---|
| arp-spoof | LAN Turtle / Responder | `ArpDetector` | `ARP_SPOOFING_DETECTED` | MAC change for a known IP (after warm-up) | ✅ |
| mac-flood | macof / dsniff | `MacFloodDetector` | `MAC_FLOOD_CAM_OVERFLOW` | 200 new MACs / 10 s | ✅ |
| dhcp-starvation | Rogue DHCP / MITM | `DhcpDetector` | `DHCP_STARVATION` | 30 DISCOVERs with different MACs / 10 s | ✅ |
| dhcp-rogue | Rogue DHCP + Responder | `DhcpDetector` | `ROGUE_DHCP_SERVER` | OFFER/ACK from an IP not in `TRUSTED_DHCP_SERVERS` | ✅ |
| shadow-mac-ttl | NASA JPL 2018 | `TtlFingerprintDetector` | `DEVICE_FINGERPRINT_CHANGE` | initial-TTL change for an (IP, MAC) pair, 3 packets in a row | ✅ |
| responder | Responder / LAN Turtle | `IotProtocolDetector` | `NAME_RESOLUTION_POISONING` | ≥3 name replies on behalf of others (LLMNR/NBT-NS/mDNS) | ⚙️ |

## Block 2 — Reconnaissance / brute force

| Scenario | Reference | Detector | Alert | Threshold / condition | Status |
|---|---|---|---|---|---|
| arp-sweep | nmap -sn, netdiscover | `ArpDetector` | `ARP_SWEEP` | 30 distinct target IPs / 10 s | ✅ |
| syn-scan | nmap -sS | `PortScanDetector` | `TCP_PORT_SCAN` | 30 distinct ports / 10 s | ✅ |
| udp-scan | nmap -sU | `PortScanDetector` | `UDP_PORT_SCAN` | 30 distinct ports / 10 s | ✅ |
| stealth-null | nmap -sN | `TcpFlagDetector` | `TCP_NULL_SCAN` | TCP packet with no flags | ✅ |
| stealth-fin | nmap -sF | `TcpFlagDetector` | `TCP_FIN_SCAN` | lone FIN without a session | ✅ |
| stealth-xmas | nmap -sX | `TcpFlagDetector` | `TCP_XMAS_SCAN` | FIN+PSH+URG set together | ✅ |
| brute-ssh | Mirai 2016 (port 22) | `BruteForceDetector` | `SSH_BRUTE_FORCE` | 10 connections / 30 s (local), 4 (external) | ✅ |
| brute-telnet | Mirai 2016 (port 23/2323) | `BruteForceDetector` | `TELNET_BRUTE_FORCE` | 10 login attempts (data-bearing segments) / 30 s | ✅ |

## Block 3 — C2 / exfiltration

| Scenario | Reference | Detector | Alert | Threshold / condition | Status |
|---|---|---|---|---|---|
| beacon | VPNFilter 2018 | `BeaconDetector` | `C2_BEACONING` | 8 regular intervals to one external host, ≥2 s apart, jitter ≤15% | ✅ |
| icmp-tunnel | ptunnel / icmpsh | `IcmpTunnelDetector` | `ICMP_TUNNELING_SUSPECTED` | payload >200 B and entropy >5.5 | ✅ |
| mirai-loader | Mirai 2016 (loader stage) | `IotProtocolDetector` | `IOT_MALWARE_LOADER`, `IOT_TFTP_DOWNLOAD` | download/execute commands in payload on :23; TFTP download | ✅ |
| exfil-burst | NASA JPL 2018 | `ExfilDetector` | `DATA_EXFILTRATION_BURST` | ≥5 MB internal→external / 10 s | ✅ |
| dns-tunnel | iodine, dnscat2 | `DnsDetector` | `DNS_TUNNELING_SUSPECTED` | 15 queries / 30 s with a label ≥40 characters, or a subdomain >25 characters with entropy ≥3.8 or NULL/TXT type | ⚙️ |

## Block 4 — DoS / DDoS

| Scenario | Reference | Detector | Alert | Threshold / condition | Status |
|---|---|---|---|---|---|
| syn-flood | Mirai 2016 / Meris 2021 | `FloodDetector` + volumetric layer | `SYN_FLOOD_FROM_SOURCE`, `SYN_FLOOD_SPOOFED`, `SYN_FLOOD_DETECTED`, `SYN_FLOOD_HIGH_VOLUME` | 1000 pkt / 5 s per source; spoofed: >50 IPs behind one MAC | ✅ |
| udp-flood | Mirai 2016 UDP flood | `FloodDetector` | `UDP_FLOOD_FROM_SOURCE` | 1000 pkt / 5 s | ✅ |
| icmp-flood | Classic ICMP flood | `FloodDetector` | `ICMP_FLOOD_FROM_SOURCE` | 1000 pkt / 5 s (HSRP gateways excluded via `TRUSTED_ICMP_SOURCES`) | ✅ |
| http-flood | Mirai / Meris 2021 (L7) | `FloodDetector` | `HTTP_FLOOD` | 200 HTTP requests / 5 s | ✅ |
| ttl1-flood | Control-plane exhaustion | `FloodDetector` | `TTL_EXPIRY_FLOOD` | 200 packets with TTL≤1 / 5 s | ✅ |
| dns-water-torture | Mirai 2016 | `DnsDetector` | `DNS_WATER_TORTURE` | 60 random subdomains of one domain / 30 s | ✅ |
| overlap-frags | Ripple20 2020 (CVE-2020-11896/-11897) | `FragmentDetector` | `IP_FRAGMENT_OVERLAP` | overlapping IP fragments (first overlap at the IP-payload level) | ✅ |
| ip-in-ip | Ripple20 2020 (CVE-2020-11896/-11900) | `TunnelDetector` | `IP_IN_IP_TUNNEL` | IP-in-IP traffic (proto 4) from the LAN | ✅ |
| gre | Mirai 2016 (GRE IP Flood) | `TunnelDetector` + `FloodDetector` | `GRE_TUNNEL`, `GRE_FLOOD_FROM_SOURCE` | GRE traffic (proto 47) from the LAN; flood 1000 / 5 s | ✅ |
| mirai-scan | Mirai, Okiru, Satori, Mozi | `MiraiScanDetector` | `MIRAI_SCAN_FINGERPRINT` | TCP seq == destination IP, port :23 | ✅ |

## Block 5 — IoT L7

| Scenario | Reference | Detector | Alert | Threshold / condition | Status |
|---|---|---|---|---|---|
| mqtt-anon | Unsecured MQTT brokers | `IotProtocolDetector` | `MQTT_ANONYMOUS_CONNECT`, `MQTT_WILDCARD_SUBSCRIBE` | CONNECT without credentials; subscribe to `#` | ✅ |
| modbus-scan | VPNFilter 2018 (Modbus) | `IotProtocolDetector` | `MODBUS_DEVICE_DISCOVERY` | device-identification request (function 0x11 or 0x2B/0x0E) on :502 | ✅ |
| ssdp-amplify | UPnP/SSDP amplification | `IotProtocolDetector` | `SSDP_AMPLIFICATION_ABUSE` | 50 M-SEARCH requests / 10 s | ✅ |
| coap-amplify | CoAP reflection/amplification | `IotProtocolDetector` | `COAP_AMPLIFICATION_ABUSE` | 50 discovery requests / 10 s | ✅ |
| rtsp-probe | IP-camera botnets | `IotProtocolDetector` | `RTSP_CAMERA_PROBE` | RTSP OPTIONS/DESCRIBE on :554 — **suppressed within the same VLAN as the camera** | 🚫 |

## Block 6 — Lateral movement

| Scenario | Reference | Detector | Alert | Threshold / condition | Status |
|---|---|---|---|---|---|
| lateral-movement | Lateral movement after IoT compromise | `LateralMovementDetector` | `IOT_LATERAL_MOVEMENT` | IoT device opening an admin port (22, 23, 135, 139, 445, 3389, 5985) in another VLAN | ✅ |

## Block 7 — Role profiles (expected behaviour)

Detector: `RoleProfileDetector`. Alert: `ROLE_PROFILE_VIOLATION` (high). It reports every TCP connection **started by** a device with a declared role (recognised by source MAC) that its role profile does not allow. These are manual tests, not part of `playbook2_1.sh`.

Profiles under test: **printer** may only connect to `192.168.20.10:587`; **hvac** may not start any TCP connection.

| Test | Traffic | Expected result | Status | Evidence |
|---|---|---|---|---|
| Allowed connection | printer → 192.168.20.10:587 | no alert | ✅ | manual test; no alert recorded in `NTA.db` |
| Right host, wrong port | printer → 192.168.20.10:445 | `ROLE_PROFILE_VIOLATION` + `IOT_LATERAL_MOVEMENT` | ✅ | both alerts, 18:42:11 UTC |
| Right port, wrong host | printer → 192.168.10.20:587 | `ROLE_PROFILE_VIOLATION` only | ✅ | 18:47:17 UTC |
| Role with an empty profile | hvac → 185.125.190.49:443 | `ROLE_PROFILE_VIOLATION` | ✅ | 18:46:29 UTC (background traffic of the Ubuntu host simulating the HVAC unit) |
| Observe mode | printer → Internet, ports 80 and 443 | program log entry only, no alert | ✅ | `[observe]` log entries (background Ubuntu traffic) |
| Connection to an external host | printer → external address:443 | `ROLE_PROFILE_VIOLATION` | 🧪 | `test_role_profile_violation` |
| Many targets in a short time | device → 200 hosts | at most 10 targets reported per device / 60 s, then a new window | 🧪 | `test_role_profile_limits_reports_but_never_goes_silent` |
| Traffic outside the scope | inbound connections, replies, UDP, devices without a role | no alert | 🧪 | `test_role_profile_ignores_*` |
| Invalid configuration | unknown mode or role | NTA refuses to start with a clear error | 🧪 | `test_role_profile_rejects_wrong_config` |

**Known limits:** UDP and connections opened *to* the device are not checked. Traffic between two devices on the same unmanaged access switch does not reach the sensor. Hosts named in a profile need a fixed IP address (static or DHCP reservation).

## Additional detectors without a playbook scenario

| Detector | Alert | Threshold / condition | Status |
|---|---|---|---|
| `IdsImpersonationDetector` | `IDS_IMPERSONATION` | NTA's MAC with a foreign IP, or NTA's IP with a foreign MAC | 🧪 |
| `VolumetricSpikeDetector` | `VOLUMETRIC_DDOS_DETECTED` | traffic over the last 5 s >20× the 5-minute average | 🧪 |
| `TrafficStructureDetector` | `DISTRIBUTED_DENIAL_OF_SERVICE` | >500 TCP packets / 5 s, >70% unique source IPs | 🧪 |
| `PortScanDetector` | `TCP_HOST_SWEEP`, `UDP_HOST_SWEEP` | one port on 25 distinct hosts / 10 s | ➖ |
| `TcpFlagDetector` | `TCP_SYN_FIN_ANOMALY` | SYN and FIN set together | ➖ |
| `BruteForceDetector` | `FTP_BRUTE_FORCE`, `SMB_BRUTE_FORCE` | 10 connections / 30 s (local), 4 (external) | ➖ |
| `TunnelDetector` | `IPV6_IN_IPV4_TUNNEL` | IPv6-in-IPv4 traffic (proto 41) from the LAN | ➖ |

*Alerts based on SNMP metrics (CPU, memory, interfaces) are outside the scope of this matrix.*

---

## Scenarios not detected live — reasons (not IDS defects)

| Scenario | Status | What's missing |
|---|---|---|
| responder | ⚙️ | A victim must **send a name query** (LLMNR/NBT-NS/mDNS) while responder is running, which it then poisons. `victim_services.sh` only stands up services; it does not emit queries. Trigger: `ping -c1 nonexistent-host` on a victim. |
| dns-tunnel | ⚙️ | Requires an `iodined` server on C2 (started manually) **and** NS delegation of the `tunnel.twojadomena.lab` domain to C2. |
| rtsp-probe | 🚫 | The detector works, but RTSP within the same VLAN as the camera is suppressed by design (a probe from another VLAN would be alerted). |

---

## Changes in this iteration (2026-12-22)

| Area | Change | Effect |
|---|---|---|
| Role profiles | New `RoleProfileDetector` and the `ROLE_PROFILE_MODE`, `DEVICE_ROLES`, `ROLE_PROFILES` settings | detects unexpected connections that match no attack signature |
| Unit tests | 9 new role profile tests | 56 tests in total |
| This matrix | `ARP_SWEEP` threshold corrected (30, not 25) and moved to Block 2, as in the playbook; conditions of several detectors written out in full | the matrix matches the code and `startup_config.py` |

## Fixes introduced in the previous iteration (2026-12-21)

| Area | Change | Effect |
|---|---|---|
| `IP_FRAGMENT_OVERLAP` | Fragment grouping key without `proto`; extent computed from the IP payload (`ip_payload_len`), not the L4 payload | overlap-frags is now detected (previously 0 alerts) |
| `ICMP_FLOOD_FROM_SOURCE` | `TRUSTED_ICMP_SOURCES` list (HSRP gateways .1/.2/.3) — FP suppression, ICMP only, only when the source is a gateway | removed the gateway false positive; the real attack is still detected |
| Telnet test | `test_brute_telnet_from_iot_vlan` now sends data-bearing login segments instead of bare SYNs | test aligned with the working detector |
| Warm-up completion log | `AlertManager.check_warmup()` called every analyzer-loop tick | "Warm-up complete" appears on time, not at the first alert |

*Thresholds: `IDS_THRESHOLDS` in `startup_config.py`. Playbook run (2026-12-21): attacker 192.168.30.104 (IoT VLAN), target 192.168.30.50, C2 192.55.100.10. Role profile tests (2026-12-22): printer 192.168.30.51, HVAC 192.168.30.50.*
