# Macierz wykrywania — NTA (IoT IDS)

*Stan na 2026-12-21. Źródło: playbook `playbook2_1.sh` (35 scenariuszy ataku), kod detektorów (`_NetTrafic/iotDetectors.py`, `_NetTrafic/volumetricDetectors.py`), progi z `startup_config.py` (`IDS_THRESHOLDS`) oraz żywy przebieg playbooka na labie GNS3.*

## Podsumowanie

- **Wykrywane na żywo: 32 / 35 scenariuszy.**
- **Testy jednostkowe offline: 47 / 47 zielone.**
- Pozostałe **3** scenariusze (responder, dns-tunnel, rtsp-probe) **nie są błędami IDS** — detektory istnieją; brakuje infrastruktury po stronie ataku lub są tłumione z założenia projektowego.

**Legenda statusu:** ✅ potwierdzone na żywo · ⚙️ detektor gotowy, wymaga infrastruktury ataku · 🚫 tłumione z założenia (decyzja projektowa).

---

## Blok 1 — Warstwa L2 / dostęp

| Scenariusz | Referencja | Detektor | Alert | Próg / warunek | Status |
|---|---|---|---|---|---|
| arp-spoof | LAN Turtle / Responder | `ArpDetector` | `ARP_SPOOFING_DETECTED` | zmiana MAC dla znanego IP (po warmupie) | ✅ |
| arp-sweep | nmap -sn, netdiscover | `ArpDetector` | `ARP_SWEEP` | ≥25 różnych IP docelowych / 10 s | ✅ |
| mac-flood | macof / dsniff | `MacFloodDetector` | `MAC_FLOOD_CAM_OVERFLOW` | ~200 nowych MAC / 10 s | ✅ |
| dhcp-starvation | Rogue DHCP / MITM | `DhcpDetector` | `DHCP_STARVATION` | 30 DISCOVER z różnymi MAC / 10 s | ✅ |
| dhcp-rogue | Rogue DHCP + Responder | `DhcpDetector` | `ROGUE_DHCP_SERVER` | OFFER/ACK z IP spoza `TRUSTED_DHCP_SERVERS` | ✅ |
| shadow-mac-ttl | NASA JPL 2018 | `TtlFingerprintDetector` | `DEVICE_FINGERPRINT_CHANGE` | zmiana initial TTL dla (IP, MAC), 3 pakiety z rzędu | ✅ |
| responder | Responder / LAN Turtle | `IotProtocolDetector` | `NAME_RESOLUTION_POISONING` | ≥3 odpowiedzi nazw w cudzym imieniu (LLMNR/NBT-NS/mDNS) | ⚙️ |

## Blok 2 — Rozpoznanie / brute force

| Scenariusz | Referencja | Detektor | Alert | Próg / warunek | Status |
|---|---|---|---|---|---|
| syn-scan | nmap -sS | `PortScanDetector` | `TCP_PORT_SCAN` | 30 różnych portów / 10 s | ✅ |
| udp-scan | nmap -sU | `PortScanDetector` | `UDP_PORT_SCAN` | 30 różnych portów / 10 s | ✅ |
| stealth-null | nmap -sN | `TcpFlagDetector` | `TCP_NULL_SCAN` | pakiet TCP bez flag | ✅ |
| stealth-fin | nmap -sF | `TcpFlagDetector` | `TCP_FIN_SCAN` | sam FIN bez sesji | ✅ |
| stealth-xmas | nmap -sX | `TcpFlagDetector` | `TCP_XMAS_SCAN` | FIN+PSH+URG naraz | ✅ |
| brute-ssh | Mirai 2016 (port 22) | `BruteForceDetector` | `SSH_BRUTE_FORCE` | 10 połączeń / 30 s (lokalny), 4 (zewn.) | ✅ |
| brute-telnet | Mirai 2016 (port 23/2323) | `BruteForceDetector` | `TELNET_BRUTE_FORCE` | 10 prób logowania (segmenty z danymi) / 30 s | ✅ |

## Blok 3 — C2 / eksfiltracja

| Scenariusz | Referencja | Detektor | Alert | Próg / warunek | Status |
|---|---|---|---|---|---|
| beacon | VPNFilter 2018 | `BeaconDetector` | `C2_BEACONING` | regularne, maszynowe łączenia do zewn. (niski jitter) | ✅ |
| icmp-tunnel | ptunnel / icmpsh | `IcmpTunnelDetector` | `ICMP_TUNNELING_SUSPECTED` | duży payload ICMP + wysoka entropia | ✅ |
| mirai-loader | Mirai 2016 (loader) | `IotProtocolDetector` | `IOT_MALWARE_LOADER`, `IOT_TFTP_DOWNLOAD` | payload z komendami download/exec na :23; pobranie TFTP | ✅ |
| exfil-burst | NASA JPL 2018 | `ExfilDetector` | `DATA_EXFILTRATION_BURST` | ≥5 MB wewnętrzny→zewnętrzny / 10 s | ✅ |
| dns-tunnel | iodine, dnscat2 | `DnsDetector` | `DNS_TUNNELING_SUSPECTED` | długie subdomeny, entropia >3.8, ≥15 zapytań | ⚙️ |

## Blok 4 — DoS / DDoS

| Scenariusz | Referencja | Detektor | Alert | Próg / warunek | Status |
|---|---|---|---|---|---|
| syn-flood | Mirai 2016 / Meris 2021 | `FloodDetector` + warstwa wolumetryczna | `SYN_FLOOD_FROM_SOURCE`, `SYN_FLOOD_SPOOFED`, `SYN_FLOOD_DETECTED`, `SYN_FLOOD_HIGH_VOLUME` | 1000 pkt / 5 s per źródło; spoofed: >50 IP na 1 MAC | ✅ |
| udp-flood | Mirai 2016 UDP flood | `FloodDetector` | `UDP_FLOOD_FROM_SOURCE` | 1000 pkt / 5 s | ✅ |
| icmp-flood | Klasyczny ICMP flood | `FloodDetector` | `ICMP_FLOOD_FROM_SOURCE` | 1000 pkt / 5 s (z pominięciem bram HSRP — `TRUSTED_ICMP_SOURCES`) | ✅ |
| http-flood | Mirai / Meris 2021 (L7) | `FloodDetector` | `HTTP_FLOOD` | 200 żądań HTTP / 5 s | ✅ |
| ttl1-flood | Control plane exhaustion | `FloodDetector` | `TTL_EXPIRY_FLOOD` | 200 pakietów TTL≤1 / 5 s | ✅ |
| dns-water-torture | Mirai 2016 | `DnsDetector` | `DNS_WATER_TORTURE` | 60 losowych subdomen jednej domeny / 30 s | ✅ |
| overlap-frags | Ripple20 2020 (CVE-2020-11896/-11897) | `FragmentDetector` | `IP_FRAGMENT_OVERLAP` | nachodzące fragmenty IP (pierwszy overlap na poziomie ładunku IP) | ✅ |
| ip-in-ip | Ripple20 2020 (CVE-2020-11896/-11900) | `TunnelDetector` | `IP_IN_IP_TUNNEL` | ruch IP-in-IP (proto 4) z LAN | ✅ |
| gre | Mirai 2016 (GRE IP Flood) | `TunnelDetector` + `FloodDetector` | `GRE_TUNNEL`, `GRE_FLOOD_FROM_SOURCE` | ruch GRE (proto 47) z LAN; flood 1000 / 5 s | ✅ |
| mirai-scan | Mirai, Okiru, Satori, Mozi | `MiraiScanDetector` | `MIRAI_SCAN_FINGERPRINT` | TCP seq == docelowe IP, port :23 | ✅ |

## Blok 5 — IoT L7

| Scenariusz | Referencja | Detektor | Alert | Próg / warunek | Status |
|---|---|---|---|---|---|
| mqtt-anon | Niezabezpieczone brokery MQTT | `IotProtocolDetector` | `MQTT_ANONYMOUS_CONNECT`, `MQTT_WILDCARD_SUBSCRIBE` | CONNECT bez poświadczeń; subskrypcja `#` | ✅ |
| modbus-scan | VPNFilter 2018 (Modbus) | `IotProtocolDetector` | `MODBUS_DEVICE_DISCOVERY` | zapytanie identyfikacji urządzenia (func 0x11) na :502 | ✅ |
| ssdp-amplify | UPnP/SSDP amplification | `IotProtocolDetector` | `SSDP_AMPLIFICATION_ABUSE` | 50 zapytań M-SEARCH / 10 s | ✅ |
| coap-amplify | CoAP reflection/amplification | `IotProtocolDetector` | `COAP_AMPLIFICATION_ABUSE` | 50 zapytań discovery / 10 s | ✅ |
| rtsp-probe | Botnety kamer IP | `IotProtocolDetector` | `RTSP_CAMERA_PROBE` | RTSP OPTIONS na :554 — **tłumione w tej samej VLAN co kamera** | 🚫 |

## Blok 6 — Ruch boczny

| Scenariusz | Referencja | Detektor | Alert | Próg / warunek | Status |
|---|---|---|---|---|---|
| lateral-movement | Ruch boczny po kompromitacji IoT | `LateralMovementDetector` | `IOT_LATERAL_MOVEMENT` | urządzenie IoT otwiera port admin (np. :22) w innej VLAN | ✅ |

---

## Scenariusze niewykryte na żywo — przyczyny (nie błędy IDS)

| Scenariusz | Status | Czego brakuje |
|---|---|---|
| responder | ⚙️ | Ofiara musi w trakcie działania respondera **wysłać zapytanie nazwy** (LLMNR/NBT-NS/mDNS), które on zatruje. `victim_services.sh` stawia tylko usługi, nie generuje zapytań. Trigger: `ping -c1 nieistniejacy-host` na ofierze. |
| dns-tunnel | ⚙️ | Wymaga serwera `iodined` na C2 (uruchamianego ręcznie) **oraz** delegacji NS domeny `tunnel.twojadomena.lab` na C2. |
| rtsp-probe | 🚫 | Detektor działa, ale RTSP w tej samej VLAN co kamera jest tłumiony z założenia projektowego (próba z innej VLAN byłaby alarmowana). |

---

## Poprawki wprowadzone w tej iteracji (2026-12-21)

| Obszar | Zmiana | Efekt |
|---|---|---|
| `IP_FRAGMENT_OVERLAP` | Klucz grupujący fragmenty bez `proto`; długość liczona z ładunku IP (`ip_payload_len`), nie z payloadu L4 | overlap-frags zaczął być wykrywany (wcześniej 0 alertów) |
| `ICMP_FLOOD_FROM_SOURCE` | Lista `TRUSTED_ICMP_SOURCES` (bramy HSRP .1/.2/.3) — tłumienie FP, tylko dla ICMP, tylko gdy źródłem jest brama | usunięty fałszywy alarm z bramy; realny atak dalej wykrywany |
| Test telnetu | `test_brute_telnet_from_iot_vlan` wysyła segmenty z danymi logowania zamiast gołych SYN | test zgodny z działającym detektorem |
| Log końca warmupu | `AlertManager.check_warmup()` wołane co tick pętli analizatora | „Warm-up complete" pojawia się na czas, nie przy pierwszym alercie |

*Progi: `IDS_THRESHOLDS` w `startup_config.py`. Atakujący w przebiegu referencyjnym: 192.168.30.104 (VLAN IoT); cel: 192.168.30.50; C2: 192.55.100.10.*
