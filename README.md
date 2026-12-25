# Custom BOOTP + DNS Protocol Suite & Mini-Wireshark

[![CI](https://github.com/NoviceDev92/Meridian/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NoviceDev92/Meridian/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

BOOTP (RFC 951) and DNS (RFC 1035) written from scratch in C++17 over raw UDP, plus **Mini-Wireshark**, a packet analyzer that dissects the traffic and flags attacks on it: spoofed DNS answers, rogue BOOTP servers, DNS tunnelling and more.
The parsers were then attacked on purpose with fuzzing, sanitizers and a Python attack lab, and the bugs that turned up were fixed and covered by regression tests.
**In 30 seconds:** look at the screenshots below, or on Linux run `./build.sh test` to see all 6 test suites pass.

## Results

- **Found and fixed a DNS decompression blow-up.** A crafted **60 KB packet expanded into about 430 MB** of decoded names (about 7,500×). Names are now capped at the RFC 1035 limit of 255 octets, and compression pointers must point backwards.
- **11 security regression tests** ([phase6_security_test.cpp](src/phase6_security_test.cpp)) pass under **AddressSanitizer + UBSan**, on Linux and Windows.
- **A coverage-guided fuzzer runs on every push**: 200k malformed inputs per CI run across 6 targets (BOOTP, DNS, tap datagrams, raw Ethernet frames, pcap/pcapng files, display filters). Locally it ran 4M inputs with no remaining findings.
- **6 attack types detected** in captures: spoofed or conflicting DNS answers, unsolicited answers, transaction-ID brute force, tunnelling-style names, NXDOMAIN bursts and rogue BOOTP servers.
- **DNS cache-poisoning hardening**: random query IDs, and forged or mismatched replies are rejected by both the forwarder and the client.

## Screenshots

| Normal BOOTP + DNS capture | Security alerts (`security` filter) | Spoofed DNS & rogue BOOTP |
|---|---|---|
| ![Normal Capture](docs/screenshots/normal-capture.png) | ![Security Alerts](docs/screenshots/security-alerts.png) | ![Spoof and Rogue](docs/screenshots/spoof-and-rogue.png) |

## Quick start (Linux / macOS)

The GUI is Windows-only, but the protocol engines, CLI analyzer, tests and fuzzer all build with `g++`:

```bash
git clone https://github.com/NoviceDev92/Meridian && cd Meridian
./build.sh test     # build everything (-Werror) and run all 6 test suites
./build.sh asan     # same tests under AddressSanitizer + UBSan
./build.sh fuzz     # run the parser fuzzer

# Show the security alerts in the bundled attack capture, without the GUI:
./build/sniffer_cli --read samples/attack-demo.pcap --filter "security" --stats
```

On **Windows** (MSYS2 / MinGW g++), `./build_all.ps1` builds all 14 targets, including `mini_wireshark.exe`.

## Security findings

| # | Bug | Impact | Fix | Test |
|---|---|---|---|---|
| 1 | DNS name decompression had no total-length limit and accepted forward pointers | A 60 KB packet decoded to about 430 MB (about 7,500×, 469 MB RSS): memory/CPU exhaustion in the dissector | Names limited to 255 octets, pointers must point backwards, reserved label types rejected ([protocol_headers.hpp](include/protocol_headers.hpp)) | Phase 6, tests 1–2 |
| 2 | `memcpy(nullptr, …, 0)` on zero-length RDATA (EDNS0 OPT), found by the fuzzer under UBSan | Undefined behaviour on a valid packet | Early return for zero-length reads | Phase 6, test 3 + CI fuzz job |
| 3 | Forwarder's upstream query ID was the client's ID XOR `0x5A5A` | Anyone who saw or guessed the client's ID knew the upstream ID, making cache poisoning easier | IDs from `std::random_device` | Phase 6, test 5 |
| 4 | Forwarder accepted the first reply on its socket | A forged reply from any source could poison the cache, including out-of-bailiwick records | Check source address, QR bit, ID and question (RFC 5452); keep only records on the queried name's CNAME chain | Phase 6, test 6 |
| 5 | Client accepted the first reply on its socket | Same spoofing risk on the client; a forged reply also used up a retry | The same checks; forged replies are ignored and the client keeps waiting | Phase 6, test 7 |

## Threat detection

The analyzer's Expert Info raises alerts that can be filtered with `security`:

| Alert | Field | Triggers on |
|---|---|---|
| Spoofed / conflicting answer | `dns.security.duplicate_response` | Two different answers to one query |
| Unsolicited answer | `dns.security.unsolicited` | A response with no matching query |
| Question mismatch | `dns.security.question_mismatch` | A response whose question differs from the query |
| ID brute force | `dns.security.id_bruteforce` | A burst of unmatched responses guessing transaction IDs |
| Tunnelling-style name | `dns.security.suspicious_name` | Very long names or labels, or high-entropy labels |
| NXDOMAIN burst | `dns.security.nxdomain_burst` | Many NXDOMAIN answers in a short window |
| Rogue BOOTP server | `bootp.security.rogue_server` | Two servers answering the same request |

Known limits: low-entropy encodings (for example repetitive base32 data) can slip past the name check, and a legitimate NXDOMAIN inside a burst window is flagged too.

### Attack lab

[tools/attack_lab.py](tools/attack_lab.py) replays each attack against the loopback lab. It refuses to send anywhere except loopback.

```bash
python3 tools/attack_lab.py all     # or: race, unsolicited, bruteforce, tunnel, rogue-bootp
```

Run it while Mini-Wireshark or `sniffer_cli` is capturing, or open the pre-recorded [samples/attack-demo.pcap](samples/attack-demo.pcap). [samples/bootp-dns-demo.pcap](samples/bootp-dns-demo.pcap) is a clean capture with no alerts.

## Live demo

1. **GUI**: start `./build/mini_wireshark.exe` and click **Run BOOTP+DNS Demo**.
2. **Multiple terminals**:
   - Terminal 1: `./build/mini_wireshark.exe` (or `./build/sniffer_cli` on Linux/macOS)
   - Terminal 2: `./build/dns_server --port 9153 --zones config/upstream_zones.conf --server-ip 8.8.8.8`
   - Terminal 3: `./build/dns_server --port 9053 --zones config/local_zones.conf --upstream 127.0.0.1 --upstream-port 9153`
   - Terminal 4: `./build/bootp_server`
   - Terminal 5: `./build/node_client --interactive`

### Display filter cheat sheet

| Goal | Filter |
|---|---|
| Security alerts (spoofing, tunnels, rogue BOOTP) | `security` |
| NXDOMAIN answers | `dns.flags.rcode == 3` |
| Everything to/from the lab subnet except DNS | `ip.addr == 192.168.10.0/24 && !dns` |
| Relayed BOOTP | `bootp.hops > 0` |
| Lookups for a domain | `dns.qry.name contains "university"` |
| Slow DNS answers (> 1 ms) | `dns.time > 0.001` |
| Queries that never got an answer | `dns.flags.response == 0 && !dns.response_in` |
| Retransmissions | `bootp.retransmission \|\| dns.retransmission` |
| Damaged frames | `_ws.malformed \|\| udp.checksum.status == bad` |

## How it works

Every node mirrors each datagram it sends to a software tap on UDP `127.0.0.1:9999`. Mini-Wireshark rebuilds Ethernet/IPv4/UDP frames from the tap, dissects them layer by layer, pairs requests with responses, then runs the threat detector.

## Development history

1. **Phase 1: Protocol wire formats & socket/tap foundation**
   - `include/protocol_headers.hpp`: Big-endian wire serialization/deserialization for BOOTP (RFC 951/1048), DNS (RFC 1035), and the Mini-Wireshark `TapEnvelope` (synthesizing Ethernet II + IPv4 + UDP headers).
   - `include/udp_socket.hpp`: Cross-platform RAII UDP socket wrapper (`Winsock2` on Windows, POSIX sockets on Linux/macOS) and `TapMirror` emitter.
   - `src/phase1_test.cpp`: Unit & loopback tests verifying binary roundtrips and hex dumps.

2. **Phase 2: Custom BOOTP engine**
   - `include/bootp_engine.hpp`: `BootpServer` (static MAC reservations, dynamic subnet pools, Option 6 DNS Server, packet drop simulation), `BootpRelay` (`giaddr` & `hops` cross-subnet forwarding), and `BootpClient` (state machine + exponential backoff).
   - `src/bootp_server_main.cpp`, `src/bootp_relay_main.cpp`, `src/bootp_client_main.cpp`, `src/phase2_test.cpp`.

3. **Phase 3: Custom DNS engine & end-to-end bootstrapped client**
   - `include/dns_engine.hpp`: `DnsZoneStore` (`A`, `CNAME` chaining, `PTR`), `DnsCache` (TTL-aware with remaining-TTL countdown), `DnsServer` (authoritative + recursive forwarding), and `DnsClient`.
   - `config/local_zones.conf`, `config/upstream_zones.conf`: Sample zone files.
   - `src/dns_server_main.cpp`, `src/dns_client_main.cpp`, `src/node_client_main.cpp` (full BOOTP → DNS zero-config client), `src/phase3_test.cpp`.

4. **Phase 4: Mini-Wireshark dissector engine & `.pcap` exporter**
   - `include/dissector.hpp`: Layered L2/L3/L4/L7 dissector (`Ethernet II` → `IPv4` → `UDP` → `BOOTP` / `DNS`) with byte-offset tracking for hex highlighting.
   - `include/pcap_writer.hpp`: Standard libpcap `.pcap` export & import (`LINKTYPE_ETHERNET`).
   - `include/capture_session.hpp`: Thread-safe live tap sniffer & packet store.
   - `src/sniffer_cli_main.cpp`, `src/phase4_test.cpp`.

5. **Phase 5: Mini-Wireshark 3-pane GUI**
   - `src/mini_wireshark_main.cpp`: Native Win32 GUI (`mini_wireshark.exe`):
     - **Packet list**: Color-coded rows (`BOOTP` green, `DNS` blue, errors light-red, security alerts dark with red text) + live auto-scroll.
     - **Protocol tree**: Collapsible layers (`Frame`, `Ethernet II`, `IPv4`, `UDP`, `BOOTP`/`DNS`).
     - **Hex + ASCII inspector**: Highlights the exact bytes of the selected tree field.
     - **Toolbar & filter**: Start/Stop Capture, Clear, Open/Save `.pcap`, display filter, and a one-click **Run BOOTP+DNS Demo** button.

6. **Phase 6: Wireshark-fidelity upgrade**
   - `include/display_filter.hpp`: Wireshark display-filter language: field names (`ip.src`, `udp.port`, `dns.qry.name`, `dns.flags.rcode`, `bootp.option.domain_name_server`, ...), operators `== != > < >= <= contains matches`, `&& || !` / `and or not`, parentheses, CIDR (`ip.addr == 192.168.10.0/24`).
   - `include/analysis.hpp`: Request/response pairing (`[Response In: N]`, `[Request In: N]`, `[Time: …]`, `dns.time`), retransmission detection, capture statistics, and loopback-address resolution so replies show the client's lab IP instead of `127.0.0.1`.
   - `include/dissector.hpp`: IPv4 header + UDP checksum verification (checksum-offload aware), bit-level flag views, Expert Info (malformed packets, bad checksums), DHCP option names, extra DNS types (`AAAA`, `MX`, `TXT`, `SOA`, `OPT`).
   - `include/pcap_writer.hpp`: Reads classic `.pcap` (either byte order, µs or ns timestamps) **and `.pcapng`**. Exports carry real epoch timestamps and valid UDP checksums.
   - `src/phase5_test.cpp`: Tests for display filters, pairing, checksums, and pcap/pcapng roundtrips.

7. **Phase 7: Security hardening, threat detection & fuzzing**
   - Parser hardening (`include/protocol_headers.hpp`, `include/pcap_writer.hpp`), DNS anti-spoofing (`include/dns_engine.hpp`) and the threat detector (`include/analysis.hpp`). See [Security findings](#security-findings) and [Threat detection](#threat-detection).
   - `src/phase6_security_test.cpp` (11 tests) and `src/fuzz_parsers.cpp` (ASan + UBSan + `-fsanitize-coverage=trace-pc`).
   - CI (`.github/workflows/ci.yml`): Linux GCC `-Werror`, ASan + UBSan, 200k-input parser fuzzing, and Windows MinGW (UCRT64) builds and tests.

## License

[MIT](LICENSE)
