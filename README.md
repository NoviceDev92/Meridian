# Custom BOOTP + DNS Protocol Suite & Mini-Wireshark

A modular C++17 networking lab project implementing **BOOTP** and **DNS** from scratch over UDP sockets, paired with a tailored **Mini-Wireshark** packet dissector, security threat detector, and `.pcap` / `.pcapng` inspector.

## Project Phases

1. **Phase 1 — Protocol Wire Formats & Socket/Tap Foundation** *(Completed)*
   - `include/protocol_headers.hpp`: Big-endian wire serialization/deserialization for BOOTP (RFC 951/1048), DNS (RFC 1035), and the Mini-Wireshark `TapEnvelope` (synthesizing Ethernet II + IPv4 + UDP headers).
   - `include/udp_socket.hpp`: Cross-platform RAII UDP socket wrapper (`Winsock2` on Windows, POSIX sockets on Linux/macOS) and `TapMirror` emitter.
   - `src/phase1_test.cpp`: Unit & loopback tests verifying binary roundtrips and hex dumps.

2. **Phase 2 — Custom BOOTP Engine** *(Completed)*
   - `include/bootp_engine.hpp`: `BootpServer` (static MAC reservations, dynamic subnet pools, Option 6 DNS Server, packet drop simulation), `BootpRelay` (`giaddr` & `hops` cross-subnet forwarding), and `BootpClient` (state machine + exponential backoff).
   - `src/bootp_server_main.cpp`, `src/bootp_relay_main.cpp`, `src/bootp_client_main.cpp`, `src/phase2_test.cpp`.

3. **Phase 3 — Custom DNS Engine & End-to-End Bootstrapped Client** *(Completed)*
   - `include/dns_engine.hpp`: `DnsZoneStore` (`A`, `CNAME` chaining, `PTR`), `DnsCache` (TTL-aware with dynamic remaining-TTL countdown), `DnsServer` (Authoritative + Recursive Forwarding), and `DnsClient`.
   - `config/local_zones.conf`, `config/upstream_zones.conf`: Sample zone files.
   - `src/dns_server_main.cpp`, `src/dns_client_main.cpp`, `src/node_client_main.cpp` (full BOOTP → DNS zero-config client), `src/phase3_test.cpp`.

4. **Phase 4 — Mini-Wireshark Dissector Engine & `.pcap` Exporter** *(Completed)*
   - `include/dissector.hpp`: Layered L2/L3/L4/L7 dissector (`Ethernet II` → `IPv4` → `UDP` → `BOOTP` / `DNS`) with byte-offset tracking for hex highlighting and Wireshark-like display filters.
   - `include/pcap_writer.hpp`: Standard libpcap `.pcap` export & import (`LINKTYPE_ETHERNET`).
   - `include/capture_session.hpp`: Thread-safe live Tap sniffer & packet store.
   - `src/sniffer_cli_main.cpp`, `src/phase4_test.cpp`.

5. **Phase 5 — Mini-Wireshark 3-Pane Visual UI** *(Completed)*
   - `src/mini_wireshark_main.cpp`: Native Win32 3-pane GUI (`mini_wireshark.exe`) featuring:
     - **Pane 1 (Packet List)**: Color-coded rows (`BOOTP` mint-green, `DNS` sky-blue, errors/security alerts light-red) + live capture auto-scroll.
     - **Pane 2 (Protocol Dissector Tree)**: Collapsible layers (`Frame`, `Ethernet II`, `IPv4`, `UDP`, `BOOTP`/`DNS`).
     - **Pane 3 (Hex + ASCII Inspector)**: Custom GDI hex/ASCII view that highlights exact byte ranges when selecting any tree field.
     - **Toolbar & Filter**: Start/Stop Capture, Clear, Open/Save `.pcap`, Display Filter, and one-click **Run BOOTP+DNS Demo** button.

6. **Phase 6 — Wireshark-Fidelity Upgrade** *(Completed)*
   - `include/display_filter.hpp`: Wireshark display-filter language — field names (`ip.src`, `udp.port`, `dns.qry.name`, `dns.flags.rcode`, `bootp.option.domain_name_server`, ...), operators `== != > < >= <= contains matches`, `&& || !` / `and or not`, parentheses, CIDR (`ip.addr == 192.168.10.0/24`).
   - `include/analysis.hpp`: Request/response pairing (`[Response In: N]`, `[Request In: N]`, `[Time: …]`, `dns.time`), retransmission detection, capture statistics, and loopback-address resolution so replies show the client's lab IP instead of `127.0.0.1`.
   - `include/dissector.hpp`: IPv4 header + UDP checksum verification (`[correct]` / `[incorrect, should be …]`, checksum-offload aware), bit-level flag views (`1... .... = Response`), Expert Info (malformed packets, bad checksums), DHCP option names (53, 50, 54, 55, 61…), extra DNS types (`AAAA`, `MX`, `TXT`, `SOA`, `OPT`).
   - `include/pcap_writer.hpp`: Reads classic `.pcap` (either byte order, µs or ns timestamps) **and `.pcapng`** (Wireshark's default save format). Exports carry real epoch timestamps and valid UDP checksums.
   - `src/phase5_test.cpp`: Tests for display filters, pairing, checksums, and pcap/pcapng roundtrips.

7. **Security Hardening, Threat Detection & Fuzzing** *(Completed)*
   - **Parser Hardening** (`include/protocol_headers.hpp`, `include/pcap_writer.hpp`): Bounds checks on all length fields, DNS compression-pointer loop detection, oversize name rejection, and truncation safety.
   - **DNS & BOOTP Hardening** (`include/dns_engine.hpp`): Cryptographically random transaction IDs, forwarder rejection of forged/unmatched upstream replies, out-of-bailiwick record filtering, and client-side forged-reply ignoring without burning retries.
   - **Threat Detector** (`include/analysis.hpp`, `include/display_filter.hpp`): Real-time Expert Info alerts filterable via `security` — detects conflicting/spoofed DNS responses, unsolicited answers, transaction-ID brute-force bursts, suspicious/tunneling DNS names, NXDOMAIN bursts, and rogue BOOTP/DHCP servers.
   - **Tests & Coverage-Guided Fuzzer**: `src/phase6_security_test.cpp` and `src/fuzz_parsers.cpp` (ASan + UBSan + `-fsanitize-coverage=trace-pc`).
   - **CI** (`.github/workflows/ci.yml`): Automated Linux GCC (`-Werror`), ASan+UBSan, 200k-input parser fuzzing, and Windows MinGW (UCRT64) builds & test suites.

### Screenshots

| Normal BOOTP + DNS Capture | Security Alerts (`security` filter) | Spoofed DNS & Rogue BOOTP |
|---|---|---|
| ![Normal Capture](docs/screenshots/normal-capture.png) | ![Security Alerts](docs/screenshots/security-alerts.png) | ![Spoof and Rogue](docs/screenshots/spoof-and-rogue.png) |

### Display Filter Cheat Sheet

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

## Building & Testing

### Windows (MSYS2 / MinGW g++)
Builds all 14 targets including `mini_wireshark.exe`:
```powershell
./build_all.ps1
```

### Linux / macOS (`g++` / `clang++`)
Builds the protocol engines, CLI tools, and test suites (the Win32 GUI is Windows-only):
```bash
./build.sh          # build everything into build/
./build.sh test     # build and run all 6 test suites
./build.sh asan     # build and run tests with AddressSanitizer + UBSan
./build.sh fuzz     # build and run the parser fuzzer (ASan + UBSan)
```

## Live Demo & Attack Lab

1. **All-in-One GUI Demo**: Launch `./build/mini_wireshark.exe` and click **Run BOOTP+DNS Demo** (or run the standalone servers + `node_client.exe` in separate terminals while `mini_wireshark.exe` captures on `127.0.0.1:9999`).
2. **Multi-Terminal CLI Demo**:
   - Terminal 1: `./build/mini_wireshark.exe` (or `./build/sniffer_cli` on Linux/macOS)
   - Terminal 2: `./build/dns_server --port 9153 --zones config/upstream_zones.conf --server-ip 8.8.8.8`
   - Terminal 3: `./build/dns_server --port 9053 --zones config/local_zones.conf --upstream 127.0.0.1 --upstream-port 9153`
   - Terminal 4: `./build/bootp_server`
   - Terminal 5: `./build/node_client --interactive`
3. **Attack Lab & Sample Captures**:
   - Generate loopback-only attack scenarios (`race`, `unsolicited`, `bruteforce`, `tunnel`, `rogue-bootp`, `all`) while capturing:
     ```bash
     python3 tools/attack_lab.py all
     ```
   - Or inspect pre-recorded captures in `samples/bootp-dns-demo.pcap` and `samples/attack-demo.pcap` using Mini-Wireshark or:
     ```bash
     ./build/sniffer_cli --read samples/attack-demo.pcap --filter "security" --stats
     ```

## License

[MIT](LICENSE)
