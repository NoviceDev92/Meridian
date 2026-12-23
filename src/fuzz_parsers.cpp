// ============================================================================
// fuzz_parsers: coverage-guided mutation fuzzer for every parser that reads
// bytes an attacker controls.
//
//   target 0  BOOTP payload   -> BootpPacket::deserialize + dissector
//   target 1  DNS payload     -> DnsMessage::deserialize + dissector + client
//                                CNAME/PTR rdata decode
//   target 2  Tap datagram    -> CaptureSession pipeline (deserialize_tap,
//                                EndpointResolver, to_wire_frame, dissector)
//   target 3  Ethernet frame  -> dissector on raw wire bytes
//   target 4  Capture file    -> pcap / pcapng reader, dissector, analysis
//   target 5  Display filter  -> filter compiler + matching
//
// Every dissected packet is also matched against a set of display filters
// (including a `matches` regex), because the analyst's filter runs over
// strings that came off the wire.
//
// An input is one byte that picks the target, followed by the bytes for that
// target. The same format is used by --repro, by saved crash files and by the
// libFuzzer entry point, so a finding from any of them can be replayed.
//
// Build (Linux, from the repo root):
//   ./build.sh fuzz        (or see the fuzz_parsers line in build.sh)
// Run:
//   build/fuzz_parsers --iterations 200000 --seed 1 --out build/fuzz-findings
//   build/fuzz_parsers --repro build/fuzz-findings/crash-....bin
// With clang, -DMERIDIAN_LIBFUZZER -fsanitize=fuzzer,address,undefined
// builds a libFuzzer binary from the same file instead.
// ============================================================================
#include "analysis.hpp"
#include "dissector.hpp"
#include "pcap_writer.hpp"

#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <random>
#include <string>
#include <vector>

using namespace netproto;

namespace {

constexpr size_t kTargets = 6;
constexpr size_t kMaxPacket = 4096;   // UdpSocket::recv_from buffer size
constexpr size_t kMaxFile = 16384;

// Filters an analyst would plausibly have typed while the packet arrives.
const std::vector<DisplayFilter>& analyst_filters() {
    static const std::vector<DisplayFilter> f = {
        DisplayFilter::compile("dns.qry.name matches \"(a|b)*c\""),
        DisplayFilter::compile("dns.qry.name contains \"lab\""),
        DisplayFilter::compile("dns.flags.rcode == 3 || bootp.hops > 0"),
        DisplayFilter::compile("ip.addr == 192.168.10.0/24 && !dns"),
        DisplayFilter::compile("_ws.malformed || udp.checksum.status == bad"),
        DisplayFilter::compile("bootp.option.domain_name_server == 192.168.10.2"),
    };
    return f;
}

// Rough size of what the dissector produced. A tiny packet that expands into
// megabytes of tree labels is a memory-exhaustion bug even without a crash.
size_t output_bytes(const DissectNode& n) {
    size_t total = n.label.size() + n.field.size();
    for (const auto& c : n.children) total += output_bytes(c);
    return total;
}

size_t output_bytes(const DissectedPacket& p) {
    size_t total = p.info.size();
    for (const auto& l : p.layers) total += output_bytes(l);
    for (const auto& kv : p.fields) total += kv.first.size() + kv.second.size();
    for (const auto& m : p.expert_msgs) total += m.size();
    return total;
}

size_t g_last_output = 0;  // set by run_one, read by the driver

void analyse(std::vector<DissectedPacket>& pkts) {
    TransactionTracker tracker;
    tracker.process_all(pkts);
    (void)CaptureStatistics::compute(pkts).to_string();
    for (const auto& p : pkts) {
        g_last_output += output_bytes(p);
        for (const auto& f : analyst_filters()) (void)f.matches(p);
    }
}

std::vector<uint8_t> wrap_udp(const uint8_t* d, size_t n, uint16_t sport, uint16_t dport, AppProtoHint hint) {
    TapEnvelope env;
    env.src_ip = ipv4_from_string("192.168.10.100");
    env.dst_ip = ipv4_from_string("192.168.10.2");
    env.src_port = sport;
    env.dst_port = dport;
    env.proto_hint = static_cast<uint8_t>(hint);
    env.payload.assign(d, d + n);
    return env.to_wire_frame();
}

void dissect_one(const std::vector<uint8_t>& frame, AppProtoHint hint) {
    std::vector<DissectedPacket> pkts;
    pkts.push_back(PacketDissector::dissect_wire_frame(1, 1700000000000000ULL, 0.0, frame, hint));
    analyse(pkts);
}

// Runs one input. Malformed input may throw std::exception: that is the
// parsers' documented way of rejecting it. Anything else escapes.
void run_one(const uint8_t* data, size_t size) {
    g_last_output = 0;
    if (size == 0) return;
    const uint8_t target = data[0] % kTargets;
    const uint8_t* d = data + 1;
    const size_t n = size - 1;

    switch (target) {
        case 0: {
            try { (void)BootpPacket::deserialize(d, n); } catch (const std::exception&) {}
            dissect_one(wrap_udp(d, n, BOOTP_SERVER_PORT, BOOTP_CLIENT_PORT, AppProtoHint::BOOTP),
                        AppProtoHint::BOOTP);
            break;
        }
        case 1: {
            try {
                DnsMessage m = DnsMessage::deserialize(d, n);
                // What DnsClient::resolve does with CNAME / PTR answers
                for (const auto& rr : m.answers) {
                    if (rr.type == 5 || rr.type == 12) {
                        PacketReader pr(rr.rdata);
                        g_last_output += decode_dns_name(pr).size();
                    }
                }
            } catch (const std::exception&) {}
            dissect_one(wrap_udp(d, n, 40000, DNS_SERVER_PORT, AppProtoHint::DNS), AppProtoHint::DNS);
            dissect_one(wrap_udp(d, n, DNS_SERVER_PORT, 40000, AppProtoHint::DNS), AppProtoHint::DNS);
            break;
        }
        case 2: {
            try {
                TapEnvelope env = TapEnvelope::deserialize_tap(d, n);
                EndpointResolver resolver;
                resolver.resolve(env);
                dissect_one(env.to_wire_frame(), static_cast<AppProtoHint>(env.proto_hint));
            } catch (const std::exception&) {}
            break;
        }
        case 3: {
            dissect_one(std::vector<uint8_t>(d, d + n), AppProtoHint::UNKNOWN);
            break;
        }
        case 4: {
            std::vector<uint8_t> file(d, d + n);
            std::vector<PcapStorage::RawRecord> recs;
            std::string err;
            if (PcapStorage::read_records_from_buffer(file, recs, err)) {
                std::vector<DissectedPacket> pkts;
                uint32_t no = 1;
                for (const auto& r : recs) {
                    pkts.push_back(PacketDissector::dissect_wire_frame(no++, r.ts_us, 0.0, r.frame));
                }
                analyse(pkts);
            }
            break;
        }
        case 5: {
            DisplayFilter f = DisplayFilter::compile(std::string(reinterpret_cast<const char*>(d), n));
            static std::vector<DissectedPacket> sample;
            if (sample.empty()) {
                const uint8_t q[] = {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
                                     3, 'w', 'e', 'b', 3, 'l', 'a', 'b', 5, 'l', 'o', 'c', 'a', 'l', 0,
                                     0, 1, 0, 1};
                sample.push_back(PacketDissector::dissect_wire_frame(
                    1, 0, 0.0, wrap_udp(q, sizeof(q), 40000, 9053, AppProtoHint::DNS), AppProtoHint::DNS));
            }
            for (const auto& p : sample) (void)f.matches(p);
            break;
        }
    }
}

} // namespace

#ifdef MERIDIAN_LIBFUZZER
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    run_one(data, size);
    return 0;
}
#else

// ============================================================================
// Coverage feedback. GCC's -fsanitize-coverage=trace-pc calls this at every
// basic block; we hash the call site into a bitmap and keep any input that
// lights up a new bit. Without the flag the fuzzer still runs, just blind.
// ============================================================================
namespace {
constexpr size_t kMapSize = 1 << 16;
uint8_t g_cov[kMapSize];
uint8_t g_seen[kMapSize];
}

#ifdef MERIDIAN_COVERAGE
// Runs before the sanitizers are initialised, so it must not be instrumented.
extern "C" __attribute__((no_sanitize_coverage, no_sanitize("address", "undefined")))
void __sanitizer_cov_trace_pc() {
    uintptr_t pc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    g_cov[(pc ^ (pc >> 16)) & (kMapSize - 1)] = 1;
}
#endif

extern "C" void __sanitizer_set_death_callback(void (*)(void)) __attribute__((weak));

// UBSan reports go through abort(), not the death callback: make them abort
// (so they count as crashes) with a stack trace, and save the input on SIGABRT.
#define MERIDIAN_NO_INSTR __attribute__((no_sanitize_coverage, no_sanitize("address", "undefined")))
extern "C" MERIDIAN_NO_INSTR const char* __ubsan_default_options() { return "print_stacktrace=1:abort_on_error=1"; }
extern "C" MERIDIAN_NO_INSTR const char* __asan_default_options() { return "abort_on_error=1"; }

namespace {

std::vector<uint8_t> g_current;  // input being run, dumped if a sanitizer kills us
std::string g_out_dir = "build/fuzz-findings";

std::string hex_name(const std::vector<uint8_t>& v) {
    uint64_t h = 1469598103934665603ULL;  // FNV-1a
    for (uint8_t b : v) { h ^= b; h *= 1099511628211ULL; }
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(h));
    return buf;
}

std::string save(const std::string& kind, const std::vector<uint8_t>& v) {
    std::string path = g_out_dir + "/" + kind + "-" + hex_name(v) + ".bin";
    std::ofstream f(path, std::ios::binary);
    f.write(reinterpret_cast<const char*>(v.data()), static_cast<std::streamsize>(v.size()));
    return path;
}

void on_death() {
    std::string path = save("crash", g_current);
    std::fprintf(stderr, "\n[FUZZ] crashing input saved to %s (target %u, %zu bytes)\n",
                 path.c_str(), static_cast<unsigned>(g_current.empty() ? 0 : g_current[0] % kTargets),
                 g_current.size());
}

// ---------------------------------------------------------------------------
// Seeds: one valid example of every structure the parsers understand.
// ---------------------------------------------------------------------------
void put_be16(std::vector<uint8_t>& v, uint16_t x) { v.push_back(x >> 8); v.push_back(x & 0xFF); }
void put_be32(std::vector<uint8_t>& v, uint32_t x) { put_be16(v, x >> 16); put_be16(v, x & 0xFFFF); }
void put_le16(std::vector<uint8_t>& v, uint16_t x) { v.push_back(x & 0xFF); v.push_back(x >> 8); }
void put_le32(std::vector<uint8_t>& v, uint32_t x) { put_le16(v, x & 0xFFFF); put_le16(v, x >> 16); }

std::vector<uint8_t> with_target(uint8_t t, const std::vector<uint8_t>& body) {
    std::vector<uint8_t> v{t};
    v.insert(v.end(), body.begin(), body.end());
    return v;
}

std::vector<uint8_t> seed_dns_response() {
    // Hand-built so it uses compression pointers and several record types.
    std::vector<uint8_t> m;
    put_be16(m, 0xBEEF); put_be16(m, 0x8180);
    put_be16(m, 1); put_be16(m, 6); put_be16(m, 1); put_be16(m, 1);
    const uint8_t qname[] = {10, 'f', 'i', 'l', 'e', 's', 'e', 'r', 'v', 'e', 'r', 3, 'l', 'a', 'b',
                             5, 'l', 'o', 'c', 'a', 'l', 0};
    m.insert(m.end(), qname, qname + sizeof(qname));          // name at offset 12
    put_be16(m, 1); put_be16(m, 1);
    auto rr_hdr = [&](uint16_t type, uint16_t len) {
        put_be16(m, 0xC00C); put_be16(m, type); put_be16(m, 1); put_be32(m, 120); put_be16(m, len);
    };
    rr_hdr(5, 7);  m.insert(m.end(), {5, 'n', 'a', 's', '0', '1', 0}); // CNAME nas01.
    rr_hdr(1, 4);  m.insert(m.end(), {192, 168, 10, 50});
    rr_hdr(28, 16); for (int i = 0; i < 16; ++i) m.push_back(static_cast<uint8_t>(i));
    rr_hdr(15, 4); put_be16(m, 10); put_be16(m, 0xC00C + 11);    // MX -> pointer to "lab.local"
    rr_hdr(16, 6); m.insert(m.end(), {5, 'h', 'e', 'l', 'l', 'o'});
    rr_hdr(12, 2); put_be16(m, 0xC00C);                          // PTR
    rr_hdr(6, 2);  put_be16(m, 0xC017);                          // SOA (authority)
    m.push_back(0); put_be16(m, 41); put_be16(m, 4096); put_be32(m, 0); put_be16(m, 0); // OPT
    return m;
}

std::vector<uint8_t> seed_dns_query() {
    DnsMessage q;
    q.id = 0x1234;
    q.questions.push_back({"dept.university.edu", 1, 1});
    return q.serialize();
}

std::vector<uint8_t> seed_bootp_reply() {
    BootpPacket p;
    p.op = 2; p.xid = 0xCAFEBABE; p.hops = 1;
    p.yiaddr = ipv4_from_string("192.168.10.105");
    p.giaddr = ipv4_from_string("10.0.2.1");
    p.set_mac({0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e});
    p.sname = "bootp-srv.lab.local";
    p.add_ip_option(BootpOptionTag::SUBNET_MASK, ipv4_from_string("255.255.255.0"));
    p.add_ip_option(BootpOptionTag::DNS_SERVER, ipv4_from_string("192.168.10.2"));
    p.add_string_option(BootpOptionTag::HOSTNAME, "node-105");
    p.add_string_option(BootpOptionTag::DOMAIN_NAME, "lab.local");
    p.add_u32_option(BootpOptionTag::LEASE_TIME, 3600);
    BootpOption dhcp; dhcp.tag = 53; dhcp.value = {1}; p.options.push_back(dhcp);
    BootpOption prl;  prl.tag = 55;  prl.value = {1, 3, 6, 15}; p.options.push_back(prl);
    BootpOption cid;  cid.tag = 61;  cid.value = {1, 0, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e}; p.options.push_back(cid);
    return p.serialize();
}

std::vector<uint8_t> seed_pcap(const std::vector<std::vector<uint8_t>>& frames) {
    std::vector<uint8_t> f;
    put_le32(f, PcapStorage::PCAP_MAGIC_USEC); put_le16(f, 2); put_le16(f, 4);
    put_le32(f, 0); put_le32(f, 0); put_le32(f, 65535); put_le32(f, 1);
    uint32_t t = 1700000000;
    for (const auto& fr : frames) {
        put_le32(f, t++); put_le32(f, 0);
        put_le32(f, static_cast<uint32_t>(fr.size())); put_le32(f, static_cast<uint32_t>(fr.size()));
        f.insert(f.end(), fr.begin(), fr.end());
    }
    return f;
}

std::vector<uint8_t> seed_pcapng(const std::vector<std::vector<uint8_t>>& frames) {
    std::vector<uint8_t> f;
    // SHB
    put_le32(f, PcapStorage::PCAPNG_SHB); put_le32(f, 28); put_le32(f, PcapStorage::PCAPNG_BOM);
    put_le16(f, 1); put_le16(f, 0); put_le32(f, 0xFFFFFFFF); put_le32(f, 0xFFFFFFFF); put_le32(f, 28);
    // IDB with if_tsresol = 9 (nanoseconds)
    put_le32(f, 1); put_le32(f, 32); put_le16(f, 1); put_le16(f, 0); put_le32(f, 65535);
    put_le16(f, 9); put_le16(f, 1); f.insert(f.end(), {9, 0, 0, 0});
    put_le16(f, 0); put_le16(f, 0); put_le32(f, 32);
    for (const auto& fr : frames) {
        uint32_t padded = static_cast<uint32_t>((fr.size() + 3) & ~size_t(3));
        uint32_t blen = 32 + padded;
        put_le32(f, 6); put_le32(f, blen); put_le32(f, 0);
        put_le32(f, 0x0017A0B5); put_le32(f, 0x12345678);
        put_le32(f, static_cast<uint32_t>(fr.size())); put_le32(f, static_cast<uint32_t>(fr.size()));
        f.insert(f.end(), fr.begin(), fr.end());
        f.insert(f.end(), padded - fr.size(), 0);
        put_le32(f, blen);
    }
    // SPB
    const auto& fr = frames.front();
    uint32_t padded = static_cast<uint32_t>((fr.size() + 3) & ~size_t(3));
    put_le32(f, 3); put_le32(f, 16 + padded); put_le32(f, static_cast<uint32_t>(fr.size()));
    f.insert(f.end(), fr.begin(), fr.end()); f.insert(f.end(), padded - fr.size(), 0);
    put_le32(f, 16 + padded);
    return f;
}

std::vector<std::vector<uint8_t>> make_seeds() {
    auto bootp = seed_bootp_reply();
    auto dnsq = seed_dns_query();
    auto dnsr = seed_dns_response();
    auto fb = wrap_udp(bootp.data(), bootp.size(), 9067, 9068, AppProtoHint::BOOTP);
    auto fq = wrap_udp(dnsq.data(), dnsq.size(), 40000, 9053, AppProtoHint::DNS);
    auto fr = wrap_udp(dnsr.data(), dnsr.size(), 9053, 40000, AppProtoHint::DNS);

    TapEnvelope env;
    env.src_ip = ipv4_from_string("192.168.10.2"); env.dst_ip = ipv4_from_string("127.0.0.1");
    env.src_port = 9053; env.dst_port = 40000; env.proto_hint = 2; env.payload = dnsr;

    std::vector<std::vector<uint8_t>> s = {
        with_target(0, bootp),
        with_target(1, dnsq),
        with_target(1, dnsr),
        with_target(2, env.serialize_tap()),
        with_target(3, fb), with_target(3, fq), with_target(3, fr),
        with_target(4, seed_pcap({fq, fr, fb})),
        with_target(4, seed_pcapng({fq, fr, fb})),
    };
    const char* filters[] = {"dns && dns.flags.rcode == 3", "!(bootp || dns) and udp",
                             "ip.addr == 192.168.10.0/24", "dns.qry.name matches \"^w.b\""};
    for (const char* f : filters) s.push_back(with_target(5, std::vector<uint8_t>(f, f + std::strlen(f))));
    return s;
}

// ---------------------------------------------------------------------------
// Mutator: generic byte mutations plus the protocol traps we care about.
// ---------------------------------------------------------------------------
class Mutator {
public:
    explicit Mutator(uint64_t seed) : rng_(seed) {}

    size_t below(size_t n) { return n ? std::uniform_int_distribution<size_t>(0, n - 1)(rng_) : 0; }

    std::vector<uint8_t> mutate(std::vector<uint8_t> v, const std::vector<std::vector<uint8_t>>& corpus) {
        const size_t rounds = 1 + below(6);
        for (size_t r = 0; r < rounds; ++r) {
            if (v.size() < 2) { v.push_back(static_cast<uint8_t>(below(256))); continue; }
            const size_t pos = 1 + below(v.size() - 1);  // never touch the target byte
            static const uint8_t interesting8[] = {0x00, 0x01, 0x02, 0x3F, 0x40, 0x7F, 0x80, 0xC0, 0xFE, 0xFF};
            switch (below(10)) {
                case 0: v[pos] ^= static_cast<uint8_t>(1u << below(8)); break;
                case 1: v[pos] = interesting8[below(sizeof(interesting8))]; break;
                case 2: v[pos] = static_cast<uint8_t>(below(256)); break;
                case 3: {  // big-endian length field larger than the packet
                    if (pos + 1 >= v.size()) break;
                    const uint16_t vals[] = {0, 1, 0x00FF, 0x0100, 0x7FFF, 0x8000, 0xFFFF,
                                             static_cast<uint16_t>(v.size() + 1),
                                             static_cast<uint16_t>(v.size() * 2)};
                    uint16_t x = vals[below(sizeof(vals) / sizeof(vals[0]))];
                    v[pos] = x >> 8; v[pos + 1] = x & 0xFF;
                    break;
                }
                case 4: {  // little-endian 32-bit length (pcap / pcapng)
                    if (pos + 3 >= v.size()) break;
                    const uint32_t vals[] = {0, 1, 11, 12, 0xFFFF, 0x40000, 0x7FFFFFFF, 0xFFFFFFFF,
                                             static_cast<uint32_t>(v.size()), static_cast<uint32_t>(v.size() + 4)};
                    uint32_t x = vals[below(sizeof(vals) / sizeof(vals[0]))];
                    for (int i = 0; i < 4; ++i) v[pos + i] = static_cast<uint8_t>(x >> (8 * i));
                    break;
                }
                case 5: {  // DNS compression pointer to anywhere, including itself
                    if (pos + 1 >= v.size()) break;
                    size_t target = below(2) ? (pos - 1) : below(v.size());  // -1: target byte offset
                    v[pos] = static_cast<uint8_t>(0xC0 | ((target >> 8) & 0x3F));
                    v[pos + 1] = static_cast<uint8_t>(target & 0xFF);
                    break;
                }
                case 6: v.resize(1 + below(v.size())); break;                     // truncate
                case 7: {                                                          // duplicate a chunk
                    size_t len = 1 + below(std::min<size_t>(64, v.size() - pos));
                    std::vector<uint8_t> chunk(v.begin() + pos, v.begin() + pos + len);
                    size_t at = 1 + below(v.size() - 1);
                    v.insert(v.begin() + at, chunk.begin(), chunk.end());
                    break;
                }
                case 8: {                                                          // delete a chunk
                    size_t len = 1 + below(std::min<size_t>(32, v.size() - pos));
                    v.erase(v.begin() + pos, v.begin() + pos + len);
                    break;
                }
                case 9: {                                                          // splice another input
                    const auto& o = corpus[below(corpus.size())];
                    if (o.size() < 2) break;
                    size_t from = 1 + below(o.size() - 1);
                    size_t len = 1 + below(std::min<size_t>(128, o.size() - from));
                    for (size_t i = 0; i < len && pos + i < v.size(); ++i) v[pos + i] = o[from + i];
                    break;
                }
            }
        }
        const size_t cap = (v[0] % kTargets == 4) ? kMaxFile : kMaxPacket;
        if (v.size() > cap) v.resize(cap);
        return v;
    }

private:
    std::mt19937_64 rng_;
};

bool new_coverage() {
    bool fresh = false;
    for (size_t i = 0; i < kMapSize; ++i) {
        if (g_cov[i] && !g_seen[i]) { g_seen[i] = 1; fresh = true; }
    }
    std::memset(g_cov, 0, sizeof(g_cov));
    return fresh;
}

size_t coverage_count() {
    size_t c = 0;
    for (size_t i = 0; i < kMapSize; ++i) c += g_seen[i];
    return c;
}

std::vector<uint8_t> read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

int repro(const std::string& path) {
    g_current = read_file(path);
    std::cout << "[FUZZ] replaying " << path << " (" << g_current.size() << " bytes, target "
              << (g_current.empty() ? 0 : g_current[0] % kTargets) << ")\n";
    auto t0 = std::chrono::steady_clock::now();
    run_one(g_current.data(), g_current.size());
    double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    std::cout << "[FUZZ] finished in " << ms << " ms, dissector output " << g_last_output << " bytes\n";
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IOLBF, 0);  // progress lines reach log files promptly
    uint64_t iterations = 100000, seed = 1;
    double slow_ms = 250.0;
    size_t blowup = 256;  // flag inputs whose output exceeds input size * this
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--iterations" && i + 1 < argc) iterations = std::strtoull(argv[++i], nullptr, 10);
        else if (a == "--seed" && i + 1 < argc) seed = std::strtoull(argv[++i], nullptr, 10);
        else if (a == "--out" && i + 1 < argc) g_out_dir = argv[++i];
        else if (a == "--slow-ms" && i + 1 < argc) slow_ms = std::atof(argv[++i]);
        else if (a == "--repro" && i + 1 < argc) return repro(argv[++i]);
        else { std::cerr << "usage: fuzz_parsers [--iterations N] [--seed S] [--out DIR] [--slow-ms MS] | --repro FILE\n"; return 2; }
    }
    if (__sanitizer_set_death_callback) __sanitizer_set_death_callback(on_death);
    std::signal(SIGABRT, [](int) { on_death(); std::signal(SIGABRT, SIG_DFL); std::abort(); });
    std::string mk = "mkdir -p \"" + g_out_dir + "\"";
    if (std::system(mk.c_str()) != 0) { std::cerr << "cannot create " << g_out_dir << "\n"; return 2; }

    std::vector<std::vector<uint8_t>> corpus = make_seeds();
    for (const auto& s : corpus) { g_current = s; run_one(s.data(), s.size()); new_coverage(); }
    std::cout << "[FUZZ] " << corpus.size() << " seeds, " << coverage_count() << " coverage points\n";

    Mutator mut(seed);
    size_t findings = 0;
    auto start = std::chrono::steady_clock::now();
    for (uint64_t it = 1; it <= iterations; ++it) {
        g_current = mut.mutate(corpus[mut.below(corpus.size())], corpus);
        auto t0 = std::chrono::steady_clock::now();
        try {
            run_one(g_current.data(), g_current.size());
        } catch (...) {
            // A std::exception escaping run_one means a caller that does not
            // expect one (the GUI / capture thread) would die.
            ++findings;
            std::cout << "[FUZZ] uncaught exception, saved " << save("exception", g_current) << "\n";
        }
        double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        if (ms > slow_ms) {
            ++findings;
            std::cout << "[FUZZ] slow input (" << static_cast<int>(ms) << " ms), saved "
                      << save("slow", g_current) << "\n";
        }
        if (g_last_output > g_current.size() * blowup + 65536) {
            ++findings;
            std::cout << "[FUZZ] output blow-up (" << g_current.size() << " bytes in -> "
                      << g_last_output << " bytes of dissection), saved " << save("blowup", g_current) << "\n";
        }
        if (new_coverage() && corpus.size() < 20000) corpus.push_back(g_current);
        if (it % 20000 == 0) {
            double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
            std::cout << "[FUZZ] " << it << " execs, " << static_cast<int>(it / s) << "/s, corpus "
                      << corpus.size() << ", coverage " << coverage_count() << ", findings " << findings << "\n";
        }
        if (findings >= 20) { std::cout << "[FUZZ] stopping after 20 findings\n"; break; }
    }
    std::cout << "[FUZZ] done: " << findings << " finding(s), corpus " << corpus.size()
              << ", coverage " << coverage_count() << "\n";
    return findings ? 1 : 0;
}
#endif
