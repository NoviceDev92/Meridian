// ============================================================================
// Phase 6 tests: security
//   1. Parser traps (regressions for what fuzzing and review found):
//      compression-pointer loops, oversize names, length fields larger than
//      the packet, zero-length fields, truncation at every byte
//   2. DNS hardening: random IDs, the forwarder rejects forged upstream
//      replies and never caches out-of-bailiwick records, the client ignores
//      forged replies without burning a retry
//   3. ThreatDetector: spoofed / duplicate / mismatched DNS answers, ID brute
//      force, tunnelling-style names, NXDOMAIN bursts, rogue BOOTP servers
//   4. No false positives on the normal BOOTP + DNS demo traffic
// ============================================================================
#include "bootp_engine.hpp"
#include "capture_session.hpp"
#include "dns_engine.hpp"

#include <chrono>
#include <iostream>
#include <set>
#include <thread>

using namespace netproto;

static int g_failures = 0;
#define CHECK(cond)                                                                \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "  [FAIL] " << __FILE__ << ":" << __LINE__ << "  " #cond "\n"; \
            ++g_failures;                                                          \
        }                                                                          \
    } while (0)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
static std::vector<uint8_t> be16(uint16_t v) { return {static_cast<uint8_t>(v >> 8), static_cast<uint8_t>(v)}; }

static void append(std::vector<uint8_t>& v, std::initializer_list<uint8_t> b) { v.insert(v.end(), b); }
static void append(std::vector<uint8_t>& v, const std::vector<uint8_t>& b) { v.insert(v.end(), b.begin(), b.end()); }

static std::vector<uint8_t> dns_header(uint16_t id, uint16_t flags, uint16_t qd, uint16_t an,
                                       uint16_t ns = 0, uint16_t ar = 0) {
    std::vector<uint8_t> m;
    append(m, be16(id)); append(m, be16(flags));
    append(m, be16(qd)); append(m, be16(an)); append(m, be16(ns)); append(m, be16(ar));
    return m;
}

static bool throws(const std::vector<uint8_t>& m, std::string* what = nullptr) {
    try {
        (void)DnsMessage::deserialize(m.data(), m.size());
        return false;
    } catch (const std::exception& ex) {
        if (what) *what = ex.what();
        return true;
    }
}

static DnsMessage dns_query(uint16_t id, const std::string& name, uint16_t type = 1) {
    DnsMessage q;
    q.id = id;
    q.questions.push_back({name, type, 1});
    return q;
}

static DnsMessage dns_answer(uint16_t id, const std::string& name, const std::string& ip, uint8_t rcode = 0) {
    DnsMessage r = dns_query(id, name);
    r.flags.qr = true;
    r.flags.rcode = rcode;
    if (rcode == 0) r.answers.push_back(DnsResourceRecord::make_a(name, ipv4_from_string(ip), 60));
    return r;
}

// One dissected frame at time t (seconds), the way CaptureSession builds it.
static DissectedPacket frame(uint32_t no, double t, const std::string& src, uint16_t sport,
                             const std::string& dst, uint16_t dport, const std::vector<uint8_t>& payload,
                             AppProtoHint hint) {
    TapEnvelope env;
    env.src_ip = ipv4_from_string(src); env.dst_ip = ipv4_from_string(dst);
    env.src_port = sport; env.dst_port = dport; env.proto_hint = static_cast<uint8_t>(hint);
    env.payload = payload;
    uint64_t ts = 1750000000000000ULL + static_cast<uint64_t>(t * 1e6);
    return PacketDissector::dissect_wire_frame(no, ts, t, env.to_wire_frame(), hint);
}

static DissectedPacket dns_q_frame(uint32_t no, double t, uint16_t id, const std::string& name,
                                   uint16_t client_port = 40000) {
    return frame(no, t, "192.168.10.100", client_port, "192.168.10.2", 9053,
                 dns_query(id, name).serialize(), AppProtoHint::DNS);
}

static DissectedPacket dns_r_frame(uint32_t no, double t, const DnsMessage& m, uint16_t client_port = 40000,
                                   const std::string& from = "192.168.10.2") {
    return frame(no, t, from, 9053, "192.168.10.100", client_port, m.serialize(), AppProtoHint::DNS);
}

static void analyse(std::vector<DissectedPacket>& pkts) {
    TransactionTracker tracker;
    tracker.process_all(pkts);
    ThreatDetector detector;
    detector.process_all(pkts);
}

static size_t count_field(const std::vector<DissectedPacket>& pkts, const std::string& f) {
    size_t n = 0;
    for (const auto& p : pkts) n += p.has_field(f) ? 1 : 0;
    return n;
}

static size_t dissection_bytes(const DissectNode& n) {
    size_t t = n.label.size();
    for (const auto& c : n.children) t += dissection_bytes(c);
    return t;
}

// ---------------------------------------------------------------------------
// 1. Parser traps
// ---------------------------------------------------------------------------
static void test_pointer_loops() {
    std::cout << "[TEST 1] DNS compression pointer loops...\n";
    std::string why;

    // A name that is a pointer to itself (offset 12 -> 12)
    auto self = dns_header(1, 0x0100, 1, 0);
    append(self, {0xC0, 0x0C, 0, 1, 0, 1});
    CHECK(throws(self, &why));
    CHECK(why.find("backwards") != std::string::npos);

    // A -> B -> A: "a" then pointer forward to "b", which points back to "a"
    auto mutual = dns_header(2, 0x0100, 1, 0);
    append(mutual, {1, 'a', 0xC0, 17, 0xFF, 1, 'b', 0xC0, 12, 0, 1, 0, 1});
    CHECK(throws(mutual, &why));
    CHECK(why.find("backwards") != std::string::npos);

    // Pointer past the end of the message
    auto past = dns_header(3, 0x0100, 1, 0);
    append(past, {0xC0, 0xFF, 0, 1, 0, 1});
    CHECK(throws(past));

    // The dissector reports these as malformed instead of hanging or crashing
    auto pkt = PacketDissector::dissect_wire_frame(
        1, 0, 0, frame(1, 0, "1.1.1.1", 40000, "2.2.2.2", 53, self, AppProtoHint::DNS).raw_frame);
    CHECK(pkt.has_field("_ws.malformed"));

    // A legitimate backward pointer still works: answer name -> question name
    auto ok = dns_header(4, 0x8180, 1, 1);
    append(ok, {3, 'w', 'e', 'b', 3, 'l', 'a', 'b', 0, 0, 1, 0, 1});
    append(ok, {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1});
    bool parsed = false;
    try {
        DnsMessage m = DnsMessage::deserialize(ok.data(), ok.size());
        parsed = m.answers.size() == 1 && m.answers[0].name == "web.lab" &&
                 m.answers[0].rdata_as_ipv4() == "10.0.0.1";
    } catch (const std::exception&) {}
    CHECK(parsed);
    std::cout << "  -> self-loop, mutual loop and out-of-range pointers rejected; valid compression decodes\n";
}

static void test_name_length() {
    std::cout << "[TEST 2] RFC 1035 255-octet name limit + amplification...\n";
    auto label = [](std::vector<uint8_t>& v, size_t n) { v.push_back(static_cast<uint8_t>(n)); v.insert(v.end(), n, 'x'); };

    auto exact = dns_header(5, 0x0100, 1, 0);   // 64*3 + 62 + 1 = 255 octets
    label(exact, 63); label(exact, 63); label(exact, 63); label(exact, 61);
    append(exact, {0, 0, 1, 0, 1});
    CHECK(!throws(exact));

    auto over = dns_header(6, 0x0100, 1, 0);    // 256 octets
    label(over, 63); label(over, 63); label(over, 63); label(over, 62);
    append(over, {0, 0, 1, 0, 1});
    std::string why;
    CHECK(throws(over, &why));
    CHECK(why.find("255") != std::string::npos);

    // Reserved label types 0x40 / 0x80
    auto reserved = dns_header(7, 0x0100, 1, 0);
    append(reserved, {0x41, 'a', 0, 0, 1, 0, 1});
    CHECK(throws(reserved));

    // Encoder refuses what the decoder rejects
    std::string long_name = std::string(63, 'a') + "." + std::string(63, 'b') + "." +
                            std::string(63, 'c') + "." + std::string(62, 'd');
    bool refused = false;
    try { PacketWriter w; encode_dns_name(w, long_name); } catch (const std::invalid_argument&) { refused = true; }
    CHECK(refused);

    // The amplification packet: one 2 KB name and ~340 questions pointing at
    // it. Before the fix a 4 KB datagram became ~2 MB of dissection (a 60 KB
    // one ~430 MB); now the over-long name is rejected outright.
    auto amp = dns_header(8, 0x0100, 0, 0);
    for (int i = 0; i < 32; ++i) label(amp, 63);
    append(amp, {0, 0, 1, 0, 1});
    uint16_t q = 1;
    while (amp.size() + 6 <= 4096) { append(amp, {0xC0, 0x0C, 0, 1, 0, 1}); ++q; }
    amp[4] = static_cast<uint8_t>(q >> 8); amp[5] = static_cast<uint8_t>(q);
    auto pkt = frame(1, 0, "1.1.1.1", 40000, "2.2.2.2", 9053, amp, AppProtoHint::DNS);
    size_t out = 0;
    for (const auto& l : pkt.layers) out += dissection_bytes(l);
    for (const auto& kv : pkt.fields) out += kv.second.size();
    CHECK(pkt.has_field("_ws.malformed"));
    CHECK(out < 64 * 1024);
    std::cout << "  -> 255-octet names accepted, 256 rejected; 4 KB amplification packet now yields "
              << out << " bytes of dissection\n";
}

static void test_length_fields() {
    std::cout << "[TEST 3] Length fields larger than the packet + zero-length fields...\n";
    // RDLENGTH 0xFFFF on a 4-byte A record
    auto big_rd = dns_header(9, 0x8180, 0, 1);
    append(big_rd, {0, 0, 1, 0, 1, 0, 0, 0, 60, 0xFF, 0xFF, 10, 0, 0, 1});
    CHECK(throws(big_rd));
    auto pkt = frame(1, 0, "2.2.2.2", 9053, "1.1.1.1", 40000, big_rd, AppProtoHint::DNS);
    CHECK(pkt.has_field("_ws.malformed"));

    // 65535 questions announced, none present
    auto qd = dns_header(10, 0x0100, 0xFFFF, 0);
    CHECK(throws(qd));

    // Zero-length RDATA (EDNS0 OPT): used to hit memcpy(nullptr, p, 0)
    auto opt = dns_header(11, 0x8180, 0, 0, 0, 1);
    append(opt, {0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0});
    bool parsed = false;
    try { parsed = DnsMessage::deserialize(opt.data(), opt.size()).additionals.size() == 1; } catch (...) {}
    CHECK(parsed);

    // BOOTP option whose length runs past the payload
    BootpPacket b;
    b.op = 2; b.xid = 0x11223344;
    b.add_string_option(BootpOptionTag::HOSTNAME, "node");
    auto wire = b.serialize();
    wire[240 + 1] = 200;  // hostname option length byte
    auto bp = frame(1, 0, "192.168.10.1", 9067, "192.168.10.100", 9068, wire, AppProtoHint::BOOTP);
    CHECK(bp.has_field("_ws.malformed"));
    bool ok = true;
    try { (void)BootpPacket::deserialize(wire.data(), wire.size()); } catch (const std::exception&) {} catch (...) { ok = false; }
    CHECK(ok);

    // BOOTP serializer refuses an option that cannot fit its 1-byte length
    BootpPacket too_long;
    too_long.add_string_option(BootpOptionTag::DOMAIN_NAME, std::string(300, 'a'));
    bool refused = false;
    try { (void)too_long.serialize(); } catch (const std::invalid_argument&) { refused = true; }
    CHECK(refused);

    // Capture files: absurd record / block lengths stop the reader cleanly
    std::vector<uint8_t> pcap = {0xD4, 0xC3, 0xB2, 0xA1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                 0xFF, 0xFF, 0, 0, 1, 0, 0, 0,
                                 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    std::vector<PcapStorage::RawRecord> recs;
    std::string err;
    CHECK(PcapStorage::read_records_from_buffer(pcap, recs, err) && recs.empty());
    std::vector<uint8_t> ng = {0x0A, 0x0D, 0x0D, 0x0A, 8, 0, 0, 0, 0x4D, 0x3C, 0x2B, 0x1A,
                               0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    CHECK(PcapStorage::read_records_from_buffer(ng, recs, err) && recs.empty());
    std::cout << "  -> oversize RDLENGTH/QDCOUNT/option length rejected, zero-length RDATA parses\n";
}

static void test_truncation_sweep() {
    std::cout << "[TEST 4] Truncate valid packets at every byte...\n";
    auto resp = dns_header(12, 0x8180, 1, 2);
    append(resp, {10, 'f', 'i', 'l', 'e', 's', 'e', 'r', 'v', 'e', 'r', 3, 'l', 'a', 'b', 0, 0, 1, 0, 1});
    append(resp, {0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 7, 5, 'n', 'a', 's', '0', '1', 0});
    append(resp, {0xC0, 0x2C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 168, 10, 50});  // owner -> "nas01" at 44

    BootpPacket b;
    b.op = 2; b.xid = 0xCAFEBABE;
    b.add_ip_option(BootpOptionTag::DNS_SERVER, ipv4_from_string("192.168.10.2"));
    b.add_string_option(BootpOptionTag::DOMAIN_NAME, "lab.local");
    auto bootp = b.serialize();

    size_t cases = 0, unexpected = 0;
    for (size_t n = 0; n <= resp.size(); ++n) {
        std::vector<uint8_t> cut(resp.begin(), resp.begin() + static_cast<std::ptrdiff_t>(n));
        try { (void)DnsMessage::deserialize(cut.data(), cut.size()); } catch (const std::exception&) {} catch (...) { ++unexpected; }
        try { (void)frame(1, 0, "2.2.2.2", 9053, "1.1.1.1", 40000, cut, AppProtoHint::DNS); } catch (...) { ++unexpected; }
        ++cases;
    }
    for (size_t n = 0; n <= bootp.size(); ++n) {
        std::vector<uint8_t> cut(bootp.begin(), bootp.begin() + static_cast<std::ptrdiff_t>(n));
        try { (void)BootpPacket::deserialize(cut.data(), cut.size()); } catch (const std::exception&) {} catch (...) { ++unexpected; }
        try { (void)frame(1, 0, "1.1.1.1", 9067, "2.2.2.2", 9068, cut, AppProtoHint::BOOTP); } catch (...) { ++unexpected; }
        ++cases;
    }
    // Truncated Ethernet / IPv4 / UDP headers too
    auto full = frame(1, 0, "2.2.2.2", 9053, "1.1.1.1", 40000, resp, AppProtoHint::DNS).raw_frame;
    for (size_t n = 0; n <= full.size(); ++n) {
        std::vector<uint8_t> cut(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(n));
        try { (void)PacketDissector::dissect_wire_frame(1, 0, 0, cut); } catch (...) { ++unexpected; }
        ++cases;
    }
    CHECK(unexpected == 0);
    std::cout << "  -> " << cases << " truncated inputs, " << unexpected << " escaped exceptions\n";
}

// ---------------------------------------------------------------------------
// 2. DNS hardening
// ---------------------------------------------------------------------------
static void test_random_ids() {
    std::cout << "[TEST 5] Transaction IDs are random...\n";
    std::set<uint16_t> ids;
    for (int i = 0; i < 2000; ++i) ids.insert(dns_random_id());
    // 2000 draws from 65536 values: ~30 collisions expected, so ~1970 distinct
    CHECK(ids.size() > 1900);
    std::cout << "  -> " << ids.size() << " distinct IDs in 2000 draws\n";
}

static void test_forwarder_rejects_forgeries() {
    std::cout << "[TEST 6] Forwarder: forged upstream replies ignored, no out-of-bailiwick caching...\n";
    UdpSocket fake_upstream;
    fake_upstream.bind(0, "127.0.0.1");
    fake_upstream.set_timeout_ms(2000);

    DnsServerConfig cfg;
    cfg.listen_port = 0;
    cfg.upstream_ip = "127.0.0.1";
    cfg.upstream_port = fake_upstream.local_port();
    cfg.upstream_timeout_ms = 1500;
    cfg.enable_tap = false;
    DnsServer server(cfg);
    std::thread srv_t([&]() { server.run(false); });

    std::vector<uint16_t> seen_ids;
    std::thread up_t([&]() {
        for (int round = 0; round < 2; ++round) {
            std::vector<uint8_t> buf; std::string ip; uint16_t port = 0;
            if (fake_upstream.recv_from(buf, ip, port) <= 0) return;
            DnsMessage fwd = DnsMessage::deserialize(buf.data(), buf.size());
            seen_ids.push_back(fwd.id);
            const std::string qn = fwd.questions[0].qname;
            if (round == 0) {
                // 1. wrong transaction ID
                fake_upstream.send_to(dns_answer(static_cast<uint16_t>(fwd.id + 1), qn, "6.6.6.6").serialize(), ip, port);
                // 2. right ID, different question
                fake_upstream.send_to(dns_answer(fwd.id, "evil.example", "6.6.6.6").serialize(), ip, port);
                // 3. right ID and question, but from another port (off-path forger)
                UdpSocket other; other.bind(0, "127.0.0.1");
                other.send_to(dns_answer(fwd.id, qn, "6.6.6.6").serialize(), ip, port);
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                // 4. genuine answer, smuggling an extra record for another name
                DnsMessage good = dns_answer(fwd.id, qn, "10.20.30.40");
                good.answers.push_back(DnsResourceRecord::make_a("bank.example", ipv4_from_string("6.6.6.6"), 3600));
                fake_upstream.send_to(good.serialize(), ip, port);
            } else {
                fake_upstream.send_to(dns_answer(fwd.id, qn, "", 3).serialize(), ip, port);  // NXDOMAIN
            }
        }
    });

    auto ask = [&](uint16_t id, const std::string& name) {
        UdpSocket c; c.bind(0, "127.0.0.1"); c.set_timeout_ms(3000);
        c.send_to(dns_query(id, name).serialize(), "127.0.0.1", server.bound_port());
        std::vector<uint8_t> buf; std::string ip; uint16_t port = 0;
        if (c.recv_from(buf, ip, port) <= 0) return DnsMessage{};
        return DnsMessage::deserialize(buf.data(), buf.size());
    };
    DnsMessage r1 = ask(0x1234, "dept.university.edu");
    DnsMessage r2 = ask(0x4321, "bank.example");  // must NOT come from the cache
    server.stop();
    srv_t.join();
    up_t.join();

    CHECK(r1.id == 0x1234 && r1.flags.rcode == 0);
    CHECK(r1.answers.size() == 1 && r1.answers[0].rdata_as_ipv4() == "10.20.30.40");
    CHECK(server.rejected_upstream_replies() == 3);
    CHECK(r2.flags.rcode == 3);
    for (const auto& a : r2.answers) CHECK(a.rdata_as_ipv4() != "6.6.6.6");
    CHECK(seen_ids.size() == 2);
    if (seen_ids.size() == 2) {
        CHECK(!(seen_ids[0] == (0x1234 ^ 0x5A5A) && seen_ids[1] == (0x4321 ^ 0x5A5A)));  // old derivation
    }
    std::cout << "  -> 3 forged replies ignored, genuine answer used, smuggled bank.example record not cached\n";
}

static void test_client_ignores_forgeries() {
    std::cout << "[TEST 7] Client: forged replies ignored without burning a retry...\n";
    UdpSocket fake_server;
    fake_server.bind(0, "127.0.0.1");
    fake_server.set_timeout_ms(1500);

    int queries = 0;
    std::thread t([&]() {
        std::vector<uint8_t> buf; std::string ip; uint16_t port = 0;
        if (fake_server.recv_from(buf, ip, port) <= 0) return;
        ++queries;
        DnsMessage q = DnsMessage::deserialize(buf.data(), buf.size());
        const std::string qn = q.questions[0].qname;
        fake_server.send_to(dns_answer(static_cast<uint16_t>(q.id ^ 0x8000), qn, "6.6.6.6").serialize(), ip, port);
        fake_server.send_to(dns_answer(q.id, "other.example", "6.6.6.6").serialize(), ip, port);
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        fake_server.send_to(dns_answer(q.id, qn, "192.168.10.50").serialize(), ip, port);
        // Any resend now would mean a forged reply consumed an attempt
        fake_server.set_timeout_ms(400);
        while (fake_server.recv_from(buf, ip, port) > 0) ++queries;
    });

    DnsClientOptions o;
    o.server_port = fake_server.local_port();
    o.timeout_ms = 300;
    o.enable_tap = false;
    o.verbose = false;
    DnsClient client(o);
    DnsLookupResult r = client.resolve("nas01.lab.local");
    t.join();

    CHECK(r.success && r.resolved_ip == "192.168.10.50");
    CHECK(client.rejected_replies() == 2);
    CHECK(queries == 1);
    std::cout << "  -> 2 forged replies ignored, genuine answer accepted on the first attempt\n";
}

// ---------------------------------------------------------------------------
// 3. ThreatDetector
// ---------------------------------------------------------------------------
static void test_detect_dns_spoofing() {
    std::cout << "[TEST 8] Detect spoofed / duplicate / mismatched DNS answers...\n";
    {   // matched pair: no alert; unsolicited response: alert
        std::vector<DissectedPacket> p;
        p.push_back(dns_q_frame(1, 0.00, 0x1111, "web.lab.local"));
        p.push_back(dns_r_frame(2, 0.01, dns_answer(0x1111, "web.lab.local", "192.168.10.80")));
        p.push_back(dns_r_frame(3, 0.02, dns_answer(0x2222, "web.lab.local", "6.6.6.6")));
        analyse(p);
        CHECK(!p[1].has_field("security"));
        CHECK(p[2].has_field("dns.security.unsolicited"));
        CHECK(p[2].expert_level == ExpertLevel::Warn);
    }
    {   // second response with a different answer: both responses flagged as conflict
        std::vector<DissectedPacket> p;
        p.push_back(dns_q_frame(1, 0.00, 0x3333, "bank.lab.local"));
        p.push_back(dns_r_frame(2, 0.01, dns_answer(0x3333, "bank.lab.local", "6.6.6.6"), 40000, "6.6.6.6"));
        p.push_back(dns_r_frame(3, 0.02, dns_answer(0x3333, "bank.lab.local", "192.168.10.90")));
        analyse(p);
        CHECK(p[1].field_value("dns.security.duplicate_response") == "conflict");
        CHECK(p[2].field_value("dns.security.duplicate_response") == "conflict");
        CHECK(p[2].expert_level == ExpertLevel::Error);
    }
    {   // same ID and port, different question
        std::vector<DissectedPacket> p;
        p.push_back(dns_q_frame(1, 0.00, 0x4444, "web.lab.local"));
        p.push_back(dns_r_frame(2, 0.01, dns_answer(0x4444, "evil.example", "6.6.6.6")));
        analyse(p);
        CHECK(p[1].has_field("dns.security.question_mismatch"));
    }
    {   // ID brute force: many guesses at one client port within a second
        std::vector<DissectedPacket> p;
        p.push_back(dns_q_frame(1, 0.0, 0x5555, "web.lab.local", 41000));
        for (uint16_t i = 0; i < 12; ++i) {
            p.push_back(dns_r_frame(2 + i, 0.001 + i * 0.01, dns_answer(static_cast<uint16_t>(0x6000 + i),
                                                                         "web.lab.local", "6.6.6.6"), 41000));
        }
        analyse(p);
        CHECK(count_field(p, "dns.security.id_bruteforce") >= 3);
    }
    {   // live capture order: response tapped before its query must not stay flagged
        std::vector<DissectedPacket> p;
        p.push_back(dns_r_frame(1, 0.01, dns_answer(0x7777, "web.lab.local", "192.168.10.80")));
        p.push_back(dns_q_frame(2, 0.00, 0x7777, "web.lab.local"));
        TransactionTracker tracker; ThreatDetector det;
        tracker.process(p, 0); det.process(p, 0);
        CHECK(p[0].has_field("dns.security.unsolicited"));
        tracker.process(p, 1); det.process(p, 1);
        CHECK(!p[0].has_field("dns.security.unsolicited"));
        CHECK(!p[0].has_field("security"));
        CHECK(p[0].expert_level == ExpertLevel::None);
    }
    std::cout << "  -> unsolicited, conflicting-duplicate, question-mismatch and ID brute force all flagged\n";
}

static void test_detect_names_and_nxdomain() {
    std::cout << "[TEST 9] Detect tunnelling-style names and NXDOMAIN bursts...\n";
    std::vector<DissectedPacket> p;
    p.push_back(dns_q_frame(1, 0.0, 1, "www.university.edu"));
    p.push_back(dns_q_frame(2, 0.1, 2, "50.10.168.192.in-addr.arpa"));
    p.push_back(dns_q_frame(3, 0.2, 3, "mzxw6ytboi2dqnrvgyzdinbvge3tqojq.t.exfil.example"));  // base32 data
    p.push_back(dns_q_frame(4, 0.3, 4, std::string(55, 'a') + ".long.example"));
    analyse(p);
    CHECK(!p[0].has_field("security"));
    CHECK(!p[1].has_field("security"));
    CHECK(p[2].has_field("dns.security.suspicious_name"));
    CHECK(p[2].field_value("dns.security.suspicious_name").find("random-looking") != std::string::npos);
    CHECK(p[3].field_value("dns.security.suspicious_name").find("label of 55") != std::string::npos);

    auto burst = [](size_t n, double spacing) {
        std::vector<DissectedPacket> v;
        uint32_t no = 1;
        for (size_t i = 0; i < n; ++i) {
            uint16_t id = static_cast<uint16_t>(0x100 + i);
            std::string name = "host" + std::to_string(i) + ".lab.local";
            v.push_back(dns_q_frame(no++, i * spacing, id, name));
            v.push_back(dns_r_frame(no++, i * spacing + 0.001, dns_answer(id, name, "", 3)));
        }
        analyse(v);
        return count_field(v, "dns.security.nxdomain_burst");
    };
    CHECK(burst(10, 0.2) == 10);  // 10 within 2 s: whole burst flagged
    CHECK(burst(9, 0.2) == 0);    // below the threshold
    CHECK(burst(10, 1.0) == 0);   // spread over 9 s: never 10 in one 5 s window
    std::cout << "  -> base32 / 55-char labels flagged, normal and reverse names not; NXDOMAIN threshold works\n";
}

static void test_detect_rogue_bootp() {
    std::cout << "[TEST 10] Detect a second (rogue) BOOTP server...\n";
    auto reply = [](uint32_t no, double t, const std::string& server, const std::string& yi, const std::string& dns) {
        BootpPacket b;
        b.op = 2; b.xid = 0xABCD0001;
        b.siaddr = ipv4_from_string(server);
        b.yiaddr = ipv4_from_string(yi);
        b.set_mac({0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e});
        b.add_ip_option(BootpOptionTag::DNS_SERVER, ipv4_from_string(dns));
        return frame(no, t, server, 9067, yi, 9068, b.serialize(), AppProtoHint::BOOTP);
    };
    BootpPacket req;
    req.xid = 0xABCD0001;
    req.set_mac({0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e});
    std::vector<DissectedPacket> p;
    p.push_back(frame(1, 0.00, "0.0.0.0", 9068, "255.255.255.255", 9067, req.serialize(), AppProtoHint::BOOTP));
    p.push_back(reply(2, 0.01, "192.168.10.1", "192.168.10.105", "192.168.10.2"));
    p.push_back(reply(3, 0.02, "192.168.10.1", "192.168.10.105", "192.168.10.2"));   // same server again
    p.push_back(reply(4, 0.03, "192.168.10.66", "192.168.10.105", "192.168.10.66")); // rogue
    analyse(p);
    CHECK(p[3].field_value("bootp.security.rogue_server") == "192.168.10.66");
    CHECK(p[1].has_field("bootp.security.rogue_server"));
    CHECK(p[3].expert_level == ExpertLevel::Error);
    CHECK(DisplayFilter::compile("bootp.security.rogue_server == 192.168.10.66").valid());
    CHECK(DisplayFilter::compile("security").matches(p[3]));
    std::cout << "  -> rogue server 192.168.10.66 flagged together with the legitimate reply it raced\n";
}

// ---------------------------------------------------------------------------
// 4. No false positives on the normal demo traffic
// ---------------------------------------------------------------------------
static void test_no_false_positives() {
    std::cout << "[TEST 11] Normal BOOTP + DNS demo raises no security alerts...\n";
    CaptureSession session(0, "127.0.0.1");
    session.start();
    uint16_t tap = session.bound_port();

    DnsServerConfig up_cfg;
    up_cfg.listen_port = 0; up_cfg.server_ip = "8.8.8.8"; up_cfg.tap_port = tap;
    DnsServer upstream(up_cfg);
    upstream.zones().add_a("dept.university.edu", "10.20.30.40", 60);
    upstream.zones().add_a("portal.university.edu", "10.20.30.45", 60);
    upstream.zones().add_cname("moodle.university.edu", "portal.university.edu", 60);
    std::thread up_t([&]() { upstream.run(false); });

    DnsServerConfig loc_cfg;
    loc_cfg.listen_port = 0; loc_cfg.server_ip = "192.168.10.2";
    loc_cfg.upstream_ip = "127.0.0.1"; loc_cfg.upstream_port = upstream.bound_port();
    loc_cfg.tap_port = tap;
    DnsServer local_dns(loc_cfg);
    local_dns.zones().add_a("nas01.lab.local", "192.168.10.50", 120);
    local_dns.zones().add_cname("fileserver.lab.local", "nas01.lab.local", 120);
    std::thread loc_t([&]() { local_dns.run(false); });

    BootpServerConfig bcfg;
    bcfg.listen_port = 0; bcfg.bind_ip = "127.0.0.1"; bcfg.tap_port = tap;
    BootpServer bootp_srv(bcfg);
    std::thread b_t([&]() { bootp_srv.run(false); });

    BootpClientOptions bo;
    bo.target_port = bootp_srv.bound_port(); bo.tap_port = tap; bo.verbose = false;
    BootpClient bcli(bo);
    auto net = bcli.acquire_configuration();
    CHECK(net.valid);

    DnsClientOptions dopts;
    dopts.logical_client_ip = ipv4_to_string(net.client_ip);
    dopts.logical_server_ip = ipv4_to_string(net.dns_ip);
    dopts.server_port = local_dns.bound_port(); dopts.tap_port = tap; dopts.verbose = false;
    DnsClient dcli(dopts);
    CHECK(dcli.resolve("fileserver.lab.local").success);
    CHECK(dcli.resolve("dept.university.edu").success);
    CHECK(dcli.resolve("dept.university.edu").success);   // cache hit
    CHECK(dcli.resolve("moodle.university.edu").success); // CNAME via upstream
    CHECK(!dcli.resolve("missing.lab.local").success);    // one NXDOMAIN is normal
    (void)dcli.resolve("50.10.168.192.in-addr.arpa", DnsType::PTR);  // reverse lookup: long but normal

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    bootp_srv.stop(); local_dns.stop(); upstream.stop();
    b_t.join(); loc_t.join(); up_t.join();
    session.stop();

    auto all = session.snapshot();
    auto flagged = session.snapshot("security");
    for (const auto& p : flagged) {
        std::cout << "     unexpected alert on #" << p.number << " " << p.info << "\n";
        for (const auto& m : p.expert_msgs) std::cout << "       " << m << "\n";
    }
    CHECK(all.size() >= 12);
    CHECK(flagged.empty());
    std::cout << "  -> " << all.size() << " frames captured, " << flagged.size() << " security alerts\n";
}

int main() {
    try {
        SocketRuntime runtime;
        test_pointer_loops();
        test_name_length();
        test_length_fields();
        test_truncation_sweep();
        test_random_ids();
        test_forwarder_rejects_forgeries();
        test_client_ignores_forgeries();
        test_detect_dns_spoofing();
        test_detect_names_and_nxdomain();
        test_detect_rogue_bootp();
        test_no_false_positives();
    } catch (const std::exception& ex) {
        std::cerr << "[FATAL] " << ex.what() << "\n";
        return 1;
    }
    if (g_failures) {
        std::cout << "\n=== PHASE 6: " << g_failures << " CHECK(S) FAILED ===\n";
        return 1;
    }
    std::cout << "\n=== ALL PHASE 6 SECURITY TESTS PASSED ===\n";
    return 0;
}
