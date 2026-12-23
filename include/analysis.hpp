#pragma once
// ============================================================================
// Capture-level analysis (things that need MORE than one packet to work out)
//
//  * TransactionTracker : pairs DNS queries/responses (ID + client port) and
//                         BOOTP requests/replies (xid + hops), computes the
//                         round-trip time and flags retransmissions, exactly
//                         like Wireshark's "[Response In: N]" / "[Time: ...]".
//  * EndpointResolver   : our servers report the *socket* address they reply
//                         to (127.0.0.1), while clients report their *logical*
//                         lab IP. The resolver learns "logical IP owns port P"
//                         and rewrites loopback destinations, so a query
//                         192.168.10.100 -> 192.168.10.2 is answered by
//                         192.168.10.2 -> 192.168.10.100 (not -> 127.0.0.1).
//  * ThreatDetector     : Expert-Info warnings for spoofed DNS answers, rogue
//                         BOOTP servers, tunnelling-style names, NXDOMAIN bursts.
//  * CaptureStatistics  : protocol hierarchy, DNS reply codes, mean RTT,
//                         BOOTP leases handed out, expert-info counts.
// ============================================================================

#include "dissector.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace netproto {

class TransactionTracker {
public:
    void reset() {
        open_requests_.clear();
        orphan_responses_.clear();
        first_request_.clear();
    }

    // Annotates packets[idx]; may also annotate an earlier packet in the
    // vector (the request) when its response arrives.
    void process(std::vector<DissectedPacket>& packets, size_t idx) {
        DissectedPacket& p = packets[idx];
        if (p.txn_kind == TxnKind::NONE) return;
        const Key key = make_key(p);

        if (!p.txn_response) {
            // Retransmission: same transaction key seen before as a request.
            auto first = first_request_.find(key);
            if (first != first_request_.end()) {
                p.retransmission_of = first->second;
                add_field(p, "retransmission", "1");
                if (p.txn_kind == TxnKind::DNS) {
                    p.fields.emplace("dns.retransmit_request_in", std::to_string(first->second));
                }
                add_note(p, "[Retransmitted request. Original request in: " +
                                std::to_string(first->second) + "]", first->second);
                p.add_expert(ExpertLevel::Note, "Retransmission of frame " + std::to_string(first->second));
                p.info = "[Retransmission] " + p.info;
            } else {
                first_request_[key] = p.number;
            }
            open_requests_[key] = idx;

            // Response that arrived (on the tap) before its request?
            auto orphan = orphan_responses_.find(key);
            if (orphan != orphan_responses_.end()) {
                link(packets, idx, orphan->second);
                orphan_responses_.erase(orphan);
                open_requests_.erase(key);
            }
        } else {
            auto req = open_requests_.find(key);
            if (req != open_requests_.end()) {
                link(packets, req->second, idx);
                open_requests_.erase(req);
            } else {
                orphan_responses_[key] = idx;
            }
        }
        PacketDissector::append_expert_node(p);
    }

    void process_all(std::vector<DissectedPacket>& packets) {
        reset();
        for (size_t i = 0; i < packets.size(); ++i) process(packets, i);
    }

private:
    using Key = std::pair<uint8_t, uint64_t>;

    static Key make_key(const DissectedPacket& p) {
        uint64_t k = (static_cast<uint64_t>(p.txn_id) << 16);
        if (p.txn_kind == TxnKind::DNS) k |= p.txn_client_port;
        else k |= p.txn_hops;
        return {static_cast<uint8_t>(p.txn_kind), k};
    }

    static std::string prefix(const DissectedPacket& p) {
        return p.txn_kind == TxnKind::DNS ? "dns." : "bootp.";
    }

    static void add_field(DissectedPacket& p, const std::string& name, const std::string& v) {
        p.fields.emplace(prefix(p) + name, v);
    }

    // Adds a clickable "[...]" line to the application-layer tree node.
    static void add_note(DissectedPacket& p, const std::string& text, uint32_t link_frame) {
        for (auto it = p.layers.rbegin(); it != p.layers.rend(); ++it) {
            if (it->field == "dns" || it->field == "bootp") {
                it->children.push_back({text, 0, 0, {}, prefix(p) + "analysis", link_frame});
                return;
            }
        }
    }

    static void link(std::vector<DissectedPacket>& packets, size_t req_idx, size_t resp_idx) {
        DissectedPacket& req  = packets[req_idx];
        DissectedPacket& resp = packets[resp_idx];
        double rtt = (static_cast<double>(resp.timestamp_us) - static_cast<double>(req.timestamp_us)) / 1e6;
        if (rtt < 0) rtt = 0;  // tap datagrams from two processes can arrive swapped

        req.response_in = resp.number;
        add_field(req, "response_in", std::to_string(resp.number));
        add_note(req, "[Response In: " + std::to_string(resp.number) + "]", resp.number);

        resp.request_in = req.number;
        resp.rtt_sec = rtt;
        add_field(resp, "response_to", std::to_string(req.number));
        add_field(resp, "time", fmt::seconds(rtt, 9));
        add_note(resp, "[Request In: " + std::to_string(req.number) + "]", req.number);
        add_note(resp, "[Time: " + fmt::seconds(rtt, 9) + " seconds]", 0);
    }

    std::map<Key, size_t> open_requests_;     // key -> index of unanswered request
    std::map<Key, size_t> orphan_responses_;  // key -> index of response w/o request
    std::map<Key, uint32_t> first_request_;   // key -> frame no. of first request
};

// ============================================================================
// ThreatDetector: Expert-Info warnings for traffic that looks like an attack.
// Run it AFTER TransactionTracker on the same packet (it relies on the
// request/response links the tracker made).
//
//   dns.security.unsolicited        response that matches no query we saw
//   dns.security.duplicate_response second response for an answered query
//                                   (value "conflict" when the answers differ)
//   dns.security.question_mismatch  response question differs from the query
//   dns.security.id_bruteforce      burst of unmatched responses to one client
//                                   port (transaction-ID guessing)
//   dns.security.suspicious_name    very long / high-entropy / odd-character
//                                   names (tunnelling, data exfiltration)
//   dns.security.nxdomain_burst     many "no such name" replies to one client
//   bootp.security.rogue_server     two different servers answered one xid
//   security                        present on every packet with an alert
// ============================================================================
class ThreatDetector {
public:
    struct Config {
        size_t   long_name_chars     = 100;   // whole name
        size_t   long_label_chars    = 40;    // one label (max legal is 63)
        size_t   entropy_min_label   = 20;    // only score labels this long
        double   entropy_bits        = 3.7;   // Shannon bits/char; random base32 ~ 4+
        size_t   nxdomain_threshold  = 10;
        double   nxdomain_window_sec = 5.0;
        size_t   unmatched_threshold = 10;
        double   unmatched_window_sec = 1.0;
    };

    ThreatDetector() = default;
    explicit ThreatDetector(Config cfg) : cfg_(cfg) {}

    void reset() {
        answered_.clear();
        nx_times_.clear();
        unmatched_times_.clear();
        bootp_servers_.clear();
    }

    void process_all(std::vector<DissectedPacket>& packets) {
        reset();
        for (size_t i = 0; i < packets.size(); ++i) process(packets, i);
    }

    void process(std::vector<DissectedPacket>& packets, size_t idx) {
        DissectedPacket& p = packets[idx];
        if (p.txn_kind == TxnKind::DNS) {
            check_dns_name(p);
            if (p.txn_response) check_dns_response(packets, idx);
            else if (p.response_in) clear_unsolicited(packets, p.response_in);
        } else if (p.txn_kind == TxnKind::BOOTP && p.txn_response) {
            check_bootp_reply(packets, idx);
        }
        PacketDissector::append_expert_node(p);
    }

    // Shannon entropy in bits per character.
    static double entropy(const std::string& s) {
        if (s.empty()) return 0.0;
        size_t counts[256] = {};
        for (unsigned char c : s) counts[c]++;
        double h = 0.0;
        for (size_t c : counts) {
            if (!c) continue;
            double p = static_cast<double>(c) / static_cast<double>(s.size());
            h -= p * std::log2(p);
        }
        return h;
    }

private:
    using Key = std::pair<uint32_t, uint16_t>;  // DNS id, client port (same as the tracker)

    struct Answered { uint32_t frame; std::string answers; };
    struct BootpOffer { std::string server; uint32_t frame; std::string yiaddr, dns; };

    static constexpr const char* kUnsolicitedTag = "matches no query seen in this capture";

    // ---------------------------------------------------------------- helpers
    static void alert(DissectedPacket& p, ExpertLevel lv, const std::string& field,
                      const std::string& value, const std::string& msg) {
        for (const auto& m : p.expert_msgs) {
            if (m.find(msg) != std::string::npos) return;  // already reported
        }
        p.fields.emplace(field, value);
        p.fields.emplace("security", "");
        p.add_expert(lv, msg);
    }

    static void recompute_level(DissectedPacket& p) {
        p.expert_level = ExpertLevel::None;
        for (const auto& m : p.expert_msgs) {
            ExpertLevel lv = m.rfind("Error:", 0) == 0   ? ExpertLevel::Error
                           : m.rfind("Warning:", 0) == 0 ? ExpertLevel::Warn
                                                         : ExpertLevel::Note;
            if (static_cast<int>(lv) > static_cast<int>(p.expert_level)) p.expert_level = lv;
        }
    }

    static DissectedPacket* by_number(std::vector<DissectedPacket>& packets, uint32_t no) {
        if (no == 0 || no > packets.size()) return nullptr;
        DissectedPacket& p = packets[no - 1];
        return p.number == no ? &p : nullptr;
    }

    static std::string answer_set(const DissectedPacket& p) {
        std::vector<std::string> v;
        for (const char* f : {"dns.a", "dns.aaaa", "dns.cname", "dns.ptr.domain_name"}) {
            auto range = p.fields.equal_range(f);
            for (auto it = range.first; it != range.second; ++it) v.push_back(it->second);
        }
        std::sort(v.begin(), v.end());
        std::string out;
        for (const auto& s : v) out += (out.empty() ? "" : ", ") + s;
        if (out.empty()) out = "rcode " + p.field_value("dns.flags.rcode");
        return out;
    }

    static double ts(const DissectedPacket& p) { return static_cast<double>(p.timestamp_us) / 1e6; }

    // A late-arriving query (live capture, tap datagrams racing) resolves a
    // response we had already called unsolicited: withdraw that alert.
    static void clear_unsolicited(std::vector<DissectedPacket>& packets, uint32_t resp_no) {
        DissectedPacket* r = by_number(packets, resp_no);
        if (!r) return;
        auto& msgs = r->expert_msgs;
        auto it = std::remove_if(msgs.begin(), msgs.end(), [](const std::string& m) {
            return m.find(kUnsolicitedTag) != std::string::npos;
        });
        if (it == msgs.end()) return;
        msgs.erase(it, msgs.end());
        auto f = r->fields.find("dns.security.unsolicited");
        if (f != r->fields.end()) r->fields.erase(f);
        auto s = r->fields.find("security");
        if (s != r->fields.end()) r->fields.erase(s);
        recompute_level(*r);
        PacketDissector::append_expert_node(*r);
    }

    // ------------------------------------------------------------- DNS names
    void check_dns_name(DissectedPacket& p) {
        const std::string name = p.field_value("dns.qry.name");
        if (name.empty()) return;
        const std::string lname = normalize_domain(name);
        auto ends_with = [&](const std::string& suf) {
            return lname.size() >= suf.size() && lname.compare(lname.size() - suf.size(), suf.size(), suf) == 0;
        };
        if (ends_with(".in-addr.arpa") || ends_with(".ip6.arpa")) return;  // reverse lookups are long by design

        std::vector<std::string> reasons;
        if (name.size() > cfg_.long_name_chars) {
            reasons.push_back("name is " + std::to_string(name.size()) + " characters");
        }
        bool odd_chars = false;
        size_t start = 0;
        while (start <= name.size()) {
            size_t dot = name.find('.', start);
            std::string label = name.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
            if (label.size() > cfg_.long_label_chars) {
                reasons.push_back("label of " + std::to_string(label.size()) + " characters");
            }
            if (label.size() >= cfg_.entropy_min_label) {
                double h = entropy(normalize_domain(label));
                if (h >= cfg_.entropy_bits) {
                    reasons.push_back("random-looking label \"" + label.substr(0, 24) +
                                      (label.size() > 24 ? "..." : "") + "\" (" + fmt::seconds(h, 2) +
                                      " bits/char)");
                }
            }
            for (unsigned char c : label) {
                if (!(std::isalnum(c) || c == '-' || c == '_')) odd_chars = true;
            }
            if (dot == std::string::npos) break;
            start = dot + 1;
        }
        if (odd_chars) reasons.push_back("characters outside letters/digits/hyphen");
        if (reasons.empty()) return;

        std::string why;
        for (const auto& r : reasons) why += (why.empty() ? "" : "; ") + r;
        alert(p, ExpertLevel::Warn, "dns.security.suspicious_name", why,
              "Suspicious DNS name (possible tunnelling / data exfiltration): " + why);
    }

    // --------------------------------------------------------- DNS responses
    void check_dns_response(std::vector<DissectedPacket>& packets, size_t idx) {
        DissectedPacket& p = packets[idx];
        const Key key{p.txn_id, p.txn_client_port};
        const std::string client = p.dst_ip + ":" + std::to_string(p.dst_port);

        if (p.request_in) {
            if (DissectedPacket* q = by_number(packets, p.request_in)) {
                if (normalize_domain(q->field_value("dns.qry.name")) != normalize_domain(p.field_value("dns.qry.name")) ||
                    q->field_value("dns.qry.type") != p.field_value("dns.qry.type")) {
                    alert(p, ExpertLevel::Error, "dns.security.question_mismatch", p.field_value("dns.qry.name"),
                          "DNS response is for \"" + p.field_value("dns.qry.name") + "\" but query in frame " +
                              std::to_string(q->number) + " asked for \"" + q->field_value("dns.qry.name") +
                              "\" (possible spoofed answer)");
                }
            }
            answered_[key] = {p.number, answer_set(p)};
        } else {
            auto prev = answered_.find(key);
            if (prev != answered_.end()) {
                const std::string mine = answer_set(p);
                const bool conflict = mine != prev->second.answers;
                const std::string msg =
                    std::string(conflict ? "Conflicting" : "Duplicate") + " DNS response for an already answered query: frame " +
                    std::to_string(prev->second.frame) + " said [" + prev->second.answers + "], frame " +
                    std::to_string(p.number) + " says [" + mine + "]" +
                    (conflict ? " (one of them is likely spoofed: cache-poisoning race)" : "");
                alert(p, conflict ? ExpertLevel::Error : ExpertLevel::Warn,
                      "dns.security.duplicate_response", conflict ? "conflict" : "same", msg);
                if (conflict) {
                    if (DissectedPacket* first = by_number(packets, prev->second.frame)) {
                        alert(*first, ExpertLevel::Error, "dns.security.duplicate_response", "conflict", msg);
                        PacketDissector::append_expert_node(*first);
                    }
                }
            } else {
                alert(p, ExpertLevel::Warn, "dns.security.unsolicited", "1",
                      std::string("DNS response ") + kUnsolicitedTag + " (possible spoofed answer)");
            }

            // Many unmatched responses to one client port in a short window is
            // what guessing the transaction ID looks like.
            auto& times = unmatched_times_[client];
            times.push_back(ts(p));
            while (!times.empty() && ts(p) - times.front() > cfg_.unmatched_window_sec) times.erase(times.begin());
            if (times.size() >= cfg_.unmatched_threshold) {
                alert(p, ExpertLevel::Error, "dns.security.id_bruteforce", std::to_string(times.size()),
                      std::to_string(times.size()) + " unmatched DNS responses to " + client + " within " +
                          fmt::seconds(cfg_.unmatched_window_sec, 1) +
                          " s (possible transaction-ID brute force / Kaminsky-style poisoning)");
            }
        }

        if (p.field_value("dns.flags.rcode") == "3") {
            auto& win = nx_times_[p.dst_ip];
            win.push_back({ts(p), idx});
            while (!win.empty() && ts(p) - win.front().first > cfg_.nxdomain_window_sec) win.erase(win.begin());
            if (win.size() >= cfg_.nxdomain_threshold) {
                const std::string msg = "NXDOMAIN burst: " + std::to_string(win.size()) +
                                        " \"no such name\" replies to " + p.dst_ip + " within " +
                                        fmt::seconds(cfg_.nxdomain_window_sec, 1) +
                                        " s (DGA malware, random-subdomain probing or tunnelling)";
                // Flag the whole burst, not just the packet that crossed the line.
                for (const auto& e : win) {
                    DissectedPacket& b = packets[e.second];
                    if (b.has_field("dns.security.nxdomain_burst")) continue;
                    alert(b, ExpertLevel::Warn, "dns.security.nxdomain_burst", std::to_string(win.size()), msg);
                    if (e.second != idx) PacketDissector::append_expert_node(b);
                }
            }
        }
    }

    // ---------------------------------------------------------- BOOTP replies
    void check_bootp_reply(std::vector<DissectedPacket>& packets, size_t idx) {
        DissectedPacket& p = packets[idx];
        std::string server = p.field_value("bootp.option.dhcp_server_id");
        if (server.empty() || server == "?") server = p.field_value("bootp.ip.server");
        if (server.empty() || server == "0.0.0.0") server = p.src_ip;
        BootpOffer offer{server, p.number, p.field_value("bootp.ip.your"),
                         p.field_value("bootp.option.domain_name_server")};

        auto& offers = bootp_servers_[p.txn_id];
        std::vector<std::string> reported;  // one alert per conflicting server
        for (const auto& o : offers) {
            if (o.server == offer.server) continue;
            if (std::find(reported.begin(), reported.end(), o.server) != reported.end()) continue;
            reported.push_back(o.server);
            const std::string msg =
                "Two BOOTP servers answered transaction " + fmt::hex(p.txn_id, 8) + ": " + o.server +
                " (frame " + std::to_string(o.frame) + ", yiaddr " + o.yiaddr + ", DNS " +
                (o.dns.empty() ? "-" : o.dns) + ") and " + offer.server + " (frame " +
                std::to_string(offer.frame) + ", yiaddr " + offer.yiaddr + ", DNS " +
                (offer.dns.empty() ? "-" : offer.dns) + "): possible rogue BOOTP/DHCP server";
            alert(p, ExpertLevel::Error, "bootp.security.rogue_server", offer.server, msg);
            if (DissectedPacket* first = by_number(packets, o.frame)) {
                alert(*first, ExpertLevel::Error, "bootp.security.rogue_server", o.server, msg);
                PacketDissector::append_expert_node(*first);
            }
        }
        offers.push_back(offer);
    }

    Config cfg_;
    std::map<Key, Answered> answered_;
    std::map<std::string, std::vector<std::pair<double, size_t>>> nx_times_;  // client ip -> (time, idx)
    std::map<std::string, std::vector<double>> unmatched_times_;              // client ip:port -> times
    std::map<uint32_t, std::vector<BootpOffer>> bootp_servers_;               // xid -> offers
};

class EndpointResolver {
public:
    void reset() { port_owner_.clear(); }

    // Call with the tap envelope BEFORE the wire frame is synthesized.
    void resolve(TapEnvelope& env) {
        if (is_logical(env.src_ip)) port_owner_[env.src_port] = env.src_ip;
        if (is_loopback(env.dst_ip)) {
            auto it = port_owner_.find(env.dst_port);
            if (it != port_owner_.end()) env.dst_ip = it->second;
        }
    }

private:
    static bool is_loopback(uint32_t ip) { return (ip >> 24) == 127; }
    static bool is_logical(uint32_t ip) {
        return ip != 0 && ip != 0xFFFFFFFFu && !is_loopback(ip);
    }
    std::map<uint16_t, uint32_t> port_owner_;
};

struct CaptureStatistics {
    size_t frames = 0;
    uint64_t bytes = 0;
    double duration_sec = 0;
    std::map<std::string, size_t> by_protocol;
    std::map<std::string, size_t> dns_rcodes;
    size_t dns_queries = 0, dns_responses = 0, dns_unanswered = 0, retransmissions = 0;
    double dns_rtt_sum = 0; size_t dns_rtt_n = 0; double dns_rtt_max = 0;
    std::vector<std::string> leases;   // "mac -> ip"
    size_t expert_errors = 0, expert_warnings = 0, expert_notes = 0;
    std::map<std::string, size_t> security_alerts;  // field -> packets flagged

    static CaptureStatistics compute(const std::vector<DissectedPacket>& pkts) {
        CaptureStatistics s;
        s.frames = pkts.size();
        for (const auto& p : pkts) {
            s.bytes += p.raw_frame.size();
            s.by_protocol[p.protocol]++;
            if (p.retransmission_of) s.retransmissions++;
            switch (p.expert_level) {
                case ExpertLevel::Error: s.expert_errors++; break;
                case ExpertLevel::Warn:  s.expert_warnings++; break;
                case ExpertLevel::Note:  s.expert_notes++; break;
                default: break;
            }
            if (p.txn_kind == TxnKind::DNS) {
                if (p.txn_response) {
                    s.dns_responses++;
                    s.dns_rcodes[dns_rcode_name(static_cast<uint8_t>(
                        std::atoi(p.field_value("dns.flags.rcode").c_str())))]++;
                    if (p.rtt_sec >= 0) {
                        s.dns_rtt_sum += p.rtt_sec;
                        s.dns_rtt_n++;
                        s.dns_rtt_max = std::max(s.dns_rtt_max, p.rtt_sec);
                    }
                } else {
                    s.dns_queries++;
                    if (!p.response_in && !p.retransmission_of) s.dns_unanswered++;
                }
            }
            for (const auto& kv : p.fields) {
                if (kv.first.find(".security.") != std::string::npos) s.security_alerts[kv.first]++;
            }
            if (p.txn_kind == TxnKind::BOOTP && p.txn_response) {
                s.leases.push_back(p.field_value("bootp.hw.mac_addr") + " -> " +
                                   p.field_value("bootp.ip.your"));
            }
        }
        if (pkts.size() > 1) {
            s.duration_sec = (static_cast<double>(pkts.back().timestamp_us) -
                              static_cast<double>(pkts.front().timestamp_us)) / 1e6;
        }
        return s;
    }

    std::string to_string() const {
        std::ostringstream o;
        o << "Capture: " << frames << " frames, " << bytes << " bytes, "
          << fmt::seconds(duration_sec, 3) << " s\n\n";
        o << "Protocol hierarchy (by top-most dissected layer):\n";
        for (const auto& kv : by_protocol) {
            double pct = frames ? 100.0 * kv.second / frames : 0;
            o << "  " << kv.first << ": " << kv.second << " (" << fmt::seconds(pct, 1) << "%)\n";
        }
        o << "\nDNS: " << dns_queries << " queries, " << dns_responses << " responses";
        if (dns_unanswered) o << ", " << dns_unanswered << " unanswered";
        o << "\n";
        for (const auto& kv : dns_rcodes) o << "  rcode " << kv.first << ": " << kv.second << "\n";
        if (dns_rtt_n) {
            o << "  Response time: avg " << fmt::seconds(1000.0 * dns_rtt_sum / dns_rtt_n, 3)
              << " ms, max " << fmt::seconds(1000.0 * dns_rtt_max, 3) << " ms\n";
        }
        o << "\nBOOTP replies (leases):\n";
        if (leases.empty()) o << "  (none)\n";
        for (const auto& l : leases) o << "  " << l << "\n";
        o << "\nRetransmissions: " << retransmissions << "\n";
        o << "Expert info: " << expert_errors << " error(s), " << expert_warnings
          << " warning(s), " << expert_notes << " note(s)\n";
        o << "\nSecurity alerts (filter: security):\n";
        if (security_alerts.empty()) o << "  (none)\n";
        for (const auto& kv : security_alerts) o << "  " << kv.first << ": " << kv.second << " packet(s)\n";
        return o.str();
    }
};

} // namespace netproto
