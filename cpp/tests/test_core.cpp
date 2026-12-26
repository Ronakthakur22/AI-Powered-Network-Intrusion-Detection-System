// test_core.cpp - unit tests (no network needed). Run with: make test
//
// NOTE: the hand-built packets below are UNIT-TEST inputs for the parser. They prove the
// parsing logic is correct; they do not prove real-time capture works (that is tested
// with real traffic, see README "Testing").
#include <cmath>
#include <cstdio>
#include <fstream>
#include <vector>

#include "behavior.hpp"
#include "flow_table.hpp"
#include "linked_list.hpp"
#include "parser.hpp"
#include "pcap_file.hpp"
#include "ring_buffer.hpp"
#include "signature.hpp"

static int failures = 0, checks = 0;
#define CHECK(cond)                                                      \
    do {                                                                 \
        ++checks;                                                        \
        if (!(cond)) { ++failures; std::printf("  FAIL line %d: %s\n", __LINE__, #cond); } \
    } while (0)

// Build Ethernet + IPv4 + TCP frame by hand.
static std::vector<uint8_t> buildTcp(uint32_t src, uint32_t dst, uint16_t sp, uint16_t dp, uint8_t flags,
                                     const std::string& payload, size_t padding = 0) {
    std::vector<uint8_t> f(14, 0);
    f[12] = 0x08; f[13] = 0x00;  // EtherType IPv4
    size_t total = 20 + 20 + payload.size();
    uint8_t ip[20] = {0x45, 0, uint8_t(total >> 8), uint8_t(total), 0, 0, 0x40, 0, 64, 6, 0, 0,
                      uint8_t(src >> 24), uint8_t(src >> 16), uint8_t(src >> 8), uint8_t(src),
                      uint8_t(dst >> 24), uint8_t(dst >> 16), uint8_t(dst >> 8), uint8_t(dst)};
    uint8_t tcp[20] = {uint8_t(sp >> 8), uint8_t(sp), uint8_t(dp >> 8), uint8_t(dp), 0, 0, 0, 1, 0, 0, 0, 0,
                       0x50, flags, 0xff, 0xff, 0, 0, 0, 0};
    f.insert(f.end(), ip, ip + 20);
    f.insert(f.end(), tcp, tcp + 20);
    f.insert(f.end(), payload.begin(), payload.end());
    f.insert(f.end(), padding, 0);
    return f;
}

static Packet parseOk(const std::vector<uint8_t>& bytes, double ts = 0) {
    RawPacket r;
    r.ts = ts;
    r.wireLen = bytes.size();
    r.bytes = bytes;
    Packet p;
    ParseResult res = parsePacket(r, p);
    CHECK(res == ParseResult::Ok);
    return p;
}

static const uint32_t A = (10u << 24) | (0u << 16) | (0u << 8) | 1;   // 10.0.0.1
static const uint32_t B = (10u << 24) | (0u << 16) | (0u << 8) | 2;   // 10.0.0.2

static void testRingBuffer() {
    std::printf("RingBuffer\n");
    RingBuffer<int> rb(3);
    CHECK(rb.push(1, false) && rb.push(2, false) && rb.push(3, false));
    CHECK(!rb.push(4, false));          // full -> dropped
    CHECK(rb.dropped() == 1);
    int v = 0;
    CHECK(rb.pop(v, 10) == PopResult::Got && v == 1);
    CHECK(rb.push(4, false));           // slot freed; rear index wrapped around
    CHECK(rb.pop(v, 10) == PopResult::Got && v == 2);
    CHECK(rb.pop(v, 10) == PopResult::Got && v == 3);
    CHECK(rb.pop(v, 10) == PopResult::Got && v == 4);  // FIFO order kept across the wrap
    CHECK(rb.pop(v, 10) == PopResult::Timeout);        // empty
    rb.close();
    CHECK(rb.pop(v, 10) == PopResult::Closed);
}

static void testLinkedList() {
    std::printf("LinkedList\n");
    LinkedList<int> l;
    for (int i = 1; i <= 5; ++i) l.push_back(i);
    CHECK(l.size() == 5);
    int expect = 1;
    for (auto* n = l.head(); n; n = n->next) CHECK(n->value == expect++);
    l.clear();
    CHECK(l.size() == 0 && l.head() == nullptr);
}

static void testParser() {
    std::printf("Parser\n");
    Packet p = parseOk(buildTcp(A, B, 51000, 80, TCP_SYN | TCP_ACK, "GET /"));
    CHECK(ipToString(p.srcAddr) == "10.0.0.1" && ipToString(p.dstAddr) == "10.0.0.2");
    CHECK(p.srcPort == 51000 && p.dstPort == 80 && p.protocol == "TCP");
    CHECK(p.tcpFlags == (TCP_SYN | TCP_ACK) && p.payloadLen == 5 && p.payload == "GET /");
    CHECK(p.layers == "Ethernet -> IPv4 -> TCP -> Application");

    Packet padded = parseOk(buildTcp(A, B, 1, 2, TCP_ACK, "", 6));  // 6 bytes Ethernet padding
    CHECK(padded.payloadLen == 0 && padded.payload.empty() && padded.layers == "Ethernet -> IPv4 -> TCP");

    for (size_t keep : {0u, 5u, 13u, 20u, 33u, 40u}) {  // cut frames must be rejected, never read out of bounds
        RawPacket cut;
        cut.bytes = buildTcp(A, B, 1, 2, TCP_ACK, "hello");  // fresh full frame each time
        cut.bytes.resize(keep);
        Packet q;
        CHECK(parsePacket(cut, q) == ParseResult::Truncated);
    }

    RawPacket arp;
    arp.bytes = std::vector<uint8_t>(42, 0);
    arp.bytes[12] = 0x08; arp.bytes[13] = 0x06;
    Packet q;
    CHECK(parsePacket(arp, q) == ParseResult::NotIPv4);
    arp.link = 999;
    CHECK(parsePacket(arp, q) == ParseResult::UnsupportedLink);
}

static void testSignatures() {
    std::printf("SignatureChecker\n");
    SignatureChecker s;
    CHECK(s.scan("GET /index.html").empty());
    CHECK(s.scan("select the blue one").empty());  // harmless word must not alert
    auto a = s.scan("GET /login?user=admin' OR 1=1");
    CHECK(a.size() == 1 && a[0].rule->id == "SIG-SQLI-001" && !a[0].viaDecoded);
    auto b = s.scan("x UnIoN sElEcT y");
    CHECK(b.size() == 1 && b[0].rule->id == "SIG-SQLI-002");
    auto c = s.scan("GET /?id=1%27%20OR%201=1--");  // URL-encoded
    CHECK(c.size() == 1 && c[0].viaDecoded);
    auto d = s.scan("<script>alert(1)</script> and ../../etc/passwd");
    CHECK(d.size() == 2);  // every matching rule is reported
    CHECK(percentDecode("a%20b+c%zz%4") == "a b c%zz%4");
}

static void testFlows() {
    std::printf("FlowTable + features\n");
    std::vector<std::string> reasons;
    std::vector<double> feats;
    FlowTable ft(15, 120, [&](const Flow& f, const char* why) {
        reasons.push_back(why);
        feats = flowFeatures(f);
    });
    // Client 10.0.0.1:50000 -> server 10.0.0.2:80, a full TCP conversation.
    struct Step { uint32_t s, d; uint16_t sp, dp; uint8_t fl; std::string pl; double t; };
    std::vector<Step> steps = {
        {A, B, 50000, 80, TCP_SYN, "", 0.00},           {B, A, 80, 50000, TCP_SYN | TCP_ACK, "", 0.01},
        {A, B, 50000, 80, TCP_ACK, "", 0.02},           {A, B, 50000, 80, TCP_PSH | TCP_ACK, std::string(100, 'a'), 0.03},
        {B, A, 80, 50000, TCP_ACK, std::string(500, 'b'), 0.05}, {A, B, 50000, 80, TCP_FIN | TCP_ACK, "", 0.06},
        {B, A, 80, 50000, TCP_FIN | TCP_ACK, "", 0.07}, {A, B, 50000, 80, TCP_ACK, "", 0.08}};
    for (auto& st : steps) ft.update(parseOk(buildTcp(st.s, st.d, st.sp, st.dp, st.fl, st.pl), st.t));
    CHECK(ft.active() == 1);            // both directions share ONE flow
    CHECK(reasons.empty());             // not finished yet (waiting for the final ACK grace period)
    ft.sweep(10.0);
    CHECK(ft.active() == 0 && reasons.size() == 1 && reasons[0] == "fin");

    const auto& n = featureNames();
    auto get = [&](const char* name) { for (size_t i = 0; i < n.size(); ++i) if (n[i] == name) return feats[i]; return -1.0; };
    CHECK(get("Destination Port") == 80);
    CHECK(get("Total Fwd Packets") == 5 && get("Total Backward Packets") == 3);
    CHECK(get("Total Length of Fwd Packets") == 100 && get("Total Length of Bwd Packets") == 500);
    CHECK(get("Fwd Packet Length Max") == 100 && get("Bwd Packet Length Max") == 500);
    CHECK(std::fabs(get("Flow Duration") - 80000.0) < 1.0);
    CHECK(get("SYN Flag Count") == 2 && get("FIN Flag Count") == 2 && get("ACK Flag Count") == 7);
    CHECK(std::fabs(get("Flow Packets/s") - 8 / 0.08) < 1e-6);
    CHECK(std::fabs(get("Flow IAT Mean") - 80000.0 / 7) < 1.0);

    // A RST ends a flow immediately.
    std::vector<std::string> r2;
    FlowTable ft2(15, 120, [&](const Flow&, const char* why) { r2.push_back(why); });
    ft2.update(parseOk(buildTcp(A, B, 40000, 22, TCP_SYN, ""), 1.0));
    ft2.update(parseOk(buildTcp(B, A, 22, 40000, TCP_RST | TCP_ACK, ""), 1.001));
    CHECK(r2.size() == 1 && r2[0] == "rst" && ft2.active() == 0);
}

static void testBehavior() {
    std::printf("BehaviorDetector\n");
    BehaviorDetector bd;
    int scanAlerts = 0;
    for (uint16_t port = 1; port <= 30; ++port)
        for (auto& a : bd.inspect(parseOk(buildTcp(A, B, 40000, port, TCP_SYN, ""), port * 0.01)))
            if (a.id == "BEH-SCAN-001") ++scanAlerts;
    CHECK(scanAlerts == 1);  // alerts once per window, not 15 times

    BehaviorDetector bd2;
    int normal = 0;
    for (int i = 0; i < 20; ++i)  // 20 connections to the SAME port = normal browsing, not a scan
        normal += bd2.inspect(parseOk(buildTcp(A, B, 40000 + i, 80, TCP_SYN, ""), i * 0.1)).size();
    CHECK(normal == 0);

    BehaviorDetector bd3;
    int flood = 0;
    for (int i = 0; i < 150; ++i)
        for (auto& a : bd3.inspect(parseOk(buildTcp(A, B, 1000 + i, 80, TCP_SYN, ""), i * 0.001)))
            if (a.id == "BEH-SYNFLOOD-001") ++flood;
    CHECK(flood == 1);
}


// ---------------------------------------------------------------- capture-file reader
typedef std::vector<uint8_t> Bytes;
static void put16(Bytes& v, uint16_t x, bool le) { if (le) { v.push_back(x); v.push_back(x >> 8); } else { v.push_back(x >> 8); v.push_back(x); } }
static void put32(Bytes& v, uint32_t x, bool le) { put16(v, le ? x : x >> 16, le); put16(v, le ? x >> 16 : x, le); }
static void writeFile(const char* path, const Bytes& b) { std::ofstream(path, std::ios::binary).write((const char*)b.data(), b.size()); }

static Bytes classicFile(bool le, bool nano, const std::vector<std::pair<double, Bytes>>& pk, uint32_t link = 1) {
    Bytes f;
    put32(f, nano ? 0xA1B23C4D : 0xA1B2C3D4, le);
    put16(f, 2, le); put16(f, 4, le); put32(f, 0, le); put32(f, 0, le); put32(f, 65535, le); put32(f, link, le);
    for (auto& p : pk) {
        uint32_t sec = (uint32_t)p.first;
        double frac = p.first - sec;
        put32(f, sec, le); put32(f, (uint32_t)std::llround(frac * (nano ? 1e9 : 1e6)), le);
        put32(f, p.second.size(), le); put32(f, p.second.size(), le);
        f.insert(f.end(), p.second.begin(), p.second.end());
    }
    return f;
}

static void ngBlock(Bytes& f, uint32_t type, const Bytes& body, bool le) {
    size_t pad = (4 - body.size() % 4) % 4;
    uint32_t total = 12 + body.size() + pad;
    put32(f, type, le); put32(f, total, le);
    f.insert(f.end(), body.begin(), body.end()); f.insert(f.end(), pad, 0);
    put32(f, total, le);
}

// tsresol < 0 means "no option" (default microseconds)
static Bytes ngFile(bool le, int tsresol, const std::vector<std::pair<uint64_t, Bytes>>& pk, bool extras = false) {
    Bytes f, b;
    put32(b, 0x1A2B3C4D, le); put16(b, 1, le); put16(b, 0, le); put32(b, 0xFFFFFFFF, le); put32(b, 0xFFFFFFFF, le);
    ngBlock(f, 0x0A0D0D0A, b, le);                       // Section Header Block
    b.clear(); put16(b, 1, le); put16(b, 0, le); put32(b, 65535, le);
    if (tsresol >= 0) { put16(b, 9, le); put16(b, 1, le); b.push_back((uint8_t)tsresol); b.insert(b.end(), 3, 0); put16(b, 0, le); put16(b, 0, le); }
    ngBlock(f, 1, b, le);                                // Interface Description Block
    if (extras) { Bytes nrb; put32(nrb, 0, le); ngBlock(f, 4, nrb, le); }  // a block type we must skip
    for (auto& p : pk) {
        b.clear(); put32(b, 0, le); put32(b, (uint32_t)(p.first >> 32), le); put32(b, (uint32_t)p.first, le);
        put32(b, p.second.size(), le); put32(b, p.second.size(), le);
        b.insert(b.end(), p.second.begin(), p.second.end());
        ngBlock(f, 6, b, le);                            // Enhanced Packet Block
    }
    return f;
}

static std::vector<RawPacket> readAll(const char* path, std::string* warning = nullptr, bool* opened = nullptr) {
    std::vector<RawPacket> out;
    PcapFileReader r;
    std::string err;
    bool ok = r.open(path, err);
    if (opened) *opened = ok;
    if (!ok) return out;
    RawPacket p;
    while (r.next(p)) out.push_back(p);
    if (warning) *warning = r.warning();
    return out;
}

static void testFileReader() {
    std::printf("PcapFileReader\n");
    const char* path = "test_tmp_capture.bin";
    Bytes a = buildTcp(A, B, 1111, 80, TCP_SYN, ""), b = buildTcp(B, A, 80, 1111, TCP_SYN | TCP_ACK, "");

    for (bool le : {true, false}) {                      // classic pcap, both byte orders
        writeFile(path, classicFile(le, false, {{100.5, a}, {101.25, b}}));
        auto v = readAll(path);
        CHECK(v.size() == 2 && v[0].bytes == a && v[1].bytes == b && v[0].link == 1);
        CHECK(v.size() == 2 && std::fabs(v[0].ts - 100.5) < 1e-9 && std::fabs(v[1].ts - 101.25) < 1e-9);
    }
    writeFile(path, classicFile(false, true, {{7.00000025, a}}));  // nanosecond magic, big-endian
    auto ns = readAll(path);
    CHECK(ns.size() == 1 && std::fabs(ns[0].ts - 7.00000025) < 1e-9);

    for (bool le : {true, false}) {                      // pcapng, default microsecond resolution
        writeFile(path, ngFile(le, -1, {{1500000, a}, {2500000, b}}, /*extras=*/true));
        auto v = readAll(path);
        CHECK(v.size() == 2 && v[0].bytes == a && v[1].bytes == b);
        CHECK(v.size() == 2 && std::fabs(v[0].ts - 1.5) < 1e-9 && std::fabs(v[1].ts - 2.5) < 1e-9);
    }
    writeFile(path, ngFile(true, 9, {{2000000001ULL, a}}));        // nanosecond resolution option
    auto ng9 = readAll(path);
    CHECK(ng9.size() == 1 && std::fabs(ng9[0].ts - 2.000000001) < 1e-9);

    // a file cut in the middle of the second packet: first packet is returned, a warning is set
    Bytes whole = classicFile(true, false, {{1.0, a}, {2.0, b}});
    whole.resize(whole.size() - 5);
    writeFile(path, whole);
    std::string warn;
    auto cutv = readAll(path, &warn);
    CHECK(cutv.size() == 1 && !warn.empty());

    Bytes ngWhole = ngFile(true, -1, {{1000000, a}, {2000000, b}});  // pcapng cut in the middle
    ngWhole.resize(ngWhole.size() - 9);
    writeFile(path, ngWhole);
    warn.clear();
    auto ngcut = readAll(path, &warn);
    CHECK(ngcut.size() == 1 && !warn.empty());

    Bytes corrupt = ngFile(true, -1, {{1000000, a}});                 // absurd block length must not crash
    size_t shbEnd = 28 + 20;                                           // after SHB(28) + IDB(20)
    corrupt[shbEnd + 4] = 0xFF; corrupt[shbEnd + 5] = 0xFF; corrupt[shbEnd + 6] = 0xFF; corrupt[shbEnd + 7] = 0x7F;
    writeFile(path, corrupt);
    warn.clear();
    CHECK(readAll(path, &warn).empty() && !warn.empty());

    bool opened = true;
    writeFile(path, Bytes{'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd', '!', '!', '!', '!', '!', '!', '!', '!', '!', '!', '!', '!', '!', '!'});
    readAll(path, nullptr, &opened);
    CHECK(!opened);                                                     // unknown magic number
    writeFile(path, Bytes{});
    readAll(path, nullptr, &opened);
    CHECK(!opened);                                                     // empty file
    readAll("definitely_missing_file.pcap", nullptr, &opened);
    CHECK(!opened);
    std::remove(path);
}

static void testLinkTypes() {
    std::printf("Link types (loopback, raw IP)\n");
    Bytes eth = buildTcp(A, B, 5555, 8080, TCP_SYN, "x");
    Bytes ip(eth.begin() + 14, eth.end());
    RawPacket r;
    r.wireLen = ip.size() + 4;
    Packet p;

    r.link = LINK_RAW;
    r.bytes = ip;
    CHECK(parsePacket(r, p) == ParseResult::Ok && p.dstPort == 8080 && p.layers == "IPv4 -> TCP -> Application");

    for (bool le : {true, false}) {                      // Npcap loopback writes the family in host (little-endian) order
        r.link = LINK_NULL;
        r.bytes = le ? Bytes{2, 0, 0, 0} : Bytes{0, 0, 0, 2};
        r.bytes.insert(r.bytes.end(), ip.begin(), ip.end());
        CHECK(parsePacket(r, p) == ParseResult::Ok && p.srcPort == 5555 && p.layers == "Loopback -> IPv4 -> TCP -> Application");
    }
    r.bytes = Bytes{23, 0, 0, 0, 0x60, 0, 0, 0};          // an IPv6 loopback frame: counted, not parsed
    CHECK(parsePacket(r, p) == ParseResult::NotIPv4);
    r.bytes = Bytes{2, 0};
    CHECK(parsePacket(r, p) == ParseResult::Truncated);
    CHECK(linkSupported(0) && linkSupported(1) && linkSupported(12) && linkSupported(113) && !linkSupported(127));
}

static void testRulesFileFormats() {
    std::printf("Rules file (Windows line endings, BOM)\n");
    const char* path = "test_tmp_rules.txt";
    const char* variants[] = {
        "# comment\nT-001|Test rule|low|Document.Cookie\n",                               // Linux
        "# comment\r\nT-001|Test rule|low|Document.Cookie\r\n\r\n   \r\n",                 // Windows + blank lines
        "\xEF\xBB\xBF# comment\r\nT-001|Test rule|low|Document.Cookie\r\n",               // Notepad with BOM
    };
    for (const char* v : variants) {
        std::ofstream(path, std::ios::binary) << v;
        SignatureChecker s;
        std::string err;
        size_t before = s.ruleCount();
        CHECK(s.loadFile(path, err));
        CHECK(s.ruleCount() == before + 1);
        auto hits = s.scan("x <b>DOCUMENT.cookie</b> y");
        CHECK(hits.size() == 1 && hits[0].rule->id == "T-001" && hits[0].rule->pattern == "document.cookie");
    }
    std::ofstream(path, std::ios::binary) << "BADLINE-without-bars\r\n";
    SignatureChecker s2;
    std::string err;
    CHECK(!s2.loadFile(path, err) && err.find(":1:") != std::string::npos);  // clear error with a line number
    std::remove(path);
}

int main() {
    testRingBuffer();
    testLinkedList();
    testParser();
    testSignatures();
    testFlows();
    testBehavior();
    testFileReader();
    testLinkTypes();
    testRulesFileFormats();
    std::printf("\n%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
