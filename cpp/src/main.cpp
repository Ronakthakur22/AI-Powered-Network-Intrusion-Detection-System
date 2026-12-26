// main.cpp - nids_engine: capture -> RingBuffer -> parse -> flows/signatures -> JSON lines.
//
//   capture thread (libpcap/Npcap callback  OR  capture-file reader)
//        --push-->  RingBuffer  --pop-->  analysis thread
//
// Works on Linux (libpcap) and Windows (Npcap, loaded at run time). Replaying .pcap/.pcapng
// files uses our own reader and needs no capture driver at all.
//
// Output: one JSON object per line on stdout. The Python side reads these lines.
//   {"type":"alert", ...}  signature / behaviour alert
//   {"type":"flow",  ...}  a finished flow with its 22 ML features
//   {"type":"stats", ...}  once a second: counters for the dashboard
//   {"type":"done",  ...}  final summary          {"type":"error", ...} fatal problem
// Human-readable log messages go to stderr.
//
// Only capture on networks you own or have written permission to monitor.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <thread>
#include <unordered_map>

#include "behavior.hpp"
#include "common.hpp"
#include "flow_table.hpp"
#include "parser.hpp"
#include "pcap_api.hpp"
#include "pcap_file.hpp"
#include "ring_buffer.hpp"
#include "signature.hpp"

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

namespace {

PcapApi gApi;
pcap_t* gHandle = nullptr;
std::atomic<bool> gStop{false};

// Ask the capture loop to finish (Ctrl+C, "stop" on stdin, or stdin closed).
void requestStop() {
    gStop = true;
    if (gHandle && gApi.breakloop) gApi.breakloop(gHandle);  // documented as safe in signal handlers
}
void onSignal(int) { requestStop(); }

double nowEpoch() {
    using namespace std::chrono;
    return duration<double>(system_clock::now().time_since_epoch()).count();
}

std::string num(double v, const char* fmt = "%.12g") {
    char buf[48];
    std::snprintf(buf, sizeof buf, fmt, v);
    return buf;
}

void emit(const std::string& line) {
    std::fwrite(line.data(), 1, line.size(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}

struct Options {
    std::string iface, pcapFile, filter, rulesFile;
    double idle = 15.0, flowTimeout = 120.0;
    std::size_t ringSize = 8192;
    uint64_t maxPackets = 0;
    bool listIfaces = false, controlStdin = false, libpcapReplay = false;
};

void usage() {
    std::cerr << "nids_engine - AI-NIDS capture and analysis engine\n"
                 "  -i <iface|number>   capture live (Linux: root or cap_net_raw; Windows: Npcap installed)\n"
                 "  -r <file>           replay a .pcap or .pcapng file instead (no driver needed)\n"
                 "  --list-interfaces   print the capture interfaces as JSON lines and exit\n"
                 "  -f <bpf filter>     live capture only, e.g. \"tcp or udp\"\n"
                 "  --control-stdin     stop cleanly when a line \"stop\" arrives on stdin (or stdin closes)\n"
                 "  --rules <file>      extra signature rules (ID|name|severity|pattern)\n"
                 "  --idle-timeout <s>  finish a flow after s seconds of silence (default 15)\n"
                 "  --flow-timeout <s>  finish a flow after s seconds in total (default 120)\n"
                 "  --ring <n>          ring buffer size in packets (default 8192)\n"
                 "  --count <n>         stop after n packets\n";
}

bool parseArgs(int argc, char** argv, Options& o) {
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto need = [&](const char* name) -> const char* {
            if (i + 1 >= argc) { std::cerr << "missing value for " << name << "\n"; return nullptr; }
            return argv[++i];
        };
        const char* v = nullptr;
        if (a == "-i") { if (!(v = need("-i"))) return false; o.iface = v; }
        else if (a == "-r") { if (!(v = need("-r"))) return false; o.pcapFile = v; }
        else if (a == "-f") { if (!(v = need("-f"))) return false; o.filter = v; }
        else if (a == "--rules") { if (!(v = need("--rules"))) return false; o.rulesFile = v; }
        else if (a == "--idle-timeout") { if (!(v = need(a.c_str()))) return false; o.idle = std::atof(v); }
        else if (a == "--flow-timeout") { if (!(v = need(a.c_str()))) return false; o.flowTimeout = std::atof(v); }
        else if (a == "--ring") { if (!(v = need(a.c_str()))) return false; o.ringSize = std::strtoul(v, nullptr, 10); }
        else if (a == "--list-interfaces") o.listIfaces = true;
        else if (a == "--control-stdin") o.controlStdin = true;
        else if (a == "--libpcap-replay") o.libpcapReplay = true;  // validation aid: replay through libpcap
        else if (a == "--count") { if (!(v = need(a.c_str()))) return false; o.maxPackets = std::strtoull(v, nullptr, 10); }
        else { std::cerr << "unknown option: " << a << "\n"; return false; }
    }
    if (o.listIfaces) return true;
    if (o.iface.empty() == o.pcapFile.empty()) { std::cerr << "give exactly one of -i or -r\n"; return false; }
    if (o.ringSize < 16) o.ringSize = 16;
    return true;
}

// Everything the analysis thread owns. Only that thread touches it.
struct Analyzer {
    Analyzer(const Options& o, bool liveMode, RingBuffer<RawPacket>& r)
        : opts(o), live(liveMode), ring(r),
          flows(o.idle, o.flowTimeout, [this](const Flow& f, const char* why) { emitFlow(f, why); }) {}

    const Options& opts;
    bool live;
    RingBuffer<RawPacket>& ring;
    SignatureChecker sigs;
    BehaviorDetector behavior;
    FlowTable flows;

    uint64_t packets = 0, bytes = 0, tcp = 0, udp = 0, icmp = 0, other = 0, nonIp = 0, bad = 0, unsupportedLink = 0;
    uint64_t alerts = 0, lastPackets = 0;
    std::unordered_map<uint32_t, uint64_t> talkers;  // source IP -> packet count
    double lastStatsWall = 0;

    void emitAlert(const char* source, const std::string& id, const std::string& name,
                   const std::string& sev, const Packet& p, const std::string& detail) {
        ++alerts;
        emit("{\"type\":\"alert\",\"source\":\"" + std::string(source) + "\",\"ts\":" + num(p.ts, "%.6f") +
             ",\"rule_id\":\"" + jsonEscape(id) + "\",\"name\":\"" + jsonEscape(name) +
             "\",\"severity\":\"" + sev + "\",\"src_ip\":\"" + ipToString(p.srcAddr) +
             "\",\"src_port\":" + std::to_string(p.srcPort) + ",\"dst_ip\":\"" + ipToString(p.dstAddr) +
             "\",\"dst_port\":" + std::to_string(p.dstPort) + ",\"proto\":\"" + p.protocol +
             "\",\"detail\":\"" + jsonEscape(detail) + "\"}");
    }

    void emitFlow(const Flow& f, const char* why) {
        const auto& names = featureNames();
        const auto vals = flowFeatures(f);
        std::string s = "{\"type\":\"flow\",\"start\":" + num(f.startTs, "%.6f") + ",\"end\":" + num(f.lastTs, "%.6f") +
                        ",\"src_ip\":\"" + ipToString(f.srcAddr) + "\",\"src_port\":" + std::to_string(f.srcPort) +
                        ",\"dst_ip\":\"" + ipToString(f.dstAddr) + "\",\"dst_port\":" + std::to_string(f.dstPort) +
                        ",\"proto\":\"" + (f.proto == 6 ? "TCP" : "UDP") + "\",\"end_reason\":\"" + why +
                        "\",\"features\":{";
        for (size_t i = 0; i < names.size(); ++i) {
            if (i) s += ",";
            s += "\"" + names[i] + "\":" + num(vals[i]);
        }
        s += "}}";
        emit(s);
    }

    void process(const RawPacket& raw) {
        Packet p;
        ParseResult r = parsePacket(raw, p);
        ++packets;
        bytes += raw.wireLen;
        if (r == ParseResult::NotIPv4) { ++nonIp; return; }
        if (r == ParseResult::UnsupportedLink) { ++unsupportedLink; ++bad; return; }
        if (r != ParseResult::Ok) { ++bad; return; }

        if (p.protoNum == 6) ++tcp;
        else if (p.protoNum == 17) ++udp;
        else if (p.protoNum == 1) ++icmp;
        else ++other;

        if (talkers.size() >= 50000) talkers.clear();
        ++talkers[p.srcAddr];

        flows.update(p);

        if (p.payloadLen > 0 && (p.protoNum == 6 || p.protoNum == 17)) {
            for (const SigMatch& m : sigs.scan(p.payload)) {
                std::string detail = "pattern [" + m.rule->pattern + "] in: " + m.snippet;
                if (m.viaDecoded) detail += " (after URL-decoding)";
                emitAlert("signature", m.rule->id, m.rule->name, m.rule->severity, p, detail);
            }
        }
        for (const BehaviorAlert& a : behavior.inspect(p)) emitAlert("behavior", a.id, a.name, a.severity, p, a.detail);
    }

    void maybeStats(bool force) {
        const double now = nowEpoch();
        if (!force && now - lastStatsWall < 1.0) return;
        const double dt = lastStatsWall > 0 ? now - lastStatsWall : 1.0;
        const double pps = static_cast<double>(packets - lastPackets) / (dt > 0 ? dt : 1.0);
        lastPackets = packets;
        lastStatsWall = now;

        std::vector<std::pair<uint64_t, uint32_t>> top;
        for (const auto& kv : talkers) top.push_back({kv.second, kv.first});
        const size_t n = std::min<size_t>(5, top.size());
        std::partial_sort(top.begin(), top.begin() + n, top.end(), [](auto& a, auto& b) { return a.first > b.first; });

        std::string t = "[";
        for (size_t i = 0; i < n; ++i) {
            if (i) t += ",";
            t += "{\"ip\":\"" + ipToString(top[i].second) + "\",\"packets\":" + std::to_string(top[i].first) + "}";
        }
        t += "]";
        emit("{\"type\":\"stats\",\"packets\":" + std::to_string(packets) + ",\"bytes\":" + std::to_string(bytes) +
             ",\"tcp\":" + std::to_string(tcp) + ",\"udp\":" + std::to_string(udp) + ",\"icmp\":" + std::to_string(icmp) +
             ",\"other\":" + std::to_string(other) + ",\"non_ip\":" + std::to_string(nonIp) +
             ",\"malformed\":" + std::to_string(bad) + ",\"dropped\":" + std::to_string(ring.dropped()) +
             ",\"queue\":" + std::to_string(ring.size()) + ",\"active_flows\":" + std::to_string(flows.active()) +
             ",\"flows_done\":" + std::to_string(flows.finished()) + ",\"alerts\":" + std::to_string(alerts) +
             ",\"pps\":" + num(pps, "%.1f") + ",\"top_talkers\":" + t + "}");
    }

    void run() {
        RawPacket raw;
        for (;;) {
            PopResult r = ring.pop(raw, 200);
            if (r == PopResult::Got) process(raw);
            else if (r == PopResult::Timeout) { if (live) flows.sweep(nowEpoch()); }  // idle network: still expire flows
            else break;
            maybeStats(false);
        }
        flows.flushAll("eof");
        maybeStats(true);
    }
};

struct CaptureCtx {
    RingBuffer<RawPacket>* ring;
    bool block;
    int link = 1;
    uint64_t captured = 0, limit = 0;
    pcap_t* handle = nullptr;
};

void onPacket(unsigned char* user, const pcap_pkthdr* h, const unsigned char* bytes) {
    auto* ctx = reinterpret_cast<CaptureCtx*>(user);
    RawPacket raw;
    raw.link = ctx->link;
    raw.ts = static_cast<double>(h->ts.tv_sec) + static_cast<double>(h->ts.tv_usec) / 1e6;
    raw.wireLen = h->len;
    raw.bytes.assign(bytes, bytes + h->caplen);
    ctx->ring->push(std::move(raw), ctx->block);
    ++ctx->captured;
    if (ctx->limit && ctx->captured >= ctx->limit) gApi.breakloop(ctx->handle);
}

int fail(const std::string& msg) {
    std::cerr << "error: " << msg << "\n";
    emit("{\"type\":\"error\",\"message\":\"" + jsonEscape(msg) + "\"}");
    return 2;
}

bool allDigits(const std::string& s) { return !s.empty() && s.find_first_not_of("0123456789") == std::string::npos; }

// Print every capture interface as a JSON line. On Windows the names look like
// \Device\NPF_{GUID}, so the description (e.g. "Intel Wi-Fi 6 AX201") and the index are what people use.
int listInterfaces() {
    pcap_if_t* devs = nullptr;
    char err[PCAP_ERRBUF_SIZE] = {0};
    if (gApi.findalldevs(&devs, err) != 0) return fail(err);
    int idx = 1;
    for (pcap_if_t* d = devs; d; d = d->next, ++idx)
        emit("{\"type\":\"interface\",\"index\":" + std::to_string(idx) + ",\"name\":\"" + jsonEscape(d->name ? d->name : "") +
             "\",\"description\":\"" + jsonEscape(d->description ? d->description : "") + "\",\"loopback\":" +
             ((d->flags & PCAP_IF_LOOPBACK) ? "true" : "false") + "}");
    gApi.freealldevs(devs);
    return 0;
}

// "-i 3" means "the 3rd interface in --list-interfaces".
bool resolveInterface(std::string& name, std::string& err) {
    if (!allDigits(name)) return true;
    pcap_if_t* devs = nullptr;
    char e[PCAP_ERRBUF_SIZE] = {0};
    if (gApi.findalldevs(&devs, e) != 0) { err = e; return false; }
    const int want = std::atoi(name.c_str());
    int idx = 1;
    bool found = false;
    for (pcap_if_t* d = devs; d; d = d->next, ++idx)
        if (idx == want) { name = d->name; found = true; break; }
    gApi.freealldevs(devs);
    if (!found) err = "no interface number " + std::to_string(want) + " (see --list-interfaces)";
    return found;
}

}  // namespace

int engineMain(int argc, char** argv) {
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);  // keep "\n" line endings identical on every OS
#endif
    Options opts;
    if (!parseArgs(argc, argv, opts)) { usage(); return 1; }

    const bool live = !opts.iface.empty();
    const bool usePcap = opts.listIfaces || live || opts.libpcapReplay;  // else: our own file reader
    if (usePcap) {
        std::string e;
        if (!loadPcap(gApi, e)) return fail(e);
    }
    if (opts.listIfaces) return listInterfaces();
    if (!opts.filter.empty() && !usePcap) return fail("capture filters (-f) only work with live capture (-i)");

    if (opts.controlStdin) {  // lets the parent program stop us on any OS (Windows has no SIGINT for children)
        std::thread([] {
            std::string line;
            while (std::getline(std::cin, line))
                if (line.compare(0, 4, "stop") == 0) break;
            requestStop();  // also reached when stdin closes (parent exited)
        }).detach();
    }

    char err[PCAP_ERRBUF_SIZE] = {0};
    int link = LINK_ETHERNET;
    pcap_t* h = nullptr;
    PcapFileReader reader;
    if (usePcap) {
        if (live) {
            std::string ifname = opts.iface, why;
            if (!resolveInterface(ifname, why)) return fail(why);
            opts.iface = ifname;
            h = gApi.open_live(ifname.c_str(), 65535, /*promisc*/ 1, /*timeout ms*/ 100, err);
        } else {
            h = gApi.open_offline(opts.pcapFile.c_str(), err);
        }
        if (!h) return fail(err);
        gHandle = h;
        if (!opts.filter.empty()) {
            bpf_program prog;
            if (gApi.compile(h, &prog, opts.filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0 ||
                gApi.setfilter(h, &prog) != 0)
                return fail(std::string("bad capture filter: ") + gApi.geterr(h));
            gApi.freecode(&prog);
        }
        link = gApi.datalink(h);
        if (!linkSupported(link))
            return fail("unsupported link type " + std::to_string(link) +
                        " (supported: Ethernet, Linux cooked, loopback, raw IP)");
    } else {
        std::string why;
        if (!reader.open(opts.pcapFile, why)) return fail(why);
    }

    RingBuffer<RawPacket> ring(opts.ringSize);
    Analyzer analyzer(opts, live, ring);
    if (!opts.rulesFile.empty()) {
        std::string e;
        if (!analyzer.sigs.loadFile(opts.rulesFile, e)) return fail(e);
    }
    std::cerr << "[engine] " << (live ? "live capture on " + opts.iface : "replaying " + opts.pcapFile)
              << " | ring=" << opts.ringSize << " | rules=" << analyzer.sigs.ruleCount() << "\n";

    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);

    std::thread worker([&] { analyzer.run(); });  // analysis thread

    pcap_stat st{};
    bool haveStats = false;
    if (usePcap) {
        CaptureCtx ctx;
        ctx.ring = &ring;
        ctx.block = !live;  // replay waits when full; live capture drops and counts
        ctx.link = link;
        ctx.limit = opts.maxPackets;
        ctx.handle = h;
        gApi.loop(h, 0, onPacket, reinterpret_cast<unsigned char*>(&ctx));  // capture thread = main thread
        haveStats = live && gApi.stats(h, &st) == 0;
    } else {
        uint64_t captured = 0;
        while (!gStop) {
            RawPacket raw;
            if (!reader.next(raw)) break;
            ring.push(std::move(raw), /*blockWhenFull=*/true);  // a replay never loses packets
            if (opts.maxPackets && ++captured >= opts.maxPackets) break;
        }
        if (!reader.warning().empty()) std::cerr << "[engine] warning: " << reader.warning() << "\n";
    }
    ring.close();
    worker.join();
    if (h) gApi.close(h);

    emit("{\"type\":\"done\",\"packets\":" + std::to_string(analyzer.packets) + ",\"flows\":" +
         std::to_string(analyzer.flows.finished()) + ",\"alerts\":" + std::to_string(analyzer.alerts) +
         ",\"ring_dropped\":" + std::to_string(ring.dropped()) + ",\"kernel_dropped\":" +
         std::to_string(haveStats ? st.ps_drop : 0) + ",\"malformed\":" + std::to_string(analyzer.bad) +
         ",\"unsupported_link\":" + std::to_string(analyzer.unsupportedLink) + ",\"warning\":\"" +
         jsonEscape(reader.warning()) + "\"}");
    return 0;
}

// The stdin-watching thread may still be blocked in a read when we want to leave. A normal
// return from main() would then wait for it forever (it hangs at process exit), so we flush
// our output and terminate the process directly. Every JSON line is already flushed by emit().
int main(int argc, char** argv) {
    const int rc = engineMain(argc, argv);
    std::fflush(stdout);
    std::fflush(stderr);
    std::_Exit(rc);
}
