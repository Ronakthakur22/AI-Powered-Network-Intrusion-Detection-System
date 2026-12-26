// behavior.cpp
#include "behavior.hpp"

std::vector<BehaviorAlert> BehaviorDetector::inspect(const Packet& p) {
    std::vector<BehaviorAlert> out;
    // Only "connection attempts": a SYN without ACK.
    if (p.protoNum != 6 || !(p.tcpFlags & TCP_SYN) || (p.tcpFlags & TCP_ACK)) return out;

    if (bySource_.size() >= MAX_SOURCES) bySource_.clear();  // spoofed-source floods must not eat RAM
    State& st = bySource_[p.srcAddr];

    if (st.syns == 0 || p.ts - st.windowStart > window_) {  // start a fresh window
        st.windowStart = p.ts;
        st.targets.clear();
        st.syns = 0;
        st.scanAlerted = st.floodAlerted = false;
    }
    ++st.syns;
    st.targets.insert((static_cast<uint64_t>(p.dstAddr) << 16) | p.dstPort);

    const std::string src = ipToString(p.srcAddr);
    if (!st.scanAlerted && st.targets.size() >= scanPorts_) {
        st.scanAlerted = true;
        out.push_back({"BEH-SCAN-001", "Port scan: many distinct ports probed", "medium",
                       src + " probed " + std::to_string(st.targets.size()) + " distinct targets in " +
                           std::to_string(static_cast<int>(window_)) + "s"});
    }
    if (!st.floodAlerted && st.syns >= floodSyns_ && st.targets.size() <= 3) {
        st.floodAlerted = true;
        out.push_back({"BEH-SYNFLOOD-001", "SYN flood: very many SYNs to few targets", "high",
                       src + " sent " + std::to_string(st.syns) + " SYNs to " +
                           std::to_string(st.targets.size()) + " target(s) in " +
                           std::to_string(static_cast<int>(window_)) + "s"});
    }
    return out;
}
