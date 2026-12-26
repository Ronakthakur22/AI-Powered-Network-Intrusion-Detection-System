// behavior.hpp - rules that look at HOW a host behaves, not at payload text.
//   BEH-SCAN-001    one source sends SYNs to many different ports in a short window
//   BEH-SYNFLOOD-001 one source sends a huge number of SYNs to very few targets
// Thresholds are simple constants: tune them for your network. Hosts behind NAT,
// load balancers and legitimate scanners (monitoring tools) can cause false positives.
#pragma once
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "common.hpp"

struct BehaviorAlert {
    std::string id, name, severity, detail;
};

class BehaviorDetector {
public:
    BehaviorDetector(double windowSec = 5.0, size_t scanPorts = 15, size_t floodSyns = 100)
        : window_(windowSec), scanPorts_(scanPorts), floodSyns_(floodSyns) {}

    std::vector<BehaviorAlert> inspect(const Packet& p);

private:
    struct State {
        double windowStart = 0;
        std::unordered_set<uint64_t> targets;  // (dstIP << 16 | dstPort) seen in this window
        size_t syns = 0;
        bool scanAlerted = false, floodAlerted = false;
    };
    double window_;
    size_t scanPorts_, floodSyns_;
    std::unordered_map<uint32_t, State> bySource_;  // hash map keyed by source IP
    static constexpr size_t MAX_SOURCES = 50000;    // memory bound
};
