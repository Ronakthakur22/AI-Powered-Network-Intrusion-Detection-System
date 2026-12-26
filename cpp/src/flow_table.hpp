// flow_table.hpp - tracks network flows (conversations) and computes ML features.
//
// v1 keyed sessions by source IP only. A real flow is identified by the
// 5-tuple: source IP, destination IP, source port, destination port, protocol.
// We store the two endpoints in a canonical order so A->B and B->A packets land
// in the SAME flow (a conversation has two directions).
#pragma once
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

#include "common.hpp"
#include "linked_list.hpp"

struct FlowKey {
    uint32_t ipA, ipB;
    uint16_t portA, portB;
    uint8_t proto;
    bool operator==(const FlowKey& o) const {
        return ipA == o.ipA && ipB == o.ipB && portA == o.portA && portB == o.portB && proto == o.proto;
    }
};

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& k) const {
        std::size_t h = k.ipA;
        h = h * 1000003u ^ k.ipB;
        h = h * 1000003u ^ (static_cast<std::size_t>(k.portA) << 16 | k.portB);
        h = h * 1000003u ^ k.proto;
        return h;
    }
};

FlowKey makeFlowKey(const Packet& p);

// One entry of the per-flow packet timeline (kept in the linked list).
struct PacketRecord {
    double ts;
    uint32_t payloadLen;
    uint8_t flags;
    bool forward;  // true = same direction as the first packet
};

struct Flow {
    explicit Flow(const Packet& first);
    void add(const Packet& p);

    // identity (from the first packet: the "initiator" is the forward direction)
    uint32_t srcAddr, dstAddr;
    uint16_t srcPort, dstPort;
    uint8_t proto;

    double startTs, lastTs;
    uint64_t fwdPackets = 0, bwdPackets = 0;
    uint64_t fwdBytes = 0, bwdBytes = 0;          // payload bytes
    uint32_t fwdMax = 0, fwdMin = 0xFFFFFFFFu;    // payload length per packet
    uint32_t bwdMax = 0, bwdMin = 0xFFFFFFFFu;
    double iatSum = 0, iatMin = 1e300, iatMax = 0;  // inter-arrival times in microseconds
    uint64_t iatCount = 0;
    uint32_t syn = 0, fin = 0, rst = 0, psh = 0, ack = 0;
    bool finFwd = false, finBwd = false, closed = false;

    LinkedList<PacketRecord> timeline;  // first MAX_TIMELINE packets, in order
    static constexpr std::size_t MAX_TIMELINE = 64;
};

// The 22 feature names, using the same names as the CIC-IDS2017 dataset columns.
const std::vector<std::string>& featureNames();
std::vector<double> flowFeatures(const Flow& f);

class FlowTable {
public:
    using FinishFn = std::function<void(const Flow&, const char* reason)>;

    FlowTable(double idleTimeout, double flowTimeout, FinishFn onFinish)
        : idleTimeout_(idleTimeout), flowTimeout_(flowTimeout), onFinish_(std::move(onFinish)) {}

    void update(const Packet& p);        // add one packet (TCP/UDP only)
    void sweep(double now);              // finish flows that are idle / too old / closed
    void flushAll(const char* reason);   // finish everything (end of capture)

    std::size_t active() const { return flows_.size(); }
    uint64_t finished() const { return finished_; }

private:
    using Map = std::unordered_map<FlowKey, Flow, FlowKeyHash>;
    Map::iterator finishAndErase(Map::iterator it, const char* reason);

    Map flows_;
    double idleTimeout_, flowTimeout_;
    FinishFn onFinish_;
    uint64_t finished_ = 0;
    double lastSweep_ = 0;
    static constexpr std::size_t MAX_FLOWS = 200000;  // memory bound (SYN floods create many flows)
};
