// flow_table.cpp - hash map of active flows + feature extraction.
#include "flow_table.hpp"

#include <algorithm>

FlowKey makeFlowKey(const Packet& p) {
    // Put the smaller (ip,port) endpoint first so both directions give the same key.
    bool srcFirst = (p.srcAddr < p.dstAddr) || (p.srcAddr == p.dstAddr && p.srcPort <= p.dstPort);
    if (srcFirst) return FlowKey{p.srcAddr, p.dstAddr, p.srcPort, p.dstPort, p.protoNum};
    return FlowKey{p.dstAddr, p.srcAddr, p.dstPort, p.srcPort, p.protoNum};
}

Flow::Flow(const Packet& first)
    : srcAddr(first.srcAddr), dstAddr(first.dstAddr), srcPort(first.srcPort),
      dstPort(first.dstPort), proto(first.protoNum), startTs(first.ts), lastTs(first.ts) {
    add(first);
}

void Flow::add(const Packet& p) {
    const bool fwd = (p.srcAddr == srcAddr && p.srcPort == srcPort);

    if (fwdPackets + bwdPackets > 0) {  // inter-arrival time since the previous packet
        double iat = (p.ts - lastTs) * 1e6;
        if (iat < 0) iat = 0;
        iatSum += iat;
        iatMin = std::min(iatMin, iat);
        iatMax = std::max(iatMax, iat);
        ++iatCount;
    }
    if (p.ts > lastTs) lastTs = p.ts;

    if (fwd) {
        ++fwdPackets;
        fwdBytes += p.payloadLen;
        fwdMax = std::max(fwdMax, p.payloadLen);
        fwdMin = std::min(fwdMin, p.payloadLen);
    } else {
        ++bwdPackets;
        bwdBytes += p.payloadLen;
        bwdMax = std::max(bwdMax, p.payloadLen);
        bwdMin = std::min(bwdMin, p.payloadLen);
    }

    if (p.protoNum == 6) {
        if (p.tcpFlags & TCP_SYN) ++syn;
        if (p.tcpFlags & TCP_FIN) { ++fin; (fwd ? finFwd : finBwd) = true; }
        if (p.tcpFlags & TCP_RST) ++rst;
        if (p.tcpFlags & TCP_PSH) ++psh;
        if (p.tcpFlags & TCP_ACK) ++ack;
        if (finFwd && finBwd) closed = true;
    }

    if (timeline.size() < MAX_TIMELINE) timeline.push_back({p.ts, p.payloadLen, p.tcpFlags, fwd});
}

const std::vector<std::string>& featureNames() {
    static const std::vector<std::string> names = {
        "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
        "Total Length of Fwd Packets", "Total Length of Bwd Packets",
        "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
        "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
        "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Max", "Flow IAT Min",
        "SYN Flag Count", "FIN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count"};
    return names;
}

std::vector<double> flowFeatures(const Flow& f) {
    double durationUs = (f.lastTs - f.startTs) * 1e6;  // CICFlowMeter uses microseconds
    if (durationUs < 0) durationUs = 0;
    const double durationS = durationUs / 1e6;
    const double totalPk = static_cast<double>(f.fwdPackets + f.bwdPackets);
    const double totalBy = static_cast<double>(f.fwdBytes + f.bwdBytes);

    const double fwdMean = f.fwdPackets ? static_cast<double>(f.fwdBytes) / f.fwdPackets : 0.0;
    const double bwdMean = f.bwdPackets ? static_cast<double>(f.bwdBytes) / f.bwdPackets : 0.0;

    return {
        static_cast<double>(f.dstPort),
        durationUs,
        static_cast<double>(f.fwdPackets),
        static_cast<double>(f.bwdPackets),
        static_cast<double>(f.fwdBytes),
        static_cast<double>(f.bwdBytes),
        static_cast<double>(f.fwdPackets ? f.fwdMax : 0),
        static_cast<double>(f.fwdPackets ? f.fwdMin : 0),
        fwdMean,
        static_cast<double>(f.bwdPackets ? f.bwdMax : 0),
        static_cast<double>(f.bwdPackets ? f.bwdMin : 0),
        bwdMean,
        durationS > 0 ? totalBy / durationS : 0.0,  // rates are 0 for zero-length flows
        durationS > 0 ? totalPk / durationS : 0.0,
        f.iatCount ? f.iatSum / f.iatCount : 0.0,
        f.iatCount ? f.iatMax : 0.0,
        f.iatCount ? f.iatMin : 0.0,
        static_cast<double>(f.syn),
        static_cast<double>(f.fin),
        static_cast<double>(f.rst),
        static_cast<double>(f.psh),
        static_cast<double>(f.ack),
    };
}

FlowTable::Map::iterator FlowTable::finishAndErase(Map::iterator it, const char* reason) {
    onFinish_(it->second, reason);
    ++finished_;
    return flows_.erase(it);
}

void FlowTable::update(const Packet& p) {
    if (p.protoNum != 6 && p.protoNum != 17) return;  // flows are TCP/UDP only

    if (flows_.size() >= MAX_FLOWS) flushAll("evicted");  // crude but keeps memory bounded

    const FlowKey key = makeFlowKey(p);
    auto it = flows_.find(key);

    if (it != flows_.end()) {
        Flow& f = it->second;
        const bool newConnection = p.protoNum == 6 && (p.tcpFlags & TCP_SYN) && !(p.tcpFlags & TCP_ACK);
        const char* why = nullptr;
        if (p.ts - f.lastTs > idleTimeout_) why = "idle";
        else if (p.ts - f.startTs > flowTimeout_) why = "timeout";
        else if (f.closed && newConnection) why = "fin";  // same ports reused after a close
        if (why) {
            finishAndErase(it, why);
            it = flows_.end();
        }
    }

    if (it == flows_.end()) it = flows_.try_emplace(key, p).first;  // new flow (ctor adds the packet)
    else it->second.add(p);

    if (p.protoNum == 6 && (p.tcpFlags & TCP_RST)) finishAndErase(it, "rst");

    if (p.ts - lastSweep_ >= 1.0) {  // periodic cleanup, driven by packet timestamps
        sweep(p.ts);
        lastSweep_ = p.ts;
    }
}

void FlowTable::sweep(double now) {
    for (auto it = flows_.begin(); it != flows_.end();) {
        const Flow& f = it->second;
        const char* why = nullptr;
        if (now - f.lastTs > idleTimeout_) why = f.closed ? "fin" : "idle";
        else if (now - f.startTs > flowTimeout_) why = "timeout";
        else if (f.closed && now - f.lastTs > 1.0) why = "fin";  // let the final ACK arrive first
        if (why) it = finishAndErase(it, why);
        else ++it;
    }
}

void FlowTable::flushAll(const char* reason) {
    for (auto it = flows_.begin(); it != flows_.end();) it = finishAndErase(it, reason);
}
