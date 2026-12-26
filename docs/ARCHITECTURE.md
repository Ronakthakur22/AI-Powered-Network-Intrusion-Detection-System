# Architecture

## 1. Data flow

```mermaid
flowchart LR
  NIC[Network interface or .pcap] -->|libpcap| CAP[Capture thread]
  CAP -->|push| RB[(RingBuffer)]
  RB -->|pop| AN[Analysis thread]
  AN --> PARSE[Parser: Ethernet, IPv4, TCP/UDP]
  PARSE --> FT[FlowTable: hash map + linked list]
  PARSE --> SIG[SignatureChecker]
  PARSE --> BEH[BehaviorDetector]
  FT -->|22 features per finished flow| JSON[JSON lines on stdout]
  SIG --> JSON
  BEH --> JSON
  JSON --> PY[Python Pipeline]
  PY --> RF[Random Forest]
  PY --> IF[Isolation Forest]
  RF --> DB[(SQLite)]
  IF --> DB
  PY --> UI[Rich dashboard]
  DB --> REP[CSV / JSON report]
```

Why two languages: C++ keeps capture and parsing fast and under tight control of memory; Python has the
machine-learning ecosystem. They are connected by a plain text pipe, so each side can be tested alone.

## 2. Components and your DSA report

| Report item | Where | How it works |
|---|---|---|
| Circular queue | `ring_buffer.hpp` | Fixed array, `front_`/`rear_` indexes wrap with `% capacity`; mutex-protected. Live mode drops and counts when full, replay mode waits. O(1) push/pop |
| Stack | `parser.cpp` | Holds layers still to decode. Pop Ethernet, decode it, push IPv4; pop IPv4, push TCP/UDP/ICMP |
| Hash map | `flow_table.cpp`, `behavior.cpp` | `unordered_map` keyed by the canonical 5-tuple (flows) or source IP (behaviour). O(1) average lookup |
| Linked list | `linked_list.hpp`, `Flow::timeline` | Singly linked list with tail pointer; keeps the first 64 packet records of a flow in order |
| String matching | `signature.cpp` | Case-insensitive substring search, O(n·m) per rule; payload lowercased once; URL-decoded copy also searched |
| OOP classes | all `.hpp` files | `RingBuffer`, `LinkedList`, `Flow`, `FlowTable`, `SignatureChecker`, `BehaviorDetector`, `Analyzer` |

### Platform layer (Linux and Windows)

| File | Job |
|---|---|
| `pcap_file.cpp` | Own `.pcap`/`.pcapng` reader (both byte orders, ns timestamps, per-interface resolution, corrupt-file safe). Used for every replay, so replay needs no driver and behaves the same on every OS |
| `pcap_api.cpp` | One interface to libpcap (Linux, linked) or Npcap's `wpcap.dll` (Windows, loaded at run time with `LoadLibrary`) |
| `third_party/pcap/` | libpcap's BSD-licensed headers, used for type definitions only |
| `--control-stdin` | The engine stops cleanly when Python writes `stop` to its stdin or closes it; Windows has no Ctrl+C for child processes |
| link types | Ethernet, Linux cooked, BSD/Windows loopback (4-byte header), raw IP; the link type is stored per packet |

### Web layer
`web.py` (stdlib `http.server`, read-only, localhost, CSP, Host check, optional token) serves four static files from `web_static/`
and a JSON API built by `webdata.py` from SQLite. A running monitor publishes its counters to the `live_stats` table once a second
and the database uses WAL mode, so the dashboard can read while the monitor writes. `webexport.py` writes the same data as static JSON for GitHub Pages.

## 3. Flow tracking

- Key: (IP A, port A, IP B, port B, protocol) with the smaller endpoint first, so both directions map to one flow.
- Forward direction = direction of the first packet seen. "Destination Port" is the first packet's destination.
- A flow ends on: RST (immediately); FIN seen in both directions (after a 1 s grace for the last ACK); 15 s of silence (`--idle-timeout`); 120 s total age (`--flow-timeout`); end of capture; or table full (200,000 flows, all flushed as "evicted").
- Time is taken from packet timestamps, so replaying a file behaves like the original capture.

## 4. The 22 features

Same names as CIC-IDS2017 columns. Lengths are TCP/UDP payload bytes; durations and inter-arrival times in microseconds.

`Destination Port`, `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`,
`Total Length of Bwd Packets`, `Fwd Packet Length Max/Min/Mean`, `Bwd Packet Length Max/Min/Mean`, `Flow Bytes/s`,
`Flow Packets/s`, `Flow IAT Mean/Max/Min`, `SYN/FIN/RST/PSH/ACK Flag Count`.

Rates are 0 when the flow lasted 0 seconds (the dataset has `inf` there, which the cleaner drops).

## 5. Detection layers

| Layer | Detects | Cannot detect |
|---|---|---|
| Signatures (10 rules + custom) | known attack strings in unencrypted payloads, incl. URL-encoded | encrypted payloads, new/obfuscated attacks, strings split across packets |
| Behaviour rules | ≥15 distinct targets in 5 s (scan); ≥100 SYNs to ≤3 targets in 5 s (flood) | slow scans, distributed attacks |
| Random Forest | flow shapes it was trained on (PortScan, SYNFlood, BruteForce, or the CIC classes) | attack types absent from training data; payload-only attacks |
| Isolation Forest | flows unlike the benign training flows (any kind) | anything that looks normal; produces more false alarms |

Verdict per finished flow: RF attack probability ≥ 0.80 and non-benign class → **attack** (high if ≥ 0.95, else medium);
otherwise Isolation Forest score below the benign threshold → **anomaly** (low); otherwise normal.

Identical alerts (same detector, rule, source, destination) within 30 s are merged into one row with a counter.

## 6. JSON-lines protocol (engine to Python)

```json
{"type":"alert","source":"signature","ts":1700000036.2,"rule_id":"SIG-SQLI-002","name":"...","severity":"high",
 "src_ip":"10.66.4.5","src_port":41000,"dst_ip":"10.2.0.20","dst_port":80,"proto":"TCP","detail":"pattern [union select] in: ..."}
{"type":"flow","start":...,"end":...,"src_ip":"...","src_port":0,"dst_ip":"...","dst_port":0,"proto":"TCP","end_reason":"fin","features":{"Destination Port":80,...}}
{"type":"stats","packets":..,"bytes":..,"tcp":..,"udp":..,"icmp":..,"other":..,"non_ip":..,"malformed":..,"dropped":..,"queue":..,"active_flows":..,"flows_done":..,"alerts":..,"pps":..,"top_talkers":[...]}
{"type":"done","packets":..,"flows":..,"alerts":..,"ring_dropped":..,"kernel_dropped":..,"malformed":..}
{"type":"error","message":"..."}
{"type":"interface","index":3,"name":"lo","description":"","loopback":true}   (only for --list-interfaces)
```

## 7. SQLite schema

`runs(id, started, ended, source, mode, model_source, packets, flows, alerts, dropped)`
`alerts(id, run_id, ts, last_ts, count, source, rule_id, name, severity, src_ip, src_port, dst_ip, dst_port, proto, detail, score)`
`flows(id, run_id, start_ts, end_ts, src_ip, src_port, dst_ip, dst_port, proto, end_reason, features(JSON), rf_label, rf_attack_prob, if_score, if_anomaly, verdict)`

Example: `sqlite3 data/nids.db "select severity, rule_id, src_ip, count from alerts order by last_ts desc limit 10;"`

## 8. Security design decisions

- All header fields are bounds-checked before reading; truncated or malformed packets are counted, never read out of range (unit-tested).
- Memory is bounded: ring buffer fixed; flow table capped at 200,000; behaviour table capped at 50,000 sources; top-talker table capped at 50,000.
- Packet-derived text is escaped in JSON (non-printable bytes become `.`) and displayed literally in the terminal (no markup injection).
- Replay mode never drops packets; live mode drops and reports drops instead of stalling the capture.
- Only the engine needs raw-socket permission (`make setcap`); the Python layer runs unprivileged.

## 9. Future improvements

Aho-Corasick multi-pattern matching; TCP stream reassembly; IPv6; per-source aggregation features (connections per minute); a labelled capture of your own network for training; model explainability (SHAP); alert export to syslog; packaged Docker image.
