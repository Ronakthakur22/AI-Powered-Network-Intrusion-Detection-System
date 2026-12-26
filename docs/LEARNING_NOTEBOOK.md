# Learning notebook

One entry per topic: definition, why it is used, where it is in this project, an example, a formula where relevant, and the limit.
Fill in the last column ("In my words") yourself. If you cannot, you do not know the topic yet.

## Networking and security

| Topic | Definition | Why used | Where in the project | Example | Limit | In my words |
|---|---|---|---|---|---|---|
| Packet | A small chunk of data with a header (addresses, control info) and a payload (content) | Networks send data in pieces | `Packet`, `RawPacket` in `common.hpp` | One HTTP request in one TCP segment | Large messages span many packets | |
| Encapsulation / layers | Each layer wraps the one above: Ethernet ⊃ IP ⊃ TCP/UDP ⊃ application data | Decoding must go outer to inner | `parser.cpp` (stack of layers to decode) | Frame → IPv4 → TCP → "GET /" | Tunnels (VPN) add layers we do not parse | |
| IPv4 header | 20+ bytes: version/IHL, total length, protocol, source, destination | Tells who talks to whom and which protocol is inside | `Layer::IPv4` | `ihl = (byte0 & 0x0F) * 4` | IPv6 not supported | |
| TCP / UDP | TCP: reliable, connection-based (SYN, SYN-ACK, ACK handshake). UDP: connectionless | Different behaviour = different attack patterns | flags in `Packet.tcpFlags` | SYN without ACK = connection attempt | | |
| TCP flags | SYN, ACK, FIN, RST, PSH, URG bits | Reveal scans and floods | `TCP_SYN` etc. | Port scan = many SYN then RST | | |
| Byte order | Network data is big-endian (high byte first) | Wrong order gives wrong numbers | `be16`, `be32` | bytes `0x00 0x50` = port 80 | | |
| Flow / 5-tuple | All packets of one conversation, identified by (src IP, dst IP, src port, dst port, protocol) | ML needs one row per conversation | `FlowKey`, `FlowTable` | A→B and B→A in one flow | v1 used source IP only | |
| libpcap / promiscuous mode | Library to read packets from the NIC; promiscuous mode also reads packets not addressed to this host | Capture | `pcap_open_live(..., 1, ...)` | tcpdump uses it | Needs privileges; switched networks only show you your own traffic | |
| IDS vs IPS | IDS detects and alerts; IPS also blocks | Scope of the project | whole system | | This project is an IDS | |
| Signature detection | Match known bad patterns | Fast, explainable | `signature.cpp` | `union select` | Misses unknown attacks; false positives | |
| Anomaly detection | Learn normal, flag deviations | Can find new attacks | Isolation Forest | | More false alarms | |
| SQL injection / XSS / path traversal | Attacker-supplied text changes a database query / runs script in a browser / reads files outside the web folder | What the 10 signatures look for | `SIG-SQLI-*`, `SIG-XSS-*`, `SIG-TRAV-001` | `' OR 1=1` | Encoding tricks evade plain matching, hence URL-decoding | |
| Port scan / SYN flood / brute force | Probing many ports / exhausting a server with half-open connections / guessing passwords | Attack types in the demo | `behavior.cpp`, `sim.py` | | | |
| False positive / negative | Alert on harmless traffic / miss an attack | Core trade-off | demo `<script>` page | | | |

## Data structures

| Topic | Definition | Where | Complexity | Formula / detail |
|---|---|---|---|---|
| Circular queue | Array + front/rear indexes that wrap around | `ring_buffer.hpp` | push, pop O(1) | `rear = (rear + 1) % capacity` |
| Stack (LIFO) | Last in, first out | `parser.cpp` | push, pop O(1) | layers still to decode |
| Hash map | key → value via hashing | `FlowTable`, `BehaviorDetector` | O(1) average, O(n) worst | `FlowKeyHash` mixes the 5 fields |
| Singly linked list | nodes with `next`; tail pointer for O(1) append | `linked_list.hpp` | append O(1), index O(n) | bounded to 64 nodes per flow |
| Producer-consumer | One thread produces, another consumes through a shared buffer | capture thread to analysis thread | | mutex + condition variables |

## Machine learning

| Topic | Definition | Why used | Where | Formula / detail | Limit |
|---|---|---|---|---|---|
| Supervised vs unsupervised | With labels / without labels | RF is supervised, IF unsupervised | `train.py` | | Labels are costly and can be wrong |
| Decision tree / Random Forest | Tree = chain of yes/no questions on features; forest = many trees trained on random samples, majority vote | Robust, little tuning, gives feature importance | `RandomForestClassifier(150 trees)` | `P(class) = share of trees voting it` | Only knows trained classes |
| Isolation Forest | Randomly split features; anomalies are isolated in fewer splits | Learn from normal traffic only | `IsolationForest(200 trees)` on `log1p` features | score lower = more anomalous | Clustered attacks hide; needs a threshold |
| Train / test split | Test data is never used for training | Honest evaluation | `make_sim_dataset(seed=1)` vs `seed=2`; `--holdout Friday` | | Random split of CIC leaks near-duplicates |
| Class imbalance | Far more benign than attack rows (or the reverse) | Accuracy misleads | `class_weight="balanced_subsample"` | | |
| Confusion matrix | TP, FP, FN, TN counts | Basis of all metrics | `binary_metrics` | | |
| Accuracy | (TP+TN)/total | | | | Misleading when classes are unbalanced |
| Precision | TP/(TP+FP): of the alerts, how many were real | Alert quality | | | |
| Recall | TP/(TP+FN): of the attacks, how many were caught | Coverage | | | |
| F1 | 2·P·R/(P+R) | One-number balance | | | |
| False positive rate | FP/(FP+TN) | Alert fatigue | | | |
| ROC-AUC | Probability a random attack scores above a random benign flow | Threshold-free ranking quality | `roc_auc_score` | 0.5 = random, 1 = perfect | |
| Threshold | Cut-off turning a score into a decision | IF 5% budget; RF 0.80 | `Detector` | quantile of benign validation scores | Trade-off recall vs FPR |
| Overfitting / shortcut learning | Model learns quirks of the data, not the real signal | Our first 100% score | `docs/TESTING_REPORT.md` finding 1 | | A perfect score is a red flag |
| Data cleaning | Remove `inf`, NaN, negatives, duplicates | Dirty rows break models | `dataset.clean` | | |
| Domain gap | Training data differs from deployment data | Simulated vs real | loopback scan labelled SYNFlood | | |

## Project limitations (say these first in a viva)

Encrypted traffic is invisible to payload rules. Signatures cause false positives. One refused connection looks like one scan probe. The models in the box were trained on simulated traffic. CIC-IDS2017 is 2017 lab traffic and its feature definitions are approximated here. IPv4 only, no TCP stream reassembly. It detects; it does not block.
