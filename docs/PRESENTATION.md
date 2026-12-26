# Presentation kit

> The scripts are written in the first person. Before you present, edit every sentence so it is true for **you**:
> say "I tested" only for things you ran yourself (re-run the commands in `docs/TESTING_REPORT.md` on your machine),
> and describe your real contribution honestly.

## 1. The project in simple English

Every second a network carries thousands of packets. A packet sniffer lets you look at them, but looking is not enough: you need something that notices when traffic is dangerous.

AI-NIDS listens to a network interface, reads each packet layer by layer (Ethernet, IP, TCP/UDP), groups packets into conversations called flows, and checks the traffic three ways: known bad text (signatures), suspicious behaviour (port scans, SYN floods), and machine learning on the shape of each conversation (a Random Forest that recognises attack types it was trained on, and an Isolation Forest that flags anything unlike normal traffic). Alerts are saved in a database, shown live in the terminal and exported as CSV/JSON reports.

The part I want you to remember: no single detector is enough. Signatures cannot see encrypted traffic or new attacks. Machine learning on flows cannot see what is written inside a packet. Together they cover more, and the project documents exactly where each one fails.

## 2. Three-minute script (about 420 words)

"Good morning. My project is AI-NIDS, an AI-powered network intrusion detection system. It started as our Data Structures lab project, a packet sniffer with a queue, a stack and a hash map that worked on five sample packets. I upgraded it into a system that works on real traffic.

The engine is written in C++. It captures packets with libpcap and puts them in a circular queue, our ring buffer, so a fast network cannot stall the capture. A second thread takes packets from the queue and peels the headers off using a stack: Ethernet, then IP, then TCP or UDP. From that we get addresses, ports, protocol and flags.

Next, packets are grouped into flows using a hash map keyed by the five-tuple: source and destination address, ports and protocol. When a flow ends we compute twenty-two features such as packet counts, bytes, duration, packet rate and SYN count.

Detection has three layers. First, signature rules look for known attack text such as SQL injection or script tags, and they decode URL-encoded text so simple disguises do not work. Second, behaviour rules notice a port scan or a SYN flood. Third, machine learning: a Random Forest classifies each flow, and an Isolation Forest, trained only on normal traffic, flags unusual flows.

Python handles the machine learning, an SQLite database, the live terminal dashboard and the CSV and JSON reports.

Now the honest part. I tested live capture on my own machine's loopback interface and the engine found the injected web attacks and the port scan. The machine-learning scores I show come from simulated traffic, so they prove the pipeline works, not that real attacks will be caught. My first model scored one hundred percent and I treated that as a bug: the simulation had a shortcut. After fixing it, false positives appeared exactly where theory predicts, because one refused connection looks like one scan probe.

Limits: encrypted traffic is invisible to payload rules, signatures can fire on harmless pages, and it only detects, it does not block. Thank you."

## 3. Five-minute script (about 720 words)

Use the three-minute script and insert after "Detection has three layers" these sections.

**Data structures (45 s).** "Each structure has a job. The ring buffer is an array with front and rear indexes that wrap around with modulo, so push and pop are constant time and memory is fixed. When it is full in live mode we drop and count the packet instead of blocking. The stack holds layers still to be decoded. The hash map finds a flow in constant time on average. A linked list keeps the first packets of each flow in order."

**Machine learning (60 s).** "The Random Forest is supervised: it learns from labelled examples of normal traffic, port scans, SYN floods and brute force. The Isolation Forest is unsupervised: it learns only normal traffic and flags what is easy to isolate. I measured precision, recall, F1, false positive rate and the confusion matrix on data the models never saw. For the Isolation Forest the threshold matters: with a one percent false-alarm budget it caught fifty-seven percent of attacks, at five percent it caught ninety-two."

**What testing taught me (45 s).** "Three findings. A perfect score was a warning, not a success. Real loopback traffic exposed a gap with the simulation: a real scan was labelled SYN flood by the model. And while testing, I found that attacker-controlled text could change what my own dashboard displayed, so I fixed that and added a regression test."

**Live demo plan (60 s).**
1. `python3 main.py doctor`
2. `python3 main.py` choose 2, replay `data/demo.pcap`; point at the signature alerts, the scan, the flood, and the brute force caught only by ML.
3. Point at the false positive: the legitimate `<script>` page.
4. `python3 main.py report` and open the JSON.
5. If you have permission set up: `monitor -i lo` plus `scripts/loopback_demo.py`.

Always say whether the demo is simulated (replay of a generated file) or real (loopback capture).

## 4. Resume description

**AI-Powered Network Intrusion Detection System** (C++, Python, libpcap, scikit-learn, SQLite)
- Built a terminal-based NIDS: multithreaded C++ capture engine (libpcap, circular buffer) that parses Ethernet/IPv4/TCP/UDP with bounds checking and tracks bidirectional flows in a 5-tuple hash map.
- Extracted 22 flow features and trained Random Forest and Isolation Forest models with a documented evaluation (precision, recall, F1, FPR, ROC-AUC, confusion matrix) and a held-out-day option for CIC-IDS2017.
- Implemented signature rules with URL-decoding and behavioural rules for port scans and SYN floods; stored alerts in SQLite and exported CSV/JSON reports; built a live Rich terminal dashboard.
- Built a local read-only web dashboard (stdlib HTTP server, strict CSP, no innerHTML) and a static demo hosted on GitHub Pages; verified in headless Chromium including a hostile-payload test.
- Ported the engine to Windows (own pcap/pcapng reader, Npcap loaded at run time) and validated the reader against libpcap and Wireshark's tools.
- Wrote C++ and Python test suites (296 C++ checks, 31 Python tests), found and fixed a data-leak shortcut and a terminal markup-injection flaw during testing.

(Do not add detection-rate numbers you have not measured on real traffic.)

## 5. Questions to expect after the demo

"Is that real traffic?" "What is your false positive rate and why?" "What if the attack is over HTTPS?" "How did you test it?" "What did the AI help with and what did you do yourself?" Prepare an honest answer to the last one.
