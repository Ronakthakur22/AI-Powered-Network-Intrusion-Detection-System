# Viva and interview questions

Answers are short on purpose. Learn the idea, then explain it in your own words and point to the file where it lives.

## Part A: 50 technical viva questions

### Project and design
1. **What does the project do?** It captures network packets with libpcap, parses headers, tracks flows, applies signature and behaviour rules and ML models, stores alerts in SQLite and shows them in a terminal dashboard.
2. **How is it different from your DSA-lab version?** The lab version processed five hardcoded packets with a plain queue and a source-IP map. This one captures real packets, uses a real circular queue, decodes bytes, tracks 5-tuple flows, extracts ML features and adds detection and storage.
3. **Why C++ for the engine and Python for ML?** C++ gives speed and memory control for capture/parsing; Python has scikit-learn and pandas. A JSON-lines pipe connects them so each part can be tested alone.
4. **Why a pipe and not a shared library?** It is simple, language-independent and easy to debug (you can run the engine alone and read its output).
5. **Is this an IDS or an IPS?** IDS. It detects and alerts; it does not block.
6. **Why capture and analysis in separate threads?** Packets can arrive faster than analysis; the ring buffer decouples the two speeds so capture is not stalled.
7. **What happens when the ring buffer is full?** Live: the new packet is dropped and counted (reported as `dropped`). Replay: capture waits, so nothing is lost.
8. **What is the time complexity of ring buffer push/pop?** O(1); indexes wrap with modulo, no shifting.
9. **Why a mutex and condition variables?** Two threads share the indexes and count; the mutex prevents corruption, the condition variables let the consumer sleep until data arrives.
10. **Where is the stack used and what does it hold?** In `parser.cpp`; it holds layers still to decode. Pop Ethernet, decode, push IPv4, and so on.

### Networking
11. **What is encapsulation?** Each layer wraps the next: Ethernet frame ⊃ IP packet ⊃ TCP/UDP segment ⊃ application data.
12. **How do you find the IPv4 header length?** Low 4 bits of the first byte × 4 (the IHL counts 32-bit words).
13. **Why `be16`/`be32`?** Network byte order is big-endian; hand-assembling avoids host-endian errors.
14. **What is a TCP three-way handshake?** SYN, SYN-ACK, ACK. A SYN without ACK is a connection attempt.
15. **What is a 5-tuple?** Source IP, destination IP, source port, destination port, protocol; it identifies a flow.
16. **Why does your flow key put the smaller endpoint first?** So A→B and B→A produce the same key and share one flow.
17. **Which direction is "forward"?** The direction of the first packet seen.
18. **When does a flow end?** RST; FIN from both sides (after 1 s grace); 15 s idle; 120 s total age; end of capture; table full.
19. **Why check lengths before reading headers?** Packets come from outside and can be truncated or hostile; unchecked reads would crash or leak memory. Tests cut frames at several lengths.
20. **What is promiscuous mode?** The NIC passes up frames not addressed to this host. On a switch you still see only your own traffic and broadcasts unless you mirror a port.
21. **Why does the engine need privileges?** Raw packet capture is restricted; `make setcap` grants only that capability to the engine binary.
22. **What do you do with ARP and IPv6?** They are counted as "non-IP" and not analysed.
23. **Why can't you see inside HTTPS?** The payload is encrypted; only headers, sizes and timing remain visible.

### Detection
24. **How does signature detection work?** Lowercased payload (and a URL-decoded copy) is searched for each rule's pattern; every matching rule raises an alert.
25. **Why lowercase once?** v1 lowercased the payload for every signature; doing it once is faster.
26. **Why URL-decode?** `%27%20OR%201=1` is the same attack as `' OR 1=1`; without decoding it would slip through.
27. **Time complexity of your matching?** O(n·m) per rule naive search; Aho-Corasick would match all rules in one pass.
28. **Give a signature false positive.** A normal web page containing `<script src=...>` triggers `SIG-XSS-001` (it is in the demo capture).
29. **Give an evasion.** Split the string across two TCP segments, add comments (`UN/**/ION`), or use encryption.
30. **How does the port-scan rule work?** Per source IP in a 5 s window, count distinct (destination, port) targets of SYN-without-ACK packets; ≥15 raises one alert per window.
31. **How do you tell a SYN flood from a scan?** Flood: ≥100 SYNs to ≤3 targets; scan: many distinct targets.
32. **Why merge repeated alerts?** One attack can produce thousands of identical alerts; merging within 30 s keeps the screen usable and stores a counter.

### Machine learning
33. **Which features do you use?** 22 flow features such as packet counts, byte counts, duration, rates, inter-arrival times and TCP flag counts.
34. **Why flow features, not raw packets?** Attacks like scans and floods are behaviours over many packets; one packet does not show them.
35. **Why the CIC-IDS2017 column names?** So models trained on that dataset can use the same columns our engine produces.
36. **Is the feature match exact?** No. Definitions are similar but CICFlowMeter and our engine can differ, so live accuracy may be lower.
37. **How does a Random Forest work?** Many decision trees trained on random samples of rows and features; classification by majority vote.
38. **Why Random Forest here?** Strong on tabular data, little tuning, handles different scales, gives feature importance.
39. **How does Isolation Forest work?** It randomly splits features; unusual points are isolated in fewer splits and get lower scores.
40. **Why train Isolation Forest only on benign flows?** It models "normal"; anything unlike normal is flagged, including unseen attack types.
41. **Why `log1p` before Isolation Forest?** Features like bytes/s span many orders of magnitude; the log compresses them.
42. **How is the Isolation Forest threshold chosen?** As the lowest 5% of scores on held-out benign flows, so about 5% of normal flows will be flagged. That is a chosen false-positive budget.
43. **What did the threshold experiment show?** At a 1% budget recall was 0.57; at 5% it was 0.92. The ranking quality (ROC-AUC 0.96) was good; the cut-off decided the result.
44. **Define precision, recall, F1, FPR.** Precision TP/(TP+FP); recall TP/(TP+FN); F1 is their harmonic mean; FPR is FP/(FP+TN).
45. **Why not just accuracy?** With unbalanced classes a model can score high while missing the rare class.
46. **Your first model scored 100%. Why was that wrong?** The simulator leaked a shortcut (harmless refused connections used only 4 ports and a fixed delay). A perfect score on easy data is a warning, not a result.
47. **Why do you test on a different random seed?** So the test flows come from separate simulated campaigns, reducing leakage from near-duplicate flows.
48. **What is `--holdout Friday` for?** It tests on a whole day the model never saw, which is closer to real deployment than a random split.
49. **What cleaning does CIC-IDS2017 need?** Strip column-name spaces, drop `inf`/NaN/negative rows, remove duplicates, repair the mis-encoded "Web Attack" labels.
50. **What are the main limitations?** Encrypted traffic, signature false positives, lone refused connections look like scan probes, ML trained on simulated or 2017 lab data, IPv4 only, no stream reassembly.

### Bonus: portability (Windows)
51. **How does the project run on Windows?** The C++ engine is cross-compiled with MinGW-w64 as a static `.exe`; Python runs unchanged. Replay uses our own file reader; live capture loads Npcap's `wpcap.dll` at run time.
52. **Why write your own pcap reader?** So replay needs no driver and no SDK, and works identically on every OS. It was checked against libpcap on the same files.
53. **Why load wpcap.dll at run time instead of linking it?** The `.exe` then starts on a PC without Npcap and can print a clear "install Npcap" message instead of failing to launch.
54. **How is the engine stopped on Windows?** Python writes `stop` to the engine's standard input (or closes it); Windows cannot send SIGINT to a child process.
55. **What is the loopback link type?** Npcap's loopback adapter has no Ethernet header; each frame starts with a 4-byte address family (2 = IPv4), which the parser handles.
56. **What did you not test on Windows?** Running the `.exe` and live capture; the build environment could not execute Windows programs, so the first real run is the user's `bin\test_core.exe`.

### Bonus: web dashboard
57. **Why is the dashboard read-only and local?** It displays sensitive network data; read-only means it cannot be used to control the machine, and listening on 127.0.0.1 keeps it off the network.
58. **Packet text is attacker-controlled. How do you stop XSS in your own dashboard?** The script uses only `textContent`, never `innerHTML`, and a Content-Security-Policy forbids inline scripts. A test and a real-browser test with a hostile payload check it.
59. **What is DNS rebinding and what did you do about it?** A malicious website can make your browser talk to a local server under another name. The server rejects any `Host` header that is not the address it bound to.
60. **How can a monitor and a dashboard run at once on one database?** SQLite WAL mode lets readers work while a writer writes; the dashboard opens connections with `query_only`.
61. **Why a static export for the demo?** GitHub Pages cannot run Python; a static snapshot has no server to attack and no live data to leak.

## Part B: 30 cybersecurity and ML interview questions

1. **Signature vs anomaly detection?** Signatures match known bad patterns (precise, blind to new attacks). Anomaly detection flags deviations from normal (can find new attacks, noisier).
2. **IDS vs IPS vs firewall?** IDS alerts, IPS blocks, a firewall filters by rules without deep analysis.
3. **Network IDS vs host IDS?** NIDS watches traffic; HIDS watches one machine's logs, files and processes.
4. **What is a false positive and why does it matter?** An alert on harmless activity. Too many cause alert fatigue and real attacks get ignored.
5. **How would you reduce false positives?** Tune thresholds and rules for your network, whitelist known scanners, merge duplicate alerts, require two detectors to agree for high severity.
6. **What is a SYN flood?** Many half-open TCP connections exhaust the server's connection table.
7. **How does a port scan work and how do you spot it?** Probing many ports to find open services; many distinct destination ports from one source in a short time.
8. **What is SQL injection?** Attacker input changes a database query; defended with parameterised queries, not by an IDS alone.
9. **XSS vs SQL injection?** XSS runs attacker script in a victim's browser; SQLi manipulates the server's database.
10. **Why does encryption limit an NIDS?** Payload is unreadable; you rely on metadata and flow behaviour (or terminate TLS at a proxy).
11. **What is a flow?** A bidirectional conversation identified by the 5-tuple.
12. **What is NetFlow/CICFlowMeter?** Tools that summarise packets into flow records.
13. **Why can packet capture miss packets?** The consumer is slower than the arrival rate and buffers overflow; counted as drops.
14. **What is a ring buffer used for?** A fixed-memory queue between a fast producer and a slower consumer.
15. **Supervised vs unsupervised learning?** With labels vs finding structure or outliers without labels.
16. **How does overfitting show up?** Very high training/test scores that collapse on new data; here, the 100% score on easy simulated data.
17. **Why is accuracy a poor metric for intrusion detection?** Attacks are rare; predicting "benign" always can look accurate.
18. **Explain precision/recall trade-off in an IDS.** A lower threshold catches more attacks (recall up) and raises more false alarms (precision down).
19. **What is ROC-AUC?** Chance a random attack scores higher than a random benign flow; 0.5 is guessing.
20. **What is data leakage?** Test information influencing training, such as near-duplicate rows in both sets; scores become too optimistic.
21. **How do you handle class imbalance?** Class weights, resampling, better metrics (recall, F1, per-class results).
22. **Why is CIC-IDS2017 imperfect?** Lab-generated, from 2017, with documented labelling and flow-construction errors; models may not transfer.
23. **What is concept drift?** Traffic and attacks change over time, so models degrade and need retraining.
24. **How would you deploy this in production?** Run the engine on a mirror/SPAN port, send alerts to a SIEM, retrain regularly on local traffic, monitor drop counters.
25. **How do you secure the IDS itself?** Bounds-check parsers, cap memory, escape attacker-controlled text, run with minimal privileges (capabilities, not root).
26. **What attacks can an attacker use against an IDS?** Evasion (fragmentation, encoding), overload (flooding to cause drops), and poisoning of training data.
27. **What is a SIEM?** A system that collects and correlates security logs and alerts from many sources.
28. **Explain TCP three-way handshake and why scans use SYN.** SYN is the first step; the reply (SYN-ACK or RST) reveals whether a port is open without completing a connection.
29. **How would you evaluate the system honestly?** Train/test separation, a held-out day or network, real labelled captures, report FPR as well as recall, and test on traffic from your own network.
30. **What would you improve next?** Aho-Corasick matching, stream reassembly, IPv6, per-host aggregate features, labelled local captures, explainability, a SIEM export.
