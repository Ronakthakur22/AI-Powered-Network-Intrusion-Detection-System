# Testing report

This report separates **what was actually run** from **what you still have to verify yourself**.
All runs below were made in a Linux sandbox (Ubuntu 24.04, g++ 13, libpcap 1.10, Python 3.12, scikit-learn 1.9.1).

## 1. Automated tests

| Suite | Command | Result |
|---|---|---|
| C++ unit tests (ring buffer wrap/full/drop, linked list, parser bounds checks and link types, signatures, flows + features, behaviour rules, pcap/pcapng reader incl. corrupt files) | `make test` | 296 checks, 0 failed |
| Python tests (metrics by hand, engine integration, native-reader vs libpcap, pcapng, stdin stop, interface listing, CIC-format loader, UI safety) | `python3 -m unittest discover -s tests -v` | 31 tests, OK |

The hand-built packets in the C++ tests are **unit-test inputs** for the parser. They do not prove real-time capture.

## 2. Verified against an independent check

- The engine's flow count on `data/demo.pcap` (841 flows from 2,431 packets) equals the number of distinct bidirectional 5-tuples counted by a separate pure-Python parser of the same file (this is also an automated test).
- The expected value from the generator was 844; the 3 missing flows were random source-port collisions inside the simulated SYN flood (600 packets drawn from about 64,000 ports). Not an engine bug.

## 3. Real live capture (loopback only)

`monitor -i lo` was run while `scripts/loopback_demo.py` generated real TCP traffic on 127.0.0.1 (8 HTTP requests and a connect-scan of 40 closed ports).

| Item | Result |
|---|---|
| Packets / flows captured | 176 / 48 (8 HTTP connections + 40 scan connects = 48, as expected) |
| Dropped (ring buffer / kernel) | 0 / 0 |
| Signature alerts | SQL injection (URL-encoded, found after decoding), UNION SELECT, XSS, path traversal: all detected. The harmless `select+a+blue+shirt` request raised no alert |
| Behaviour rule | Port scan detected |
| ML verdict on the scan | Flagged as an attack, but labelled **SYNFlood**, not PortScan (see finding 3) |
| Shutdown | Ctrl+C (SIGINT) flushed flows, saved the run, exit code 0 |

**Not verified:** capture on a physical NIC, Wi-Fi, a VM bridge, WSL2, high packet rates, or packet loss under load. Test those on your machine (`make setcap`, then `python3 main.py monitor -i <iface>` while you browse).

## 3b. Windows port: what was and was not verified

| Item | Result |
|---|---|
| Native `.pcap` reader vs libpcap on `data/demo.pcap` (2,431 packets) | Output byte-for-byte identical |
| Native `.pcapng` reader on a Wireshark-converted file (`editcap -F pcapng`) | Identical to libpcap and to the classic-pcap result |
| Native `.pcapng` reader on a real `tshark` capture of loopback (176 packets, nanosecond timestamps) | Same counts, ports, flags and alerts as libpcap; only timestamps differ by at most 1.2 microseconds because libpcap truncates to microseconds. Our packet count (176) and TCP flow count (48) match Wireshark's own (`tshark -z conv,tcp`) |
| Live loopback capture after the refactor (numeric `-i`, stdin-based stop) | Same result as before: 176 packets, 48 flows, same alerts, exit code 0 |
| Cross-compiled Windows `.exe` (MinGW-w64, static) | Compiles with no warnings; imports only `KERNEL32.dll` and `msvcrt.dll` (no `wpcap.dll` at start-up); loader and binary-mode calls present |
| **Running any `.exe` on Windows or under Wine** | **Not done.** Wine aborts at its own start-up in the build sandbox even for a trivial hello-world program, so no Windows binary was executed |
| Windows-only code (Npcap loading, console handling, `doctor` Administrator/Npcap checks, `.bat` launchers) | Written and reviewed, **never executed** |
| Live capture through Npcap / Npcap loopback adapter | **Not tested** |

The first real Windows test is yours: `bin\test_core.exe` must print `296 checks, 0 failed`.
A known MinGW pitfall (`std::thread` in fully static programs) is addressed with the standard `--whole-archive` link option, but that fix is also unproven until the engine runs on Windows.

## 3c. Web dashboard

| Check | Result |
|---|---|
| Server and API tests (`tests/test_web.py`, 15 tests) | Pass: security headers and CSP without `unsafe-inline`; read-only (POST/PUT/DELETE give 405); path traversal attempts give 400/404; foreign `Host` header gives 403 (DNS-rebinding defence); token mode (401 without, 200 with); refuses `0.0.0.0` without a token; bad parameters give 400; totals equal the real replay (2,431 packets, 841 flows); a hostile alert text round-trips unchanged as JSON |
| Front-end source rules | A test fails if `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, inline scripts, inline event handlers, inline styles or external URLs appear |
| Real browser (headless Chromium 158, Linux) against real data | KPIs match the CLI (2,431 / 841 / alerts), 0 console or CSP errors, filters and search work, row expansion works, no horizontal scroll at 390 px width |
| Hostile payload in the real browser | `<img onerror>` and `<script>` text shown as plain text: 0 elements created, no script executed |
| Live: `monitor -i lo --web` + loopback traffic + page open | Page showed LIVE, packets and alerts updated without a reload (347 to 1,110 packets; 2 to 7 alert rows), flipped to FINISHED after the monitor stopped |
| Static export (`docs/demo`, 84 KB) served as plain files | Renders in the browser, only its own origin contacted, 0 console errors |

Findings: (1) the page's own requests over loopback are captured when you monitor `lo` and its `<script>` tag triggers `SIG-XSS-001`,
documented in `docs/WEB_DASHBOARD.md`; (2) a CSS rule (`display:flex`) overrode the `hidden` attribute so the run selector appeared in the static demo, fixed with a `[hidden]` rule;
(3) the flows table first showed only one attack family, so it now samples the strongest examples of each kind.

**Not verified:** Firefox, Safari, Edge; running the dashboard on Windows; very large databases (page loads the 500 newest alerts); the GitHub Actions workflows (YAML is syntactically valid but has never run on GitHub).

## 4. Model results (simulated data only)

Trained on simulated traffic (seed 1, 8,597 flows), tested on a separately generated set (seed 2, 8,243 flows).
Classes: BENIGN 4,470; PortScan 2,075; SYNFlood 1,404; BruteForce 294 in the test set.

| Model | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |
|---|---|---|---|---|---|---|
| Random Forest | 0.9817 | 0.9620 | 0.9995 | 0.9804 | 0.0333 | 0.991 |
| Isolation Forest (5% budget) | 0.9283 | 0.9213 | 0.9221 | 0.9217 | 0.0664 | 0.960 |

Random Forest confusion matrix: TP 3771, FP 149, FN 2, TN 4321.
Isolation Forest threshold trade-off: 1% budget gives recall 0.573; 2% gives 0.647; 5% gives 0.922; 10% gives 0.922.

**These scores are optimistic**: the generator and the models share the author's assumptions.

## 5. Findings made during testing (and what was done)

1. **A perfect score was a bug in the data, not a success.** The first Random Forest scored 1.0000 because the simulated harmless "refused connection" flows used only 4 ports and a fixed delay, so the model learned that shortcut. The simulator was changed so refused connections and scan probes have the same shape. The 149 false positives above are almost exactly those 150 harmless refused flows: at flow level, one refused connection and one scan probe are indistinguishable. Context across flows (the behaviour rule) is what separates them.
2. **Isolation Forest threshold.** At a 1% benign-FPR budget it caught nothing (recall 0.000) although its ranking was good (ROC-AUC 0.95). The default budget is now 5% and the trade-off table is saved with the model.
3. **Simulation-to-real gap.** The real loopback scan was labelled SYNFlood. On loopback, replies come back in microseconds, which the simulated training data never contained. Training on real traffic (CIC-IDS2017 plus your own captures) is the fix.
4. **A security bug in the interface was found and fixed.** Packet text containing `[...]` was interpreted as Rich formatting markup, so attacker-controlled traffic could change what the dashboard displays (a signature match text vanished on screen). All packet-derived text is now shown literally; a regression test covers it.
5. **Known signature false positive (by design, for teaching):** a legitimate page containing `<script src=...>` triggers `SIG-XSS-001` in `data/demo.pcap`.

6. **A hang I introduced was caught only by the end-to-end package check.** After adding the stdin-based stop (needed because Windows cannot send Ctrl+C to a child process), `replay` through `main.py` never finished: the engine printed its complete results, then could not exit because its stdin-reader thread was still blocked. The unit tests did not catch it (they closed stdin first); running the real command from a freshly unzipped copy did. Fix: flush and terminate with `_Exit` after the final line. Two regression tests now cover both the normal and the error exit with stdin left open. The Windows `.exe` was rebuilt from the fixed source.
7. **Rules edited on Windows silently failed.** A rules file with Windows line endings made every pattern end in a hidden `\r`, so the rule never matched and no error was shown; a UTF-8 BOM made the engine refuse to start. Found while writing the beginner lesson, fixed in the loader, covered by C++ and Python tests.

## 6. Not tested in this build

- The real CIC-IDS2017 files (the loader is tested only on a file written in the dataset's format).
- IPv6, VLAN-tagged traffic on a real network, jumbo frames, or Linux `any` interface (the SLL parser path exists but has no automated test).
- Long runs (memory growth, flow-table eviction at 200,000 flows).
- Windows execution of any kind (see 3b).
- Different scikit-learn versions: train the models on your own machine instead of copying model files between machines.

## 7. How to reproduce

```bash
make && make test
python3 -m unittest discover -s tests -v
python3 main.py train --source sim && python3 main.py replay data/demo.pcap --plain
sudo python3 main.py monitor -i lo --plain &     # or make setcap, then no sudo
python3 scripts/loopback_demo.py
```
