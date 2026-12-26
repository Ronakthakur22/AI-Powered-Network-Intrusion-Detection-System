# AI-NIDS: AI-Powered Network Intrusion Detection System

![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg) · ![C++](https://img.shields.io/badge/C%2B%2B-17-blue) ![Python](https://img.shields.io/badge/Python-3.10%2B-blue)

[Web dashboard guide](docs/WEB_DASHBOARD.md) · [Windows guide](docs/WINDOWS.md) · [Architecture](docs/ARCHITECTURE.md) · [Testing report](docs/TESTING_REPORT.md) · [GitHub repository](https://github.com/Ronakthakur22/AI-Powered-Network-Intrusion-Detection-System)

![AI-NIDS web dashboard](docs/img/dashboard.png)

### Project dashboard screenshot

![AI-NIDS dashboard screenshot from project update](https://media.licdn.com/dms/image/v2/D4D22AQHdOlkUhxR7Cw/feedshare-shrink_1280/B4DaKxdk17KEAI-/0/1798273650271?e=1799884800&v=beta&t=x4uODJz5t_6VM_zvcyAuj0JA2giQjTtEOHLShsezfIU)

A terminal-based network intrusion detection system. A **C++ engine** captures real packets with
libpcap, parses Ethernet/IPv4/TCP/UDP, tracks flows, and runs signature and behaviour rules.
A **Python layer** adds machine learning (Random Forest and Isolation Forest), stores alerts in
**SQLite**, shows a live terminal dashboard **and a local read-only web dashboard**, and exports **CSV/JSON** reports.

It is the upgrade of the DSA-lab project *Cyber-Security Packet Sniffer & Protocol Analyzer*
(`legacy/simple_packet_sniffer.cpp` is kept untouched).

> **Use only on networks and machines you own or have written permission to monitor.**

## What is real and what is simulated

| Part | Status |
|---|---|
| Live capture from a network interface (libpcap on Linux, Npcap on Windows) | Real. Tested on the Linux loopback interface; **Windows live capture is untested**, see `docs/TESTING_REPORT.md` |
| Windows engine (`bin/nids_engine.exe`) | Compiled for Windows and statically checked; **never executed on Windows by the author**. Run `bin\test_core.exe` to verify on your PC |
| Web dashboard (local, read-only) and static demo export | Real. Tested in headless Chromium on Linux, including a live capture; **not tested on Windows or in other browsers** |
| Replay of `.pcap` / `.pcapng` files | Real. Own reader, no driver needed; identical results to libpcap on Linux |
| Ethernet / IPv4 / TCP / UDP / ICMP parsing, flow tracking, 22 flow features | Real, unit-tested and cross-checked |
| Signature rules (10 built-in, URL-decoding, custom rules file) | Real, tested on generated traffic |
| Behaviour rules (port scan, SYN flood) | Real, tested on generated traffic |
| ML models | Trained on **simulated** traffic out of the box, or on **CIC-IDS2017** if you download it |
| Simulated traffic (`ainids/sim.py`) | Writes a `.pcap` file only; it never sends anything on a network |

Scores on simulated data show that the pipeline works. They are **not** evidence that real attacks
will be caught. See "Limitations".

## Architecture

```
 Network interface (or .pcap file)
          │  libpcap
          ▼
 ┌────────────────────────── C++ engine: build/nids_engine ──────────────────────────┐
 │ capture thread ──► RingBuffer ──► analysis thread                                  │
 │  (callback)      (circular queue)   ├─ Parser: Ethernet → IPv4 → TCP/UDP (stack)   │
 │                                     ├─ FlowTable: hash map by 5-tuple + linked list │
 │                                     │      └► 22 features when a flow finishes     │
 │                                     ├─ SignatureChecker (payload rules)            │
 │                                     └─ BehaviorDetector (scan / SYN flood)         │
 └───────────────────────────────┬────────────────────────────────────────────────────┘
                                 │ JSON lines on stdout (alert / flow / stats / done)
                                 ▼
 ┌────────────────────────── Python: main.py (ainids/) ───────────────────────────────┐
 │ Pipeline: Random Forest + Isolation Forest verdict per flow, alert merging          │
 │   ├─► SQLite  data/nids.db   (runs, alerts, flows)                                 │
 │   ├─► Rich terminal dashboard (live) and menu                                      │
 │   └─► CSV + JSON reports  reports/                                                 │
 └─────────────────────────────────────────────────────────────────────────────────────┘
```

Details: `docs/ARCHITECTURE.md`.

## Quick start on Windows (no Linux needed)

Install Python 3.10+ (tick "Add python.exe to PATH"), extract the zip, then in the folder:

```
bin\test_core.exe                 REM expect: 296 checks, 0 failed
setup_windows.bat                 REM one time
run_windows.bat doctor
run_windows.bat train --source sim
run_windows.bat replay data\demo.pcap
```
Live capture needs the free Npcap driver. Full guide, troubleshooting and what is verified: **`docs/WINDOWS.md`**.
Everywhere below, `python3 main.py ...` is `run_windows.bat ...` on Windows.

## Quick start (Ubuntu / Debian / WSL2 / VM)

```bash
# 1. system packages
sudo apt update
sudo apt install -y build-essential libpcap-dev python3 python3-pip python3-venv git

# 2. Python environment
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 3. build and test the C++ engine
make            # builds build/nids_engine
make test       # C++ unit tests: expect "0 failed"

# 4. check everything
python3 main.py doctor

# 5. train the models (about 10 seconds, simulated data)
python3 main.py train --source sim

# 6. try it safely on a simulated capture file
python3 main.py replay data/demo.pcap

# 7. or open the menu
python3 main.py
```

### Live capture on your own machine

Capturing needs raw-socket permission. Pick one:

```bash
make setcap                       # one time: lets only the engine capture, no sudo needed afterwards
python3 main.py monitor -i lo     # loopback = traffic of your own machine only
```

or run everything as root: `sudo $(which python3) main.py monitor -i lo` (with a venv, use the full path to the venv's python).

Generate real traffic on loopback to watch it work (second terminal):

```bash
python3 scripts/loopback_demo.py
```

Press **Ctrl+C** in the monitor to stop; flows are flushed and the run is saved.

On a **virtual machine** use a bridged adapter; on **WSL2** capture on `eth0` sees only WSL's virtual network.

## Commands

| Command | Purpose |
|---|---|
| `python3 main.py` | interactive menu |
| `monitor -i IFACE [-f "tcp port 80"]` | live capture with dashboard (`--plain` for text output, `--no-ml` for rules only) |
| `replay FILE.pcap` | analyse a saved capture |
| `simulate --kind demo\|training` | write a simulated `.pcap` plus ground-truth labels |
| `train --source sim` | train on simulated data |
| `train --source cicids --path DIR [--holdout Friday]` | train on real CIC-IDS2017 CSV files |
| `evaluate` | accuracy, precision, recall, F1, ROC-AUC, FPR, confusion matrix, threshold trade-off |
| `alerts [--severity high] [--run N]` | browse stored alerts |
| `runs` | list monitoring sessions |
| `web [--demo] [--open] [--port N]` | local read-only web dashboard at http://127.0.0.1:8000 |
| `monitor ... --web` / `replay ... --web` | also serve the dashboard from the same command |
| `web-export --out docs/demo` | static copy of the dashboard for GitHub Pages (simulated data only!) |
| `report [--run N]` | export `alerts_*.csv`, `flows_*.csv`, `report_*.json` into `reports/` |
| `doctor` | system check |

## Web dashboard

```
python main.py web --demo --open       # Windows: run_windows.bat web --demo --open
```
Opens http://127.0.0.1:8000 with alerts, charts, flows and model scores; it updates live while a capture runs
(`python main.py monitor -i lo --web`). It is read-only, listens on this computer only, and treats packet text as data, never as
HTML. Details, API and security model: `docs/WEB_DASHBOARD.md`. Publishing it as a safe static demo: `docs/PUBLISHING.md`.

## Using the CIC-IDS2017 dataset

1. Download the *MachineLearningCSV* files from the Canadian Institute for Cybersecurity (UNB) page for CIC-IDS2017 (search "CIC-IDS2017 UNB"). Put the `.csv` files in one folder, for example `data/cicids/`.
2. `python3 main.py train --source cicids --path data/cicids --holdout Friday`

   `--holdout Friday` tests on a whole day the model never saw. This is much more honest than the default random split, which gives inflated scores because near-duplicate flows land on both sides.
3. The loader keeps the 22 columns our engine can compute, cleans `inf`/NaN/negative/duplicate rows and repairs the mis-encoded "Web Attack" labels. Its code is tested on a file in the dataset's format. **It has not been run on the real files in this build**, so check its output on your copy.

Important: CIC-IDS2017 features were computed by CICFlowMeter. Our C++ engine uses the same feature *names* and similar definitions (lengths are TCP/UDP payload bytes, times in microseconds), but they are not guaranteed identical. Expect live accuracy to be lower than the dataset score.

## Custom signature rules

Add lines to `rules/custom.rules`: `ID|Name|severity|pattern` (severity is low, medium or high; matching is case-insensitive, URL-encoding is decoded).

## Project layout

```
cpp/src/        C++ engine (ring_buffer.hpp, linked_list.hpp, parser, flow_table, signature, behavior,
                pcap_file = own .pcap/.pcapng reader, pcap_api = libpcap/Npcap loader, main)
cpp/third_party/pcap/  libpcap headers (BSD licence) so the Windows build needs no SDK
bin/            prebuilt Windows engine + self-test (nids_engine.exe, test_core.exe, SHA256SUMS.txt)
*_windows.bat   setup, run and (optional) build helpers for Windows
cpp/tests/      C++ unit tests               tests/   Python tests
ainids/         Python package (cli, ui, pipeline, engine, db, detector, train, dataset, report, sim,
                web + webdata + webexport + web_static/ = the web dashboard)
tests/browser/  optional real-browser tests (Node + headless Chromium)
docs/demo/      static dashboard snapshot published by GitHub Pages
scripts/        loopback_demo.py (real traffic on your own machine)
legacy/         your original DSA-lab sniffer, unchanged
docs/           architecture, testing report, learning notebook, viva Q&A, presentation scripts
```

## Limitations (read before presenting)

- **Encrypted traffic** (HTTPS, SSH): payload rules see only ciphertext. Only flow behaviour is visible.
- **Signatures** miss unknown or obfuscated attacks and fire on harmless text (a normal web page that contains `<script>` triggers `SIG-XSS-001`).
- **A single refused connection looks like one scan probe.** Flow-only ML cannot separate them; this causes false positives (see the testing report).
- **ML trained on simulated data** learns the simulator's habits. A real scan on loopback was labelled "SYNFlood" instead of "PortScan" (still flagged as an attack).
- **CIC-IDS2017** is lab traffic from 2017 with known labelling problems; high scores there do not transfer automatically to your network.
- IPv4 only (IPv6, ARP and other protocols are counted but not analysed); fragmented packets are not reassembled; no packet reassembly across TCP segments, so a signature split over two packets can be missed.
- Detection only (an IDS). It does not block anything.
- Wi-Fi monitor-mode (radiotap) captures are not supported; the engine reports how many packets it skipped.
- Offloading features of a network card can distort captured sizes and checksums; the engine tolerates a zero IP length but does not validate checksums.

## Credits and honest disclosure

Base project: *Cyber-Security Packet Sniffer & Protocol Analyzer*, DSA Design Lab, JIIT Noida (team members listed in the original report).
AI-NIDS upgrade: C++ engine, Python ML/UI layers and documentation were written with AI assistance (Claude).
**Author:** [Ronak Thakur](https://github.com/Ronakthakur22) · **Institution:** Jaypee Institute of Information Technology (JIIT), Noida.

This project was developed with AI assistance (Claude). The implementation, test status, and limitations are documented above; review and understand the code before using or presenting it.
