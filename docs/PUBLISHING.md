# Publishing guide: GitHub, live demo, LinkedIn, project list

"Live" for this project means: a public repository, a **demo page anyone can open** (GitHub Pages, simulated data, no server),
a downloadable release, screenshots, and a passing CI badge. Do not host the real dashboard on the internet: it shows
network data and has no HTTPS or accounts.

## A. Before you publish: changes to make (15 minutes)
- [ ] **Run everything on your own PC** (`docs/WINDOWS.md`). Do not publish something you have not run yourself.
- [ ] `LICENSE`: replace `YOUR NAME HERE` with your name.
- [ ] `README.md`: replace every `YOURUSERNAME` with your GitHub username (Notepad: Ctrl+H, Replace All).
- [ ] `README.md` > **Credits**: write your real contribution, your teammates' names, and the AI-assistance statement.
      Check your college's rule on AI use and on publishing coursework.
- [ ] **Teammates:** the original sniffer is a group project. Get their OK to publish it, credit them, or delete the `legacy/` folder.
- [ ] Do the lessons so you can explain every part (`docs/LESSON_01_custom_rules.md`, then the rest of the roadmap).
- [ ] Optional but strong: train on real CIC-IDS2017 (`python main.py train --source cicids --path ... --holdout Friday`)
      and add the real numbers to the README.
- [ ] If you retrain or change anything, refresh the demo: `python main.py replay data/demo.pcap --plain` then
      `python main.py web-export --out docs/demo`. Only export simulated or non-sensitive runs.
- [ ] Check `git status` (step B3): there must be **no** `.db` files, `reports/`, `models/*.joblib`, CIC dataset or `.exe`.

## B. GitHub, step by step (Windows)
1. Create an account at github.com, then install **Git for Windows** (git-scm.com) and open a new `cmd` window.
2. On GitHub click **New repository**: name `ai-nids`, **Public**, and leave "Add a README", ".gitignore" and "license" **unticked**
   (the project already has them). Click Create.
3. In your project folder:
   ```
   git config --global user.name "Your Name"
   git config --global user.email "you@example.com"
   git init
   git add .
   git status
   ```
   Read the list. If you see anything private (see the checklist), stop and tell me.
4. Publish:
   ```
   git commit -m "AI-NIDS: C++ engine, ML detection, terminal and web dashboards"
   git branch -M main
   git remote add origin https://github.com/YOURUSERNAME/ai-nids.git
   git push -u origin main
   ```
   A browser window asks you to sign in. If Git asks for a password, use the browser sign-in or a personal access token.
5. Open the **Actions** tab. The `linux` job should turn green. The `windows` job is experimental: when it finishes, open it and read the log.
   If it is red, paste the log here and we fix it; that log is the first real test of the Windows build. Once it is green,
   delete the line `continue-on-error: true` in `.github/workflows/ci.yml`.

## C. Make the demo live (GitHub Pages)
1. Repository **Settings → Pages**. Under *Build and deployment* choose **Deploy from a branch**, branch `main`, folder **/docs**, Save.
2. After 1 to 2 minutes the page shows your link: `https://YOURUSERNAME.github.io/ai-nids/` (redirects to `/demo/`).
3. Open it in a private window and on your phone. Put the link at the top of the README (there is a placeholder) and in the repo's **About** box.

## D. Polish the repository
- **About** box (gear icon, top right): description `AI-powered network intrusion detection system: C++ capture engine, Random Forest + Isolation Forest, SQLite, terminal + web dashboards`; website = your demo link; topics:
  `cybersecurity` `intrusion-detection` `network-security` `packet-sniffer` `machine-learning` `random-forest` `isolation-forest` `cpp` `python` `libpcap` `sqlite` `scikit-learn`.
- **Release** (right sidebar, *Releases → Draft a new release*): tag `v1.0.0`, title "AI-NIDS v1.0.0". Attach `bin\nids_engine.exe`,
  `bin\test_core.exe` and `bin\SHA256SUMS.txt`, and write in the notes: "Windows engine built with MinGW-w64; not code-signed;
  check the SHA-256". The exe files are deliberately not committed to git.
- **Pin** the repository on your profile (*Customize your pins*).
- Add the CI badge and the screenshot to the README (already there, they need your username).
- A 60 to 90 second **screen recording** (Win+G, or ScreenToGif) of `run_windows.bat web --demo --open`; upload to your LinkedIn post.

## E. LinkedIn
**Add to the Projects section:** profile → *Add profile section* → *Additional* → *Add projects*.
| Field | What to enter |
|---|---|
| Project name | AI-NIDS: AI-Powered Network Intrusion Detection System |
| Dates | Your real start month; tick "currently working" if you are still improving it |
| Associated with | Your college (JIIT) if it was coursework |
| Project URL | The GitHub repository (or the live demo) |
| Contributors | Tag your teammates from the original lab project |
| Skills | C++, Python, scikit-learn, Machine Learning, Network Security, SQLite, libpcap, Data Structures |
| Description | see below |

**Description to paste (edit the brackets so every sentence is true for you):**
> Terminal and web-based network intrusion detection system built on our DSA-lab packet sniffer. A multithreaded C++ engine captures packets (libpcap/Npcap), parses Ethernet/IPv4/TCP/UDP, tracks flows in a hash map and computes 22 flow features; signature rules (with URL-decoding) and behavioural rules (port scan, SYN flood) run alongside Random Forest and Isolation Forest models in Python. Alerts go to SQLite and CSV/JSON reports, with a Rich terminal UI and a local read-only web dashboard. Tested with unit tests (C++ and Python) and cross-checked against libpcap and Wireshark's own tools. Models so far are trained on simulated traffic [and CIC-IDS2017: add your real held-out results]; limits are documented. Built with AI assistance (Claude); [what you changed or wrote yourself].

**Post (edit and keep the honest lines):**
> I turned our DSA-lab packet sniffer into **AI-NIDS**, a network intrusion detection system: C++ capture engine, signature + behaviour rules, Random Forest and Isolation Forest models, SQLite alerts, and a local web dashboard.
>
> 🔎 Live demo (simulated traffic, no real network): [your Pages link]
> 💻 Code: [your GitHub link]
>
> What I learned: [your own 2 or 3 points: for example "a perfect 100% model score meant my simulator had a shortcut", "attacker-controlled text must never reach innerHTML"].
> Honest limits: models are trained on simulated data, encrypted traffic is invisible to payload rules, and it detects but does not block.
> Built with AI assistance; I am working through each part so I can explain and extend it.
> #cybersecurity #cpp #python #machinelearning #networksecurity

Also use **Featured** (profile → Featured → Add a link) for the demo page, and add the repo to your headline or About section in one line.

## F. Project list / resume
**One line (portfolio or "Projects" list):**
AI-NIDS: network intrusion detection system (C++, Python, scikit-learn, SQLite): packet capture, flow features, signature and ML detection, terminal and web dashboards. [GitHub] [Live demo]

**Resume bullets (3 is enough):**
- Built a C++ packet-capture engine (libpcap/Npcap, ring buffer, 5-tuple flow tracking) that extracts 22 flow features and applies signature and behavioural detection rules.
- Trained and evaluated Random Forest and Isolation Forest models (precision, recall, F1, FPR, ROC-AUC) and integrated them with SQLite alert storage, CSV/JSON reports, and terminal and web dashboards.
- Tested the C++ and Python code with automated suites and validated the pcap/pcapng reader against libpcap and Wireshark tools; found and fixed a data-leak shortcut and an injection flaw in my own dashboard.

For the interview: be ready to open the repository, run the demo, and change one thing live (a rule in `rules/custom.rules`).

## G. What NOT to say or publish
- Not "built entirely by me" if AI helped or if teammates wrote the base. Use the honest line above; it is also the stronger claim.
- No detection-rate numbers you have not measured on real traffic. Simulated scores are labelled as simulated.
- Not "production ready", "enterprise-grade" or "better than Snort/Suricata".
- No screenshots or exports of **real** networks, with real IPs or captured payloads, without permission.
- Never publish a dashboard to the internet with live data; the demo is a static snapshot on purpose.
- Capture only networks you own or have written permission to monitor.
