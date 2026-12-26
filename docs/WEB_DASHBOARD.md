# Web dashboard

![dashboard](img/dashboard.png)

A browser view of the same database the terminal tool writes to. It is **local and read-only**: it shows runs,
alerts, flows and model scores, and refreshes by itself while a capture is running. The terminal interface still
works exactly as before; the web page is an addition.

## Run it

Windows (from the project folder, in `cmd`): use `run_windows.bat` instead of `python main.py`.

| Goal | Command |
|---|---|
| See something right now (analyses the demo capture first if the database is empty) | `python main.py web --demo --open` |
| View earlier results | `python main.py web --open` |
| Watch a live capture in the terminal and the browser | `python main.py monitor -i lo --web` then open <http://127.0.0.1:8000> |
| Analyse a file, then keep the dashboard up | `python main.py replay data/demo.pcap --web` |
| Choose another port | `python main.py web --port 8001` |

The menu also has an entry, `w`. Stop the server with **Ctrl+C**. With `monitor --web`, the first Ctrl+C stops the capture
and the dashboard keeps running so you can read the results; press Ctrl+C again to quit.

Two processes can share the database: one that captures (`monitor`) and one that serves (`web`); you can also start them in
two terminals. Start the capture first if you want the web page to show a live run.

**Monitoring `lo` while viewing the dashboard on `lo`:** the dashboard's own requests travel over loopback and are captured
too. The page contains `<script src=...>`, so you will see a `SIG-XSS-001` false positive and a little ML noise. That is
the tool working correctly on real traffic, not a bug. Monitor a different interface, or ignore those alerts.

## What the page shows
Key numbers, activity over capture time (flows and alerts), alerts by level and by detector, traffic protocols, flow
verdicts, a searchable alert table (click a row for details), top sources, rules and senders, a sample of the strongest
flows, and the model metrics with confusion matrices. A banner appears when models were trained on simulated data, when
no models exist, or when packets were dropped. It follows your light or dark system theme.

## Security model (read this before putting it anywhere)
| Risk | What the design does |
|---|---|
| Someone controls what the page can do | Read-only: only GET requests; the database connection is opened `query_only`; there are no buttons that start captures |
| Remote access | Listens on `127.0.0.1` (this computer only). Another address is refused unless you set `--token`; use `--token auto` and a trusted LAN only. It is plain HTTP, never expose it to the internet |
| DNS rebinding (a web page tricks your browser into reading your local dashboard) | Requests whose `Host` header is not the address we bound to get HTTP 403 |
| **Attacker-controlled text** (packet payloads end up in alert details) | The script never builds HTML from data: only `textContent`; no `innerHTML`; a strict Content-Security-Policy forbids inline scripts and external resources. A test fails if `innerHTML`, `eval` and similar appear |
| Path traversal | URL paths never touch the file system: a fixed whitelist of four files is served |
| Information leaks | Errors return a short message, never a traceback; no cookies; `Referrer-Policy: no-referrer` |
| Other users of the same computer | A local server can be read by any local user. Do not run it on a shared machine with real data |

## API (all `GET`, JSON)
`/api/health` · `/api/runs` · `/api/summary?run=N` · `/api/alerts?run=N&limit=200` · `/api/flows?run=N&verdict=attack` ·
`/api/timeline?run=N` · `/api/model`. Without `run`, the latest run is used. Bad parameters return HTTP 400.

## Static copy for GitHub Pages
`python main.py web-export --out docs/demo` writes plain HTML/JS/CSS plus JSON snapshots (about 84 KB). There is no server, so
nothing can be attacked and nothing is live. It refuses to export a live capture of a real network unless you pass
`--allow-live-data`. **The files contain IP addresses and short payload excerpts**: export only simulated or non-sensitive runs.
Preview locally: `python -m http.server 8080 --directory docs/demo`.

## Limits (be honest about these)
- Verified in Chromium (headless) on Linux. Not tested in Firefox, Safari, Edge or on Windows.
- Refreshes by polling every 2 seconds while a run is live; it is not a push stream.
- Shows what the database holds; the 500 newest alert rows and a sample of flows per page load.
- Not a replacement for a SIEM: no accounts, no history management, no alert acknowledgement.
