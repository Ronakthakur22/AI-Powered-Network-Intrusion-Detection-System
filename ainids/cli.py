"""Command line + interactive menu. Run `python3 main.py` for the menu, or `python3 main.py --help`."""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time

from rich import box
from rich.live import Live
from rich.panel import Panel
from rich.markup import escape
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table
from rich.text import Text

from . import __version__
from .config import DATA_DIR, DB_PATH, ENGINE, IS_WINDOWS, MODEL_DIR
from .db import Database
from .detector import Detector
from .engine import EngineNotBuilt, EngineProcess, list_interfaces
from . import web as webmod
from .pipeline import Pipeline
from .ui import SEV_STYLE, alerts_table, banner, console, render_dashboard, summary_panel


# ============================================================== running the engine
def _plain_alert(a):
    # escape(): packet-derived text must never be interpreted as Rich markup
    console.print("[%s]%-6s[/] %s  %-18s %s -> %s:%s  %s" % (
        SEV_STYLE.get(a["severity"], ""), a["severity"], time.strftime("%H:%M:%S", time.localtime(a["ts"])),
        escape(a["rule_id"]), escape(a["src_ip"]), escape(a["dst_ip"]), a["dst_port"], escape(a["detail"])),
        highlight=False)


def _consume(engine, pipe, refresh):
    last = 0.0

    def loop():
        nonlocal last
        for ev in engine.events():
            pipe.handle(ev)
            now = time.time()
            if refresh and now - last > 0.25:
                refresh()
                last = now

    try:
        loop()
    except KeyboardInterrupt:  # first Ctrl+C: ask the engine to flush and finish
        engine.stop()
        try:
            loop()
        except KeyboardInterrupt:
            engine.proc.kill()
    if refresh:
        refresh()


def run_session(engine, source, mode, use_ml=True, plain=False, web_url=None):
    det = None
    if use_ml:
        if Detector.available():
            det = Detector()
        else:
            console.print("[yellow]No trained models found, running with signature + behaviour rules only. "
                          "Train them first: python3 main.py train --source sim[/]")
    db = Database()
    replay = mode == "replay"
    use_live_ui = console.is_terminal and not plain
    pipe = Pipeline(db, det, source, mode, on_alert=None if use_live_ui else _plain_alert)
    title = ("Replaying " if replay else "Capturing on ") + source + ("   |   web: " + web_url if web_url else "")
    engine.start()
    if use_live_ui:
        with Live(render_dashboard(pipe, det, title, replay), console=console, screen=True, auto_refresh=False) as live:
            _consume(engine, pipe, lambda: live.update(render_dashboard(pipe, det, title, replay), refresh=True))
    else:
        console.print(banner())
        console.print("%s ... (Ctrl+C to stop)" % title)
        _consume(engine, pipe, None)
    engine.wait()
    pipe.finish()
    if pipe.error:
        console.print(Panel(Text(pipe.error, style="red"), title="Engine error", border_style="red"))
        low = pipe.error.lower()
        if "npcap" in low:
            console.print("Live capture on Windows needs the free Npcap driver: https://npcap.com\n"
                          "Install it (default options are fine), then try again. Replaying .pcap/.pcapng files needs no driver.")
        elif "permission" in low or "not permitted" in low or "access is denied" in low:
            if IS_WINDOWS:
                console.print("Close this window, then open Terminal / PowerShell with 'Run as administrator' and try again.")
            else:
                console.print("Live capture needs raw-socket permission. Either run with sudo:\n"
                              "  sudo $(which python3) main.py monitor -i <iface>\n"
                              "or grant it once to the engine:  make setcap")
    d = pipe.done or {}
    if d.get("unsupported_link"):
        console.print("[yellow]%d packets use a link type this engine cannot read (e.g. Wi-Fi monitor mode / radiotap). "
                      "Capture on a normal Ethernet or Wi-Fi interface instead.[/]" % d["unsupported_link"])
    if d.get("warning"):
        console.print("[yellow]Capture file warning: %s[/]" % escape(d["warning"]))
    console.print(summary_panel(pipe, DB_PATH))
    db.close()
    return pipe


# ============================================================== commands
def _start_web_thread(a):
    """--web: serve the dashboard from a background thread while this command runs."""
    try:
        server = webmod.start_in_thread(port=a.web_port)
    except OSError as e:
        console.print("[red]Could not start the web dashboard on port %d (%s). Try --web-port 8001[/]" % (a.web_port, e))
        return None
    return webmod.url_for(server)


def _serve_after(a, url):
    if url:
        console.print("\nWeb dashboard still running: [bold]%s[/]   (Ctrl+C to quit)" % url)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass


def cmd_monitor(a):
    if not a.iface:
        a.iface = pick_interface()
    label = a.iface
    if a.iface.isdigit():  # "-i 3" means the 3rd interface in the list; show its real name in the summary
        try:
            match = next(i for i in list_interfaces() if str(i["index"]) == a.iface)
            label = match.get("description") or match["name"]
        except Exception:
            pass
    url = _start_web_thread(a) if getattr(a, "web", False) else None
    run_session(EngineProcess(iface=a.iface, bpf=a.filter, idle=a.idle), label, "live", not a.no_ml, a.plain, url)
    _serve_after(a, url)


def cmd_replay(a):
    url = _start_web_thread(a) if getattr(a, "web", False) else None
    run_session(EngineProcess(pcap=a.file, idle=a.idle), os.path.basename(a.file), "replay", not a.no_ml, a.plain, url)
    _serve_after(a, url)


def cmd_web(a):
    """Serve the read-only dashboard. --demo / --replay analyse a capture first so there is something to see."""
    from . import sim
    pcap = a.replay
    if a.demo and not pcap:
        db = Database()
        has_runs = db.latest_run_id() is not None
        db.close()
        if not has_runs:
            pcap = str(DATA_DIR / "demo.pcap")
            if not os.path.exists(pcap):
                sim.build_demo(pcap, seed=7)
    if pcap:
        console.print("Analysing %s first so the dashboard has data..." % pcap)
        run_session(EngineProcess(pcap=pcap), os.path.basename(pcap), "replay", not a.no_ml, True)
    try:
        webmod.serve_forever(host=a.host, port=a.port, token=a.token, open_browser=a.open,
                             announce=lambda u: console.print("\nWeb dashboard: [bold]%s[/]   (Ctrl+C to stop)" % u))
    except ValueError as e:
        console.print("[red]%s[/]" % e)
    except OSError as e:
        console.print("[red]Could not listen on %s:%d (%s). Is another program using that port? Try --port 8001[/]" % (a.host, a.port, e))


def cmd_web_export(a):
    from .webexport import export_static
    try:
        res = export_static(a.out, a.run, allow_live_data=a.allow_live_data)
    except ValueError as e:
        console.print("[red]%s[/]" % e)
        return
    console.print(Panel("Static dashboard written to: %s  (run #%d, %d alerts, %d flows)\n\n"
                        "Preview it locally:  python -m http.server 8080 --directory %s\n"
                        "It contains IP addresses and short payload excerpts from that run. Publish it only if the run is "
                        "simulated or otherwise safe to share." % (res["out"], res["run_id"], res["alerts"], res["flows"], res["out"]),
                        title="Static dashboard", border_style="green"))


def cmd_simulate(a):
    from . import sim
    out = a.out or str(DATA_DIR / ("demo.pcap" if a.kind == "demo" else "training.pcap"))
    labels = sim.build_demo(out, seed=a.seed) if a.kind == "demo" else sim.build_training(out, seed=a.seed, scale=a.scale)
    console.print(Panel("SIMULATED traffic written to a file. Nothing was sent on any network.\n"
                        "PCAP:   %s\nLabels: %s\nReplay it:  python3 main.py replay %s\n"
                        "You can also open the PCAP in Wireshark to compare." % (out, labels, out),
                        title="Simulation", border_style="green"))


def cmd_train(a):
    from . import dataset, train
    with console.status("Preparing data...") as status:
        if a.source == "sim":
            status.update("Simulating training traffic (seed 1) and running it through the C++ engine...")
            tr = dataset.make_sim_dataset(seed=1, scale=a.scale)
            status.update("Simulating a separate test set (seed 2)...")
            te = dataset.make_sim_dataset(seed=2, scale=a.scale)
            source = "SIMULATED traffic (ainids.sim) - not real network data"
        else:
            if not a.path:
                raise SystemExit("--path <folder with the CIC-IDS2017 MachineLearningCSV files> is required")
            status.update("Loading and cleaning CIC-IDS2017...")
            df = dataset.load_cicids(a.path, max_rows=a.max_rows)
            tr, te = train.split_cicids(df, holdout=a.holdout)
            source = "CIC-IDS2017 (real lab traffic from 2017; features approximated by our C++ engine)"
        status.update("Training models...")
        meta = train.train_models(tr, te, source, target_fpr=a.fpr, log=lambda m: console.log(m))
    console.print("[green]Models saved.[/] Test-set results:")
    show_metrics(meta)


def show_metrics(meta=None):
    if meta is None:
        p = MODEL_DIR / "meta.json"
        if not p.exists():
            console.print("[yellow]No trained models yet. Run: python3 main.py train --source sim[/]")
            return
        meta = json.loads(p.read_text())
    src = meta["data_source"]
    console.print(Panel("Trained on: %s\nTrained at: %s   Train rows: %d   Test rows: %d" % (
        escape(src), meta["trained_at"], meta["n_train"], meta["n_test"]), title="Models",
        border_style="yellow" if "SIMULATED" in src else "green"))
    if "SIMULATED" in src:
        console.print("[yellow]These scores are on simulated traffic generated by our own code, so they are "
                      "optimistic. They show the pipeline works, not that real attacks will be caught.[/]")
    tbl = Table(box=box.SIMPLE_HEAD, title="Binary test metrics (BENIGN vs any attack)", title_justify="left")
    for c in ("Model", "Accuracy", "Precision", "Recall", "F1", "FPR", "ROC-AUC", "TP", "FP", "FN", "TN"):
        tbl.add_column(c, justify="right" if c != "Model" else "left")
    for name, key in (("Random Forest", "random_forest"), ("Isolation Forest", "isolation_forest")):
        m = meta["metrics"][key]
        cm = m["confusion_matrix"]
        tbl.add_row(name, "%.4f" % m["accuracy"], "%.4f" % m["precision"], "%.4f" % m["recall"], "%.4f" % m["f1"],
                    "%.4f" % m["false_positive_rate"], "%.3f" % (m.get("roc_auc") or 0), str(cm["tp"]), str(cm["fp"]), str(cm["fn"]), str(cm["tn"]))
    console.print(tbl)
    if meta.get("if_tradeoff"):
        tt = Table(box=box.SIMPLE_HEAD, title="Isolation Forest: threshold trade-off", title_justify="left")
        for c in ("Benign FPR budget", "Measured test FPR", "Attack recall", "Precision"):
            tt.add_column(c, justify="right")
        for r in meta["if_tradeoff"]:
            tt.add_row("%.0f%%" % (100 * r["target_fpr"]), "%.3f" % r["test_fpr"], "%.3f" % r["recall"], "%.3f" % r["precision"])
        console.print(tt)
    pc = Table(box=box.SIMPLE_HEAD, title="Random Forest per class", title_justify="left")
    for c in ("Class", "Precision", "Recall", "F1", "Test flows"):
        pc.add_column(c, justify="right" if c != "Class" else "left")
    for k, v in meta["metrics"]["random_forest_per_class"].items():
        if isinstance(v, dict):
            pc.add_row(k, "%.3f" % v["precision"], "%.3f" % v["recall"], "%.3f" % v["f1-score"], str(int(v["support"])))
    console.print(pc)
    fi = Table(box=box.SIMPLE_HEAD, title="Most important features (Random Forest)", title_justify="left")
    fi.add_column("Feature")
    fi.add_column("Importance", justify="right")
    for n, v in meta["feature_importance"][:6]:
        fi.add_row(n, "%.3f" % v)
    console.print(fi)


def cmd_evaluate(a):
    show_metrics()


def cmd_alerts(a):
    db = Database()
    rows = [dict(r) for r in db.alerts(run_id=a.run, severity=a.severity, limit=a.limit)]
    console.print(alerts_table(rows, limit=a.limit, title="Stored alerts (newest first)"))
    console.print("%d alert rows shown." % len(rows))
    db.close()


def cmd_report(a):
    from .report import export_report
    db = Database()
    try:
        res = export_report(db, a.run)
    except ValueError as e:
        console.print("[red]%s[/]" % e)
        return
    s = res["summary"]
    console.print(Panel("Alerts CSV : %s\nFlows CSV  : %s\nJSON report: %s\n\nAlert rows: %d  (events: %d)\n"
                        "By severity: %s\nBy detector: %s" % (res["alerts_csv"], res["flows_csv"], res["json"],
                                                             s["alert_rows"], s["alert_events"], s["by_severity"],
                                                             s["by_detection_source"]),
                        title="Report written", border_style="green"))
    db.close()


def cmd_runs(a):
    db = Database()
    tbl = Table(box=box.SIMPLE_HEAD, title="Monitoring runs", title_justify="left")
    for c in ("Run", "Started", "Mode", "Source", "Packets", "Flows", "Alerts", "Dropped", "Models"):
        tbl.add_column(c)
    for r in db.runs(20):
        tbl.add_row(str(r["id"]), time.strftime("%Y-%m-%d %H:%M", time.localtime(r["started"])), r["mode"], Text(str(r["source"])),
                    str(r["packets"]), str(r["flows"]), str(r["alerts"]), str(r["dropped"]), Text((r["model_source"] or "")[:28]))
    console.print(tbl)
    db.close()


def pick_interface():
    """Show the capture interfaces (numbered) and let the user choose one. Returns its name."""
    items = list_interfaces()
    if not items:
        raise RuntimeError("no capture interfaces found")
    tbl = Table(box=box.SIMPLE_HEAD, title="Capture interfaces", title_justify="left")
    for c in ("No.", "Name", "Description", "Loopback"):
        tbl.add_column(c)
    for it in items:
        tbl.add_row(str(it["index"]), Text(it["name"]), Text(it.get("description") or ""),
                    "yes" if it.get("loopback") else "")
    console.print(tbl)
    console.print("[dim]Only monitor networks you own or have permission to monitor. "
                  "The loopback interface carries only your own computer's traffic.[/]")
    default = next((i for i in items if i.get("loopback")), items[0])
    num = Prompt.ask("Interface number", default=str(default["index"]))
    match = next((i for i in items if str(i["index"]) == num.strip()), None)
    return match["name"] if match else num


def cmd_doctor(a=None):
    tbl = Table(box=box.SIMPLE_HEAD, title="System check", title_justify="left")
    tbl.add_column("Check")
    tbl.add_column("Result")
    tbl.add_column("Fix if not OK", style="dim")

    def row(name, ok, detail, fix=""):
        tbl.add_row(name, Text(("OK  " if ok else "FAIL  ") + detail, style="green" if ok else "red"), "" if ok else fix)

    row("C++ engine", ENGINE.exists(), str(ENGINE),
        "use the prebuilt bin\\nids_engine.exe or run build_windows.bat" if IS_WINDOWS else "run: make")
    try:
        import sklearn, pandas, numpy
        row("Python ML libraries", True, "scikit-learn %s, pandas %s, numpy %s" % (sklearn.__version__, pandas.__version__, numpy.__version__))
    except ImportError as e:
        row("Python ML libraries", False, str(e), "pip install -r requirements.txt")
    row("Trained models", Detector.available(), str(MODEL_DIR), "python main.py train --source sim")
    if IS_WINDOWS:
        import ctypes
        try:
            admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            admin = False
        root = os.environ.get("SystemRoot", r"C:\Windows")
        npcap = any(os.path.exists(os.path.join(root, "System32", sub, "wpcap.dll")) for sub in ("Npcap", ""))
        row("Npcap driver (LIVE capture only)", npcap, "installed" if npcap else "not installed",
            "install from https://npcap.com  (replaying .pcap/.pcapng files works without it)")
        row("Administrator rights", True, "yes" if admin else "no (only needed if Npcap was installed in admin-only mode)")
    else:
        root = hasattr(os, "geteuid") and os.geteuid() == 0
        caps = ""
        if ENGINE.exists() and shutil.which("getcap"):
            caps = subprocess.run(["getcap", str(ENGINE)], capture_output=True, text=True).stdout
        can_capture = root or "cap_net_raw" in caps
        row("Permission to capture live", can_capture, "root" if root else (caps.strip() or "no capability set"),
            "make setcap   (or run with sudo)  - replaying pcap files needs no permission")
    row("Database", True, str(DB_PATH))
    try:
        names = [i["name"] if not IS_WINDOWS else (i.get("description") or i["name"]) for i in list_interfaces()]
        row("Capture interfaces", bool(names), "; ".join(names)[:90] or "none found")
    except Exception as e:  # engine missing, Npcap missing, ...
        row("Capture interfaces", False, str(e)[:90], "needed for live capture only")
    console.print(tbl)


# ============================================================== interactive menu
MENU = [
    ("1", "Live monitor           capture from a network interface"),
    ("2", "Analyse a PCAP file    replay a saved capture"),
    ("3", "Generate demo traffic  safe simulated PCAP (nothing is sent on a network)"),
    ("4", "Train models           simulated data (works immediately)"),
    ("5", "Train models           real CIC-IDS2017 CSV folder"),
    ("6", "Show model evaluation  accuracy, precision, recall, F1, FPR, confusion matrix"),
    ("7", "Browse stored alerts"),
    ("8", "Export report          CSV + JSON"),
    ("9", "System check"),
    ("w", "Web dashboard         open it in your browser (analyses the demo first if empty)"),
    ("0", "Exit"),
]


def menu():
    ns = argparse.Namespace
    while True:
        console.clear()
        console.print(banner())
        console.print(Text("v%s  ·  terminal-based  ·  monitor only networks you own or may monitor" % __version__, style="dim"))
        body = Table.grid(padding=(0, 2))
        for key, label in MENU:
            body.add_row(Text(key, style="bold cyan"), label)
        console.print(Panel(body, title="Main menu", box=box.ROUNDED, border_style="blue"))
        choice = Prompt.ask("Choose", choices=[k for k, _ in MENU], default="9")
        try:
            if choice == "1":
                cmd_monitor(ns(iface=None, filter=None, no_ml=False, plain=False, idle=15.0))
            elif choice == "2":
                default = str(DATA_DIR / "demo.pcap")
                path = Prompt.ask("PCAP file", default=default)
                if path == default and not os.path.exists(default):
                    cmd_simulate(ns(kind="demo", out=default, seed=7, scale=1.0))
                cmd_replay(ns(file=path, no_ml=False, plain=False, idle=15.0))
            elif choice == "3":
                cmd_simulate(ns(kind="demo", out=None, seed=7, scale=1.0))
            elif choice == "4":
                cmd_train(ns(source="sim", path=None, holdout=None, max_rows=500000, scale=1.0, fpr=0.05))
            elif choice == "5":
                path = Prompt.ask("Folder containing the CIC-IDS2017 CSV files")
                cmd_train(ns(source="cicids", path=path, holdout=None, max_rows=500000, scale=1.0, fpr=0.05))
            elif choice == "6":
                show_metrics()
            elif choice == "7":
                cmd_alerts(ns(run=None, severity=None, limit=30))
            elif choice == "8":
                cmd_report(ns(run=None))
            elif choice == "9":
                cmd_doctor()
            elif choice == "w":
                cmd_web(ns(host="127.0.0.1", port=8000, token=None, demo=True, replay=None, no_ml=False, open=True))
            elif choice == "0":
                return
        except EngineNotBuilt as e:
            console.print("[red]%s[/]" % e)
        except (SystemExit, Exception) as e:  # keep the menu alive after an error
            console.print("[red]Error: %s[/]" % e)
        Prompt.ask("\n[dim]Press Enter to return to the menu[/]", default="")


# ============================================================== entry point
def main(argv=None):
    p = argparse.ArgumentParser(prog="main.py", description="AI-NIDS: AI-powered Network Intrusion Detection System")
    sub = p.add_subparsers(dest="cmd")

    m = sub.add_parser("monitor", help="live capture from a network interface")
    m.add_argument("-i", "--iface")
    m.add_argument("-f", "--filter", help='BPF capture filter, e.g. "tcp or udp"')
    m.add_argument("--idle", type=float, default=15.0, help="flow idle timeout in seconds")
    m.add_argument("--no-ml", action="store_true")
    m.add_argument("--plain", action="store_true", help="print lines instead of the live dashboard")
    m.add_argument("--web", action="store_true", help="also serve the web dashboard (http://127.0.0.1:8000)")
    m.add_argument("--web-port", type=int, default=8000)
    m.set_defaults(fn=cmd_monitor)

    r = sub.add_parser("replay", help="analyse a saved .pcap file")
    r.add_argument("file")
    r.add_argument("--idle", type=float, default=15.0)
    r.add_argument("--no-ml", action="store_true")
    r.add_argument("--plain", action="store_true")
    r.add_argument("--web", action="store_true", help="after the replay, keep serving the web dashboard")
    r.add_argument("--web-port", type=int, default=8000)
    r.set_defaults(fn=cmd_replay)

    w = sub.add_parser("web", help="serve the read-only web dashboard (http://127.0.0.1:8000)")
    w.add_argument("--host", default="127.0.0.1", help="default 127.0.0.1 = this computer only")
    w.add_argument("--port", type=int, default=8000)
    w.add_argument("--token", help="require this access token (use 'auto' to generate one); needed when --host is not local")
    w.add_argument("--demo", action="store_true", help="if the database is empty, analyse the demo capture first")
    w.add_argument("--replay", metavar="FILE", help="analyse this capture file first")
    w.add_argument("--no-ml", action="store_true")
    w.add_argument("--open", action="store_true", help="open the dashboard in your browser")
    w.set_defaults(fn=cmd_web)

    we = sub.add_parser("web-export", help="write a static copy of the dashboard (for GitHub Pages)")
    we.add_argument("--out", default=str(DATA_DIR.parent / "docs" / "demo"))
    we.add_argument("--run", type=int, help="run id (default: latest)")
    we.add_argument("--allow-live-data", action="store_true", help="allow exporting a LIVE capture (real addresses!)")
    we.set_defaults(fn=cmd_web_export)

    s = sub.add_parser("simulate", help="write a SIMULATED traffic pcap (safe, nothing is sent)")
    s.add_argument("--kind", choices=["demo", "training"], default="demo")
    s.add_argument("--out")
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--scale", type=float, default=1.0)
    s.set_defaults(fn=cmd_simulate)

    t = sub.add_parser("train", help="train Random Forest + Isolation Forest")
    t.add_argument("--source", choices=["sim", "cicids"], default="sim")
    t.add_argument("--path", help="folder with CIC-IDS2017 CSV files (for --source cicids)")
    t.add_argument("--holdout", help="hold out files whose name contains this text as the test set, e.g. Friday")
    t.add_argument("--max-rows", type=int, default=500000)
    t.add_argument("--scale", type=float, default=1.0, help="size of the simulated dataset")
    t.add_argument("--fpr", type=float, default=0.05, help="Isolation Forest target false-positive rate on benign flows")
    t.set_defaults(fn=cmd_train)

    sub.add_parser("evaluate", help="show saved model metrics").set_defaults(fn=cmd_evaluate)

    al = sub.add_parser("alerts", help="browse stored alerts")
    al.add_argument("--run", type=int)
    al.add_argument("--severity", choices=["low", "medium", "high"])
    al.add_argument("--limit", type=int, default=30)
    al.set_defaults(fn=cmd_alerts)

    rp = sub.add_parser("report", help="export CSV + JSON report")
    rp.add_argument("--run", type=int, help="run id (default: latest)")
    rp.set_defaults(fn=cmd_report)

    sub.add_parser("runs", help="list monitoring runs").set_defaults(fn=cmd_runs)
    sub.add_parser("doctor", help="system check").set_defaults(fn=cmd_doctor)

    args = p.parse_args(argv)
    try:
        if not args.cmd:
            menu()
        else:
            args.fn(args)
    except EngineNotBuilt as e:
        console.print("[red]%s[/]" % e)
        sys.exit(1)
    except KeyboardInterrupt:
        console.print("\nStopped.")
