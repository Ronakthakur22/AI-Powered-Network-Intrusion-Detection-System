"""Terminal user interface (Rich). No web server, no browser: it runs in any terminal."""
import time

from rich import box
from rich.console import Console, Group
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

console = Console()

SEV_STYLE = {"high": "bold red", "medium": "yellow", "low": "cyan"}
SRC_LABEL = {"signature": "signature", "behavior": "behaviour", "ml_rf": "ML forest", "ml_iforest": "ML anomaly"}
VERDICT_STYLE = {"attack": "bold red", "anomaly": "yellow", "normal": "green"}


def human_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return "%d %s" % (n, unit) if unit == "B" else "%.1f %s" % (n, unit)
        n /= 1024


def fmt_time(ts):
    return time.strftime("%H:%M:%S", time.localtime(ts))


def banner():
    t = Text()
    t.append("AI-NIDS", style="bold white")
    t.append("  AI-powered Network Intrusion Detection System", style="dim")
    return Panel(t, box=box.ROUNDED, border_style="blue", padding=(0, 2))


def model_line(det):
    if det is None:
        return Text("ML models: not loaded (signature + behaviour rules only)", style="yellow")
    src = det.data_source
    style = "yellow" if "simulat" in src.lower() else "green"
    return Text("ML models trained on: %s" % src, style=style)


def _bar(value, total, width=12):
    filled = int(width * value / total) if total else 0
    return "█" * filled + "░" * (width - filled)


def alerts_table(alerts, limit=12, title=None):
    tbl = Table(box=box.SIMPLE_HEAD, expand=True, show_edge=False, title=title, title_justify="left")
    for col, kw in [("Time", {"width": 8}), ("Level", {"width": 6}), ("Detected by", {"width": 10}),
                    ("Rule", {"no_wrap": True, "overflow": "ellipsis", "max_width": 22}),
                    ("From → To", {"no_wrap": True, "overflow": "ellipsis"}), ("×", {"justify": "right", "width": 4}),
                    ("Detail", {"overflow": "ellipsis", "no_wrap": True, "ratio": 1})]:
        tbl.add_column(col, **kw)
    rows = sorted(alerts, key=lambda a: a["last_ts"], reverse=True)[:limit]
    if not rows:
        tbl.add_row("", "", "", Text("No alerts yet. Watching…", style="dim"), "", "", "")
    for a in rows:
        # SECURITY: every field below can contain attacker-controlled text (it comes from packets).
        # Text() shows it literally; a plain string would be parsed as Rich markup like [bold red].
        tbl.add_row(fmt_time(a["last_ts"]), Text(str(a["severity"]), style=SEV_STYLE.get(a["severity"], "")),
                    Text(SRC_LABEL.get(a["source"], str(a["source"]))), Text(str(a["rule_id"])),
                    Text("%s → %s:%s" % (a["src_ip"], a["dst_ip"], a["dst_port"])), Text(str(a["count"])),
                    Text(str(a["detail"])))
    return tbl


def render_dashboard(pipe, det, title, replay=False):
    s = pipe.stats or {}
    layout = Layout()
    layout.split_column(Layout(name="head", size=4), Layout(name="top", size=11), Layout(name="alerts"),
                        Layout(name="foot", size=1))

    state = "REPLAY" if replay else "LIVE"
    head = Text()
    head.append(" %s " % state, style="bold white on green" if not replay else "bold white on blue")
    head.append("  " + title, style="bold")
    head.append("   " + time.strftime("%H:%M:%S"), style="dim")
    layout["head"].update(Panel(Group(head, model_line(det)), box=box.ROUNDED, border_style="blue", padding=(0, 1)))

    # --- traffic counters
    st = Table.grid(padding=(0, 2))
    st.add_column(style="dim")
    st.add_column(justify="right")
    dropped = s.get("dropped", 0)
    st.add_row("Packets", "{:,}".format(s.get("packets", 0)))
    st.add_row("Data", human_bytes(s.get("bytes", 0)))
    st.add_row("Packets/s", "%.0f" % s.get("pps", 0))
    st.add_row("Active flows", "{:,}".format(s.get("active_flows", 0)))
    st.add_row("Finished flows", "{:,}".format(s.get("flows_done", 0)))
    st.add_row("Dropped", Text("{:,}".format(dropped), style="bold red" if dropped else "green"))
    st.add_row("Queue", "{:,}".format(s.get("queue", 0)))

    # --- protocol mix
    total = max(1, s.get("tcp", 0) + s.get("udp", 0) + s.get("icmp", 0) + s.get("other", 0) + s.get("non_ip", 0))
    pm = Table.grid(padding=(0, 1))
    for name, key in [("TCP", "tcp"), ("UDP", "udp"), ("ICMP", "icmp"), ("Other IP", "other"), ("Non-IP", "non_ip")]:
        v = s.get(key, 0)
        pm.add_row(Text(name, style="dim"), Text(_bar(v, total), style="blue"), "%5.1f%%" % (100.0 * v / total))

    # --- alert counters
    ac = Table.grid(padding=(0, 2))
    ac.add_column(style="dim")
    ac.add_column(justify="right")
    for sev in ("high", "medium", "low"):
        ac.add_row(sev, Text(str(pipe.sev_counts.get(sev, 0)), style=SEV_STYLE[sev]))
    ac.add_row("", "")
    if det is not None:
        for v in ("attack", "anomaly", "normal"):
            ac.add_row("flows " + v, Text("{:,}".format(pipe.verdicts.get(v, 0)), style=VERDICT_STYLE[v]))

    # --- top talkers
    tt = Table.grid(padding=(0, 2))
    tt.add_column(style="dim")
    tt.add_column(justify="right")
    for t in s.get("top_talkers", []):
        tt.add_row(t["ip"], "{:,}".format(t["packets"]))
    if not s.get("top_talkers"):
        tt.add_row("waiting for packets…", "")

    top = Layout()
    top.split_row(Layout(Panel(st, title="Traffic", box=box.ROUNDED, border_style="dim")),
                  Layout(Panel(pm, title="Protocols", box=box.ROUNDED, border_style="dim")),
                  Layout(Panel(tt, title="Top senders", box=box.ROUNDED, border_style="dim")),
                  Layout(Panel(ac, title="Alerts", box=box.ROUNDED, border_style="dim")))
    layout["top"].update(top)

    layout["alerts"].update(Panel(alerts_table(pipe.recent_alerts, limit=max(4, console.size.height - 20)),
                                  title="Latest alerts (merged: × = how many times)", box=box.ROUNDED,
                                  border_style="red" if pipe.sev_counts.get("high") else "dim"))
    layout["foot"].update(Text(" Ctrl+C: stop and save results", style="dim"))
    return layout


def summary_panel(pipe, db_path):
    d = pipe.done or {}
    tbl = Table.grid(padding=(0, 2))
    tbl.add_column(style="dim")
    tbl.add_column()
    tbl.add_row("Source", Text(str(pipe.source)))
    tbl.add_row("Packets analysed", "{:,}".format(d.get("packets", pipe.stats.get("packets", 0))))
    tbl.add_row("Flows finished", "{:,}".format(d.get("flows", pipe.flows_seen)))
    tbl.add_row("Alerts (merged rows)", "%d  (high %d, medium %d, low %d)" % (
        pipe.alert_rows, pipe.sev_counts["high"], pipe.sev_counts["medium"], pipe.sev_counts["low"]))
    tbl.add_row("Packets dropped", "ring buffer %s, kernel %s" % (d.get("ring_dropped", 0), d.get("kernel_dropped", 0)))
    tbl.add_row("Saved to", "%s  (run #%d)" % (db_path, pipe.run_id))
    tbl.add_row("Next", "python3 main.py report   ·   python3 main.py alerts")
    return Panel(tbl, title="Run summary", box=box.ROUNDED, border_style="green")
