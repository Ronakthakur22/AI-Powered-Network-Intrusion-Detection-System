"""Read-only queries for the web dashboard. Every function takes an open sqlite3 connection and
returns plain dicts/lists (JSON-ready). Used by the live server AND by the static GitHub-Pages export,
so both show exactly the same data."""
import json
import math
import time

from .config import MODEL_DIR

LIVE_SECONDS = 15  # a run counts as "live" if its counters were updated this recently


def _rows(cur):
    return [dict(r) for r in cur.fetchall()]


def runs(con, limit=50):
    out = _rows(con.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)))
    now = time.time()
    for r in out:
        upd = con.execute("SELECT updated FROM live_stats WHERE run_id=?", (r["id"],)).fetchone()
        r["live"] = bool(r["ended"] is None and upd and now - upd["updated"] < LIVE_SECONDS)
    return out


def resolve_run(con, run_id=None):
    if run_id is not None:
        row = con.execute("SELECT id FROM runs WHERE id=?", (run_id,)).fetchone()
        return row["id"] if row else None
    row = con.execute("SELECT MAX(id) AS m FROM runs").fetchone()
    return row["m"]


def _run_row(con, run_id):
    return next((r for r in runs(con, 1000) if r["id"] == run_id), None)


def model_info():
    p = MODEL_DIR / "meta.json"
    if not p.exists():
        return None
    m = json.loads(p.read_text())
    return {
        "data_source": m["data_source"], "simulated": "SIMULATED" in m["data_source"].upper(),
        "trained_at": m["trained_at"], "n_train": m["n_train"], "n_test": m["n_test"],
        "random_forest": m["metrics"]["random_forest"], "isolation_forest": m["metrics"]["isolation_forest"],
        "if_tradeoff": m.get("if_tradeoff", []), "feature_importance": m["feature_importance"][:6],
        "test_label_counts": m["test_label_counts"],
    }


def summary(con, run_id):
    run = _run_row(con, run_id)
    if run is None:
        return None
    live_row = con.execute("SELECT updated, stats FROM live_stats WHERE run_id=?", (run_id,)).fetchone()
    stats = json.loads(live_row["stats"]) if live_row else {}

    def group(sql, *args):
        return {r[0]: r[1] for r in con.execute(sql, args).fetchall()}

    by_sev = group("SELECT severity, COUNT(*) FROM alerts WHERE run_id=? GROUP BY severity", run_id)
    events = con.execute("SELECT COALESCE(SUM(count),0) FROM alerts WHERE run_id=?", (run_id,)).fetchone()[0]
    protocols = {k: stats.get(k, 0) for k in ("tcp", "udp", "icmp", "other", "non_ip")} if stats else \
        {k.lower(): v for k, v in group("SELECT proto, COUNT(*) FROM flows WHERE run_id=? GROUP BY proto", run_id).items()}
    return {
        "run": run,
        "live": run["live"],
        "totals": {"packets": stats.get("packets", run["packets"]), "bytes": stats.get("bytes", 0),
                   "flows": con.execute("SELECT COUNT(*) FROM flows WHERE run_id=?", (run_id,)).fetchone()[0],
                   "alert_rows": sum(by_sev.values()), "alert_events": events,
                   "dropped": stats.get("dropped", run["dropped"]), "pps": stats.get("pps", 0),
                   "active_flows": stats.get("active_flows", 0)},
        "by_severity": {k: by_sev.get(k, 0) for k in ("high", "medium", "low")},
        "by_source": group("SELECT source, COUNT(*) FROM alerts WHERE run_id=? GROUP BY source", run_id),
        "top_rules": [list(r) for r in con.execute(
            "SELECT rule_id, SUM(count) c FROM alerts WHERE run_id=? GROUP BY rule_id ORDER BY c DESC LIMIT 8", (run_id,))],
        "top_sources": [list(r) for r in con.execute(
            "SELECT src_ip, SUM(count) c FROM alerts WHERE run_id=? GROUP BY src_ip ORDER BY c DESC LIMIT 8", (run_id,))],
        "verdicts": group("SELECT verdict, COUNT(*) FROM flows WHERE run_id=? GROUP BY verdict", run_id),
        "protocols": protocols,
        "top_talkers": stats.get("top_talkers", []),
        "model": model_info(),
    }


def alerts(con, run_id, limit=200):
    return _rows(con.execute(
        "SELECT id, ts, last_ts, count, source, rule_id, name, severity, src_ip, src_port, dst_ip, dst_port, proto,"
        " detail, score FROM alerts WHERE run_id=? ORDER BY id DESC LIMIT ?", (run_id, limit)))


def flows(con, run_id, verdict=None, limit=200):
    """Flows for the table. Without a verdict filter we show a SAMPLE: the strongest few of each kind
    (verdict + ML label), attacks first, so one noisy attacker cannot fill the whole list."""
    per_group = 8 if verdict is None else limit
    q = ("SELECT id, start_ts, end_ts, src_ip, src_port, dst_ip, dst_port, proto, end_reason, features, rf_label,"
         " rf_attack_prob, if_anomaly, verdict FROM ("
         " SELECT *, ROW_NUMBER() OVER (PARTITION BY verdict, COALESCE(rf_label, '')"
         "   ORDER BY COALESCE(rf_attack_prob, 0) DESC, id DESC) AS rn FROM flows WHERE run_id=?")
    args = [run_id]
    if verdict:
        q += " AND verdict=?"
        args.append(verdict)
    q += (") WHERE rn <= ? ORDER BY (verdict='attack') DESC, (verdict='anomaly') DESC, rn, id DESC LIMIT ?")
    args += [per_group, limit]
    out = []
    for r in con.execute(q, args):
        d = dict(r)
        f = json.loads(d.pop("features") or "{}")
        d["fwd_packets"] = int(f.get("Total Fwd Packets", 0))
        d["bwd_packets"] = int(f.get("Total Backward Packets", 0))
        d["bytes"] = int(f.get("Total Length of Fwd Packets", 0) + f.get("Total Length of Bwd Packets", 0))
        d["duration_ms"] = round(f.get("Flow Duration", 0) / 1000.0, 3)
        out.append(d)
    return out


def timeline(con, run_id, buckets=48):
    """Flows and alerts per slice of CAPTURE time (works for replays and live runs alike)."""
    lo = hi = None
    for sql in ("SELECT MIN(start_ts), MAX(end_ts) FROM flows WHERE run_id=?",
                "SELECT MIN(ts), MAX(last_ts) FROM alerts WHERE run_id=?"):
        a, b = con.execute(sql, (run_id,)).fetchone()
        if a is not None:
            lo = a if lo is None else min(lo, a)
            hi = b if hi is None else max(hi, b)
    if lo is None:
        return {"start": None, "end": None, "bucket_seconds": 1, "buckets": []}
    span = max(hi - lo, 1e-6)
    size = max(1.0, math.ceil(span / buckets))
    n = int(span // size) + 1
    out = [{"t": lo + i * size, "flows": 0, "high": 0, "medium": 0, "low": 0} for i in range(n)]
    for b, c in con.execute("SELECT CAST((start_ts-?)/? AS INTEGER), COUNT(*) FROM flows WHERE run_id=? GROUP BY 1",
                            (lo, size, run_id)):
        out[min(max(b, 0), n - 1)]["flows"] += c
    for b, sev, c in con.execute("SELECT CAST((ts-?)/? AS INTEGER), severity, COUNT(*) FROM alerts WHERE run_id=? "
                                 "GROUP BY 1, 2", (lo, size, run_id)):
        if sev in ("high", "medium", "low"):
            out[min(max(b, 0), n - 1)][sev] += c
    return {"start": lo, "end": hi, "bucket_seconds": size, "buckets": out}
