"""Export a security report (CSV + JSON) for one monitoring run."""
import csv
import json
import time
from collections import Counter

from .config import MODEL_DIR, REPORT_DIR
from .db import Database

ALERT_COLS = ["id", "run_id", "ts", "last_ts", "count", "source", "rule_id", "name", "severity",
              "src_ip", "src_port", "dst_ip", "dst_port", "proto", "detail", "score"]
FLOW_COLS = ["id", "run_id", "start_ts", "end_ts", "src_ip", "src_port", "dst_ip", "dst_port", "proto",
             "end_reason", "rf_label", "rf_attack_prob", "if_score", "if_anomaly", "verdict"]


def _iso(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else None


def export_report(db: Database, run_id=None, out_dir=REPORT_DIR):
    run_id = run_id or db.latest_run_id()
    if not run_id:
        raise ValueError("no monitoring runs in the database yet")
    run = next((r for r in db.runs(1000) if r["id"] == run_id), None)
    if run is None:
        raise ValueError("run #%s not found" % run_id)
    alerts = [dict(a) for a in db.alerts(run_id=run_id, limit=1_000_000)]
    flows = [dict(f) for f in db.flows(run_id)]
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out_dir.mkdir(parents=True, exist_ok=True)

    alerts_csv = out_dir / ("alerts_run%d_%s.csv" % (run_id, stamp))
    with open(alerts_csv, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=ALERT_COLS, extrasaction="ignore")
        w.writeheader()
        for a in alerts:
            a = {**a, "ts": _iso(a["ts"]), "last_ts": _iso(a["last_ts"])}
            w.writerow(a)
    flows_csv = out_dir / ("flows_run%d_%s.csv" % (run_id, stamp))
    with open(flows_csv, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FLOW_COLS, extrasaction="ignore")
        w.writeheader()
        for f in flows:
            w.writerow({**f, "start_ts": _iso(f["start_ts"]), "end_ts": _iso(f["end_ts"])})

    by_sev = Counter(a["severity"] for a in alerts)
    by_src = Counter(a["source"] for a in alerts)
    by_rule = Counter({})
    for a in alerts:
        by_rule[a["rule_id"]] += a["count"]
    attackers = Counter()
    for a in alerts:
        attackers[a["src_ip"]] += a["count"]
    meta_path = MODEL_DIR / "meta.json"
    model_info = json.loads(meta_path.read_text()) if meta_path.exists() else None
    report = {
        "generated_at": _iso(time.time()),
        "run": {"id": run_id, "source": run["source"], "mode": run["mode"], "started": _iso(run["started"]),
                "ended": _iso(run["ended"]), "packets": run["packets"], "flows": run["flows"],
                "dropped_packets": run["dropped"]},
        "summary": {"alert_rows": len(alerts), "alert_events": sum(a["count"] for a in alerts),
                    "by_severity": dict(by_sev), "by_detection_source": dict(by_src),
                    "top_rules": by_rule.most_common(10), "top_alerting_sources": attackers.most_common(10),
                    "flow_verdicts": dict(Counter(f["verdict"] for f in flows))},
        "models": ({"trained_on": model_info["data_source"], "trained_at": model_info["trained_at"],
                    "test_metrics": model_info["metrics"]["random_forest"]} if model_info else None),
        "limitations": [
            "Signature rules miss unknown attacks and can fire on harmless traffic (false positives).",
            "Encrypted traffic (HTTPS, SSH) hides payloads from signature rules; only flow behaviour is visible.",
            "ML metrics come from the dataset it was trained on; real-network accuracy can be lower.",
            "An alert is a lead for a human to investigate, not proof of an attack.",
        ],
        "alerts": [{**a, "ts": _iso(a["ts"]), "last_ts": _iso(a["last_ts"])} for a in alerts],
    }
    json_path = out_dir / ("report_run%d_%s.json" % (run_id, stamp))
    json_path.write_text(json.dumps(report, indent=1))
    return {"alerts_csv": alerts_csv, "flows_csv": flows_csv, "json": json_path, "summary": report["summary"]}
