"""Glue between the C++ engine, the ML models, SQLite and the screen."""
import time
from collections import Counter, deque

MERGE_WINDOW = 30.0  # identical alerts within 30 s become one row with a counter
BATCH = 64


class Pipeline:
    def __init__(self, db, detector, source, mode, on_alert=None):
        self.db = db
        self.det = detector
        self.source = source
        self.mode = mode
        self.on_alert = on_alert
        self.run_id = db.start_run(source, mode, detector.data_source if detector else "none")
        self.started = time.time()

        self.stats = {}                       # latest "stats" event from the engine
        self.done = None                      # final "done" event
        self.error = None
        self.recent_alerts = deque(maxlen=200)
        self.sev_counts = Counter()
        self.source_counts = Counter()
        self.verdicts = Counter()
        self.flows_seen = 0
        self.alert_rows = 0
        self._pending = []
        self._last_flush = time.time()
        self._merge = {}                      # (source, rule, src, dst) -> alert dict

    # ------------------------------------------------------------------ events
    def handle(self, ev):
        t = ev.get("type")
        if t == "stats":
            self.stats = ev
            self.db.save_live_stats(self.run_id, ev)
        elif t == "alert":
            self._add_alert(ev)
        elif t == "flow":
            self.flows_seen += 1
            self._pending.append(ev)
            if len(self._pending) >= BATCH or time.time() - self._last_flush > 1.0:
                self.flush_flows()
        elif t == "done":
            self.done = ev
        elif t == "error":
            self.error = ev.get("message", "unknown engine error")

    def _add_alert(self, a):
        key = (a["source"], a["rule_id"], a["src_ip"], a["dst_ip"])
        old = self._merge.get(key)
        if old and a["ts"] - old["last_ts"] <= MERGE_WINDOW:  # same alert again: just count it
            old["count"] += 1
            old["last_ts"] = a["ts"]
            self.db.bump_alert(old["id"], old["last_ts"], old["count"])
            return
        a = dict(a)
        a["id"] = self.db.insert_alert(self.run_id, a)
        a["count"], a["last_ts"] = 1, a["ts"]
        self._merge[key] = a
        self.recent_alerts.append(a)
        self.sev_counts[a["severity"]] += 1
        self.source_counts[a["source"]] += 1
        self.alert_rows += 1
        if self.on_alert:
            self.on_alert(a)

    def flush_flows(self):
        if not self._pending:
            return
        batch, self._pending, self._last_flush = self._pending, [], time.time()
        verdicts = self.det.predict_batch([f["features"] for f in batch]) if self.det else [None] * len(batch)
        for f, v in zip(batch, verdicts):
            if v:
                self.verdicts[v["verdict"]] += 1
                self._ml_alert(f, v)
        self.db.insert_flows(self.run_id, list(zip(batch, verdicts)))

    def _ml_alert(self, f, v):
        if v["verdict"] == "normal":
            return
        base = {"ts": f["end"], "src_ip": f["src_ip"], "src_port": f["src_port"], "dst_ip": f["dst_ip"],
                "dst_port": f["dst_port"], "proto": f["proto"]}
        if v["verdict"] == "attack":
            p = v["rf_attack_prob"]
            self._add_alert({**base, "source": "ml_rf", "rule_id": "ML-RF-" + v["rf_label"].upper().replace(" ", "-"),
                             "name": "Random Forest: flow classified as %s" % v["rf_label"],
                             "severity": "high" if p >= 0.95 else "medium",
                             "detail": "attack probability %.2f; isolation score %.3f%s" % (
                                 p, v["if_score"], " (also anomalous)" if v["if_anomaly"] else ""),
                             "score": p})
        else:
            self._add_alert({**base, "source": "ml_iforest", "rule_id": "ML-IF-ANOMALY",
                             "name": "Isolation Forest: unusual flow (no known attack type)",
                             "severity": "low", "detail": "isolation score %.3f (below benign threshold)" % v["if_score"],
                             "score": v["if_score"]})

    def finish(self):
        self.flush_flows()
        s, d = self.stats, self.done or {}
        self.db.finish_run(self.run_id, d.get("packets", s.get("packets", 0)), d.get("flows", self.flows_seen),
                           self.alert_rows, d.get("ring_dropped", s.get("dropped", 0)) + d.get("kernel_dropped", 0))
