"""SQLite storage. Three tables:
     runs    one row per monitoring session (live capture or pcap replay)
     alerts  every alert (signature, behaviour, ML), repeated alerts are merged into one row with a count
     flows   every finished flow with its features and the model verdict
"""
import json
import sqlite3
import time

from .config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started REAL, ended REAL, source TEXT, mode TEXT, model_source TEXT,
    packets INTEGER DEFAULT 0, flows INTEGER DEFAULT 0, alerts INTEGER DEFAULT 0, dropped INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER, ts REAL, last_ts REAL, count INTEGER DEFAULT 1,
    source TEXT, rule_id TEXT, name TEXT, severity TEXT,
    src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, proto TEXT,
    detail TEXT, score REAL,
    FOREIGN KEY(run_id) REFERENCES runs(id)
);
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER, start_ts REAL, end_ts REAL,
    src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, proto TEXT, end_reason TEXT,
    features TEXT, rf_label TEXT, rf_attack_prob REAL, if_score REAL, if_anomaly INTEGER, verdict TEXT,
    FOREIGN KEY(run_id) REFERENCES runs(id)
);
CREATE TABLE IF NOT EXISTS live_stats (
    run_id INTEGER PRIMARY KEY, updated REAL, stats TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_run ON alerts(run_id);
CREATE INDEX IF NOT EXISTS idx_flows_run ON flows(run_id);
"""


class Database:
    def __init__(self, path=DB_PATH):
        self.path = path
        self.con = sqlite3.connect(str(path))
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA busy_timeout=5000")
        try:
            self.con.execute("PRAGMA journal_mode=WAL")  # the web dashboard can read while a monitor writes
        except sqlite3.DatabaseError:
            pass
        self.con.executescript(SCHEMA)

    def start_run(self, source, mode, model_source):
        cur = self.con.execute("INSERT INTO runs(started, source, mode, model_source) VALUES (?,?,?,?)",
                               (time.time(), source, mode, model_source))
        self.con.commit()
        return cur.lastrowid

    def finish_run(self, run_id, packets, flows, alerts, dropped):
        self.con.execute("UPDATE runs SET ended=?, packets=?, flows=?, alerts=?, dropped=? WHERE id=?",
                         (time.time(), packets, flows, alerts, dropped, run_id))
        self.con.commit()

    def save_live_stats(self, run_id, stats):
        """Latest engine counters for a run, read by the web dashboard."""
        self.con.execute("INSERT OR REPLACE INTO live_stats(run_id, updated, stats) VALUES (?,?,?)",
                         (run_id, time.time(), json.dumps(stats)))
        self.con.commit()

    def insert_alert(self, run_id, a):
        cur = self.con.execute(
            "INSERT INTO alerts(run_id, ts, last_ts, count, source, rule_id, name, severity, src_ip, src_port,"
            " dst_ip, dst_port, proto, detail, score) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (run_id, a["ts"], a["ts"], 1, a["source"], a["rule_id"], a["name"], a["severity"], a["src_ip"],
             a["src_port"], a["dst_ip"], a["dst_port"], a["proto"], a["detail"], a.get("score")))
        self.con.commit()
        return cur.lastrowid

    def bump_alert(self, alert_id, last_ts, count):
        self.con.execute("UPDATE alerts SET last_ts=?, count=? WHERE id=?", (last_ts, count, alert_id))
        self.con.commit()

    def insert_flows(self, run_id, rows):
        self.con.executemany(
            "INSERT INTO flows(run_id, start_ts, end_ts, src_ip, src_port, dst_ip, dst_port, proto, end_reason,"
            " features, rf_label, rf_attack_prob, if_score, if_anomaly, verdict) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(run_id, f["start"], f["end"], f["src_ip"], f["src_port"], f["dst_ip"], f["dst_port"], f["proto"],
              f["end_reason"], json.dumps(f["features"]), v and v["rf_label"], v and v["rf_attack_prob"],
              v and v["if_score"], v and int(v["if_anomaly"]), v["verdict"] if v else "not_scored")
             for f, v in rows])
        self.con.commit()

    # ---- queries ----
    def latest_run_id(self):
        row = self.con.execute("SELECT MAX(id) AS m FROM runs").fetchone()
        return row["m"]

    def runs(self, limit=20):
        return self.con.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def alerts(self, run_id=None, severity=None, limit=200):
        q, args = "SELECT * FROM alerts WHERE 1=1", []
        if run_id:
            q += " AND run_id=?"
            args.append(run_id)
        if severity:
            q += " AND severity=?"
            args.append(severity)
        q += " ORDER BY last_ts DESC, id DESC LIMIT ?"
        args.append(limit)
        return self.con.execute(q, args).fetchall()

    def flows(self, run_id, limit=1_000_000):
        return self.con.execute("SELECT * FROM flows WHERE run_id=? ORDER BY start_ts LIMIT ?",
                                (run_id, limit)).fetchall()

    def close(self):
        self.con.close()
