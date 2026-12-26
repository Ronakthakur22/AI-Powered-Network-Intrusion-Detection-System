"""Export a read-only STATIC copy of the dashboard (plain HTML/JS/CSS + JSON files).

Use it to publish a demo on GitHub Pages: static files need no server, so nothing can be attacked and no
live data is exposed. ONLY export runs that contain simulated or non-sensitive data: the JSON contains IP
addresses and short payload excerpts from the run.
"""
import json
import shutil
import sqlite3
from pathlib import Path

from . import webdata
from .config import DB_PATH
from .db import Database
from .web import STATIC_DIR


def export_static(out_dir, run_id=None, db_path=DB_PATH, allow_live_data=False):
    Database(db_path).close()
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    try:
        run_id = webdata.resolve_run(con, run_id)
        if run_id is None:
            raise ValueError("no monitoring runs in the database: run 'python main.py web --demo' first")
        summary = webdata.summary(con, run_id)
        if summary["run"]["mode"] == "live" and not allow_live_data:
            raise ValueError("run #%d is a LIVE capture of a real network. Publishing it would expose real IP addresses "
                             "and payload excerpts. Export a replay of simulated data instead, or pass "
                             "--allow-live-data if you are sure." % run_id)
        summary["live"] = False
        summary["run"]["live"] = False
        summary["top_talkers"] = summary["top_talkers"]
        out = Path(out_dir)
        (out / "data").mkdir(parents=True, exist_ok=True)
        for name in ("app.js", "style.css", "favicon.svg"):
            shutil.copyfile(STATIC_DIR / name, out / name)
        html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        if '<body data-mode="live">' not in html:
            raise RuntimeError("index.html no longer has the expected data-mode marker")
        (out / "index.html").write_text(html.replace('<body data-mode="live">', '<body data-mode="static">'), encoding="utf-8")
        run_row = dict(summary["run"])
        files = {
            "summary": summary,
            "alerts": webdata.alerts(con, run_id, 500),
            "flows": webdata.flows(con, run_id, None, 40),
            "timeline": webdata.timeline(con, run_id),
            "runs": [run_row],
        }
        for name, obj in files.items():
            (out / "data" / (name + ".json")).write_text(json.dumps(obj, ensure_ascii=True), encoding="utf-8")
        (out / ".nojekyll").write_text("")  # tell GitHub Pages to serve the files as they are
        return {"out": out, "run_id": run_id, "alerts": len(files["alerts"]), "flows": len(files["flows"])}
    finally:
        con.close()
