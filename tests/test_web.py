"""Tests for the web dashboard (server, API, static export, front-end safety rules).
Run:  python3 -m unittest discover -s tests -v
"""
import http.client
import json
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ainids import web, webdata  # noqa: E402
from ainids.config import ENGINE  # noqa: E402
from ainids.db import Database  # noqa: E402
from ainids.engine import EngineProcess  # noqa: E402
from ainids.pipeline import Pipeline  # noqa: E402
from ainids.webexport import export_static  # noqa: E402

HOSTILE = '<img src=x onerror=alert(1)>"><script>alert(document.cookie)</script> & \'quote\' [bold red]x[/]'


def populate(db_path):
    """A REAL replay of the demo capture, plus one alert whose text is deliberately hostile."""
    db = Database(db_path)
    pipe = Pipeline(db, None, "demo.pcap", "replay")
    eng = EngineProcess(pcap=ROOT / "data" / "demo.pcap").start()
    for ev in eng.events():
        pipe.handle(ev)
    eng.wait()
    pipe.finish()
    pipe._add_alert({"type": "alert", "source": "signature", "ts": 1700000999.0, "rule_id": "SIG-TEST-HOSTILE", "name": HOSTILE,
                     "severity": "high", "src_ip": "6.6.6.6", "src_port": 1, "dst_ip": "7.7.7.7", "dst_port": 80,
                     "proto": "TCP", "detail": HOSTILE})
    db.close()


def get(server, path, headers=None, method="GET", host=None):
    c = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
    c.putrequest(method, path, skip_host=host is not None)
    if host is not None:
        c.putheader("Host", host)
    for k, v in (headers or {}).items():
        c.putheader(k, v)
    c.endheaders()
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, dict(r.getheaders()), body


@unittest.skipUnless(ENGINE.exists(), "build the engine first: make")
class TestDashboardServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = Path(cls.tmp.name) / "t.db"
        populate(cls.db)
        cls.server = web.make_server("127.0.0.1", 0, None, cls.db)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def api(self, path):
        status, headers, body = get(self.server, path)
        return status, headers, json.loads(body)

    def test_pages_and_security_headers(self):
        for path, ctype in (("/", "text/html"), ("/app.js", "application/javascript"), ("/style.css", "text/css")):
            status, h, body = get(self.server, path)
            self.assertEqual(status, 200, path)
            self.assertTrue(h["Content-Type"].startswith(ctype))
            self.assertIn("script-src 'self'", h["Content-Security-Policy"])
            self.assertNotIn("unsafe-inline", h["Content-Security-Policy"])
            self.assertEqual(h["X-Content-Type-Options"], "nosniff")
            self.assertEqual(h["X-Frame-Options"], "DENY")
        status, h, _ = get(self.server, "/api/health")
        self.assertEqual(h["Cache-Control"], "no-store")

    def test_summary_matches_the_real_replay(self):
        status, _, s = self.api("/api/summary")
        self.assertEqual(status, 200)
        self.assertEqual(s["totals"]["packets"], 2431)
        self.assertEqual(s["totals"]["flows"], 841)
        self.assertFalse(s["live"])
        self.assertEqual(set(s["by_severity"]), {"high", "medium", "low"})
        self.assertGreater(s["totals"]["alert_rows"], 5)
        self.assertEqual(sum(s["protocols"].values()), 2431)

    def test_timeline_accounts_for_every_flow(self):
        _, _, t = self.api("/api/timeline")
        self.assertEqual(sum(b["flows"] for b in t["buckets"]), 841)
        self.assertGreater(len(t["buckets"]), 1)

    def test_hostile_text_is_data_not_markup(self):
        _, h, alerts = self.api("/api/alerts?limit=500")
        self.assertTrue(h["Content-Type"].startswith("application/json"))
        hostile = [a for a in alerts if a["rule_id"] == "SIG-TEST-HOSTILE"]
        self.assertEqual(len(hostile), 1)
        self.assertEqual(hostile[0]["detail"], HOSTILE)  # returned unchanged, as a JSON string

    def test_input_validation(self):
        for bad in ("/api/alerts?limit=0", "/api/alerts?limit=99999", "/api/alerts?limit=abc", "/api/summary?run=abc",
                    "/api/flows?verdict=%3Cscript%3E"):
            self.assertEqual(get(self.server, bad)[0], 400, bad)
        self.assertEqual(get(self.server, "/api/nope")[0], 404)
        status, _, s = self.api("/api/summary?run=424242")
        self.assertEqual((status, s), (200, None))  # unknown run: empty answer, not an error or a crash

    def test_read_only(self):
        for m in ("POST", "PUT", "DELETE", "PATCH"):
            self.assertEqual(get(self.server, "/api/alerts", method=m)[0], 405, m)

    def test_path_traversal_is_impossible(self):
        for path in ("/../ainids/db.py", "/..%2fainids%2fdb.py", "/static/../../README.md", "/app.js/../db.py",
                     "/%2e%2e/%2e%2e/etc/passwd", "/index.html%00.js", "//etc/passwd"):
            status, _, body = get(self.server, path)
            self.assertIn(status, (400, 404), path)
            self.assertNotIn(b"import sqlite3", body)

    def test_dns_rebinding_protection(self):
        self.assertEqual(get(self.server, "/api/health", host="evil.example.com")[0], 403)
        self.assertEqual(get(self.server, "/api/health", host="evil.example.com:%d" % self.server.server_address[1])[0], 403)
        self.assertEqual(get(self.server, "/api/health", host="localhost:%d" % self.server.server_address[1])[0], 200)

    def test_flows_endpoint(self):
        _, _, flows = self.api("/api/flows?limit=5")
        self.assertEqual(len(flows), 5)
        self.assertTrue({"verdict", "src_ip", "fwd_packets", "duration_ms"} <= set(flows[0]))


@unittest.skipUnless(ENGINE.exists(), "build the engine first: make")
class TestTokenMode(unittest.TestCase):
    def test_token_required_for_data_but_not_for_the_page(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "t.db"
            Database(db).close()
            server = web.make_server("127.0.0.1", 0, "s3cret", db)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                self.assertEqual(get(server, "/")[0], 200)
                self.assertEqual(get(server, "/api/summary")[0], 401)
                self.assertEqual(get(server, "/api/summary?token=wrong")[0], 401)
                self.assertEqual(get(server, "/api/summary?token=s3cret")[0], 200)
                self.assertEqual(get(server, "/api/summary", {"X-Token": "s3cret"})[0], 200)
            finally:
                server.shutdown()
                server.server_close()

    def test_refuses_to_listen_publicly_without_a_token(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                web.make_server("0.0.0.0", 0, None, Path(d) / "t.db")
            s = web.make_server("0.0.0.0", 0, "auto", Path(d) / "t.db")  # with a token it is allowed
            self.assertTrue(len(s.token) >= 16)
            s.server_close()


class TestFrontEndRules(unittest.TestCase):
    JS = (ROOT / "ainids" / "web_static" / "app.js").read_text(encoding="utf-8")
    HTML = (ROOT / "ainids" / "web_static" / "index.html").read_text(encoding="utf-8")

    def test_script_never_builds_html_from_data(self):
        code = re.sub(r"/\*.*?\*/", "", self.JS, flags=re.S)  # ignore the explanatory comment at the top
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute(\"style\"",
                          "javascript:"):
            self.assertNotIn(forbidden, code, forbidden)

    def test_page_has_no_inline_script_or_event_handlers(self):
        self.assertFalse(re.findall(r"<script(?![^>]*\bsrc=)", self.HTML), "inline <script>")
        self.assertFalse(re.findall(r"\son\w+\s*=", self.HTML), "inline event handler")
        self.assertFalse(re.findall(r"\sstyle\s*=", self.HTML), "inline style attribute")
        self.assertNotIn("http://", self.HTML.replace("http://www.w3.org", ""))  # no external resources
        self.assertNotIn("https://", self.HTML)


@unittest.skipUnless(ENGINE.exists(), "build the engine first: make")
class TestStaticExport(unittest.TestCase):
    def test_export_is_static_complete_and_safe(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "t.db"
            populate(db)
            out = Path(d) / "site"
            res = export_static(out, db_path=db)
            for name in ("index.html", "app.js", "style.css", "favicon.svg", ".nojekyll"):
                self.assertTrue((out / name).exists(), name)
            self.assertIn('<body data-mode="static">', (out / "index.html").read_text())
            summary = json.loads((out / "data" / "summary.json").read_text())
            self.assertFalse(summary["live"])
            self.assertEqual(summary["totals"]["flows"], 841)
            self.assertEqual(len(json.loads((out / "data" / "runs.json").read_text())), 1)
            self.assertGreater(res["alerts"], 5)

    def test_refuses_to_export_a_live_capture_by_default(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "t.db"
            conn = Database(db)
            conn.start_run("eth0", "live", "none")
            conn.close()
            with self.assertRaises(ValueError):
                export_static(Path(d) / "site", db_path=db)
            export_static(Path(d) / "site", db_path=db, allow_live_data=True)


if __name__ == "__main__":
    unittest.main()
