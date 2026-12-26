"""Local web dashboard: a small READ-ONLY HTTP server (Python standard library only).

Design decisions (each one is a viva answer):
  * It only READS the SQLite database. It cannot start captures or change anything, so a web page
    (or an attacker who reaches it) cannot use it to control your machine.
  * It listens on 127.0.0.1 (this computer only) by default. Binding to another address is refused
    unless you also set an access token.
  * It rejects requests whose Host header is not the address we bound to (stops DNS-rebinding, where a
    malicious website tricks your browser into reading your local dashboard).
  * Data shown can come from attackers (packet text). The page builds everything with textContent
    (never innerHTML) and a strict Content-Security-Policy forbids inline scripts, so even a
    hostile payload cannot run code in your browser.
  * No external files: no CDN, no fonts, no trackers. It works offline.
HTTP is not encrypted: do not expose this to the internet.
"""
import hmac
import ipaddress
import json
import secrets
import sqlite3
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__, webdata
from .config import DB_PATH
from .db import Database

STATIC_DIR = Path(__file__).with_name("web_static")
STATIC = {  # URL path -> (file, content type). A fixed whitelist: no path from the URL ever touches the disk.
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class BadRequest(Exception):
    pass


def _int_param(qs, name, default, lo, hi):
    if name not in qs:
        return default
    try:
        v = int(qs[name][0])
    except ValueError:
        raise BadRequest("%s must be a whole number" % name)
    if not lo <= v <= hi:
        raise BadRequest("%s must be between %d and %d" % (name, lo, hi))
    return v


class Handler(BaseHTTPRequestHandler):
    server_version = "AI-NIDS-Dashboard/" + __version__
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):  # keep the terminal clean
        pass

    # ------------------------------------------------------------------ plumbing
    def _send(self, status, body, content_type, extra=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for k, v in {**SECURITY_HEADERS, **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, obj, status=200):
        self._send(status, json.dumps(obj, ensure_ascii=True), "application/json; charset=utf-8",
                   {"Cache-Control": "no-store"})

    def _error(self, status, message):
        self._json({"error": message}, status)

    def _connect(self):
        con = sqlite3.connect(str(self.server.db_path), timeout=5)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA query_only=ON")  # this connection can never write
        return con

    # ------------------------------------------------------------------ routing
    def do_GET(self):
        try:
            self._route()
        except BadRequest as e:
            self._error(400, str(e))
        except Exception as e:  # never leak a traceback to the browser
            import sys
            print("dashboard error: %r" % e, file=sys.stderr)
            self._error(500, "internal error")

    do_HEAD = do_GET

    def _method_not_allowed(self):
        self._send(405, b"read-only dashboard: only GET is allowed", "text/plain; charset=utf-8", {"Allow": "GET, HEAD"})

    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _method_not_allowed

    def _route(self):
        host = (self.headers.get("Host") or "").lower()
        if self.server.allowed_hosts is not None and host not in self.server.allowed_hosts:
            return self._error(403, "unexpected Host header")

        url = urlparse(self.path)
        if url.path in STATIC:
            name, ctype = STATIC[url.path]
            return self._send(200, (STATIC_DIR / name).read_bytes(), ctype, {"Cache-Control": "no-cache"})
        if not url.path.startswith("/api/"):
            return self._error(404, "not found")

        qs = parse_qs(url.query)
        token = self.server.token
        if token is not None:
            supplied = self.headers.get("X-Token") or (qs.get("token") or [""])[0]
            if not hmac.compare_digest(supplied.encode(), token.encode()):
                return self._error(401, "access token required")

        con = self._connect()
        try:
            self._api(con, url.path, qs)
        finally:
            con.close()

    def _api(self, con, path, qs):
        if path == "/api/health":
            return self._json({"ok": True, "version": __version__})
        if path == "/api/runs":
            return self._json(webdata.runs(con))
        if path == "/api/model":
            return self._json(webdata.model_info())

        run_id = webdata.resolve_run(con, _int_param(qs, "run", None, 1, 2**31) if "run" in qs else None)
        if run_id is None:
            return self._json(None) if path == "/api/summary" else self._json([])
        if path == "/api/summary":
            return self._json(webdata.summary(con, run_id))
        if path == "/api/alerts":
            return self._json(webdata.alerts(con, run_id, _int_param(qs, "limit", 200, 1, 1000)))
        if path == "/api/flows":
            verdict = (qs.get("verdict") or [None])[0]
            if verdict not in (None, "attack", "anomaly", "normal", "not_scored"):
                raise BadRequest("unknown verdict")
            return self._json(webdata.flows(con, run_id, verdict, _int_param(qs, "limit", 200, 1, 1000)))
        if path == "/api/timeline":
            return self._json(webdata.timeline(con, run_id))
        return self._error(404, "not found")


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, db_path, token):
        super().__init__(addr, Handler)
        self.db_path = db_path
        self.token = token
        port = self.server_address[1]
        host = addr[0]
        # DNS-rebinding defence: only accept the names a browser would use for the address we bound to.
        self.allowed_hosts = ({"127.0.0.1:%d" % port, "localhost:%d" % port, "[::1]:%d" % port}
                              if is_loopback(host) else None)


def make_server(host="127.0.0.1", port=8000, token=None, db_path=DB_PATH):
    if token == "auto":
        token = secrets.token_urlsafe(16)
    if not is_loopback(host) and not token:
        raise ValueError("Refusing to listen on %s without an access token. Use --token auto "
                         "(and remember the connection is not encrypted: LAN use only)." % host)
    Database(db_path).close()  # make sure the file and tables exist
    return DashboardServer((host, port), db_path, token)


def url_for(server):
    token = server.token
    host, port = server.server_address[:2]
    if host in ("0.0.0.0", "::"):
        host = "127.0.0.1"
    return "http://%s:%d/%s" % (host, port, ("?token=" + token) if token else "")


def start_in_thread(host="127.0.0.1", port=8000, token=None, db_path=DB_PATH):
    server = make_server(host, port, token, db_path)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def serve_forever(host="127.0.0.1", port=8000, token=None, db_path=DB_PATH, open_browser=False, announce=print):
    server = make_server(host, port, token, db_path)
    url = url_for(server)
    announce(url)
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
