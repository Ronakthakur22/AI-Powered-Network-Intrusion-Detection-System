#!/usr/bin/env python3
"""Generate REAL traffic on YOUR OWN machine so you can watch AI-NIDS capture it live.

Everything stays on the loopback interface (127.0.0.1): nothing leaves your computer.

Terminal 1:  sudo python3 main.py monitor -i lo        (or:  make setcap  then no sudo)
Terminal 2:  python3 scripts/loopback_demo.py

It starts a tiny local web server, then sends (1) normal requests, (2) requests that
contain classic attack strings (your own server just ignores them), and (3) a quick
connect-scan of 40 closed ports on 127.0.0.1.
"""
import http.server
import socket
import threading
import time
import urllib.request

PORT = 8080


class Quiet(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><body>hello from your own test server</body></html>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def get(path, label):
    try:
        urllib.request.urlopen("http://127.0.0.1:%d%s" % (PORT, path), timeout=3).read()
    except Exception:
        pass
    print("  sent %-12s %s" % (label, path))
    time.sleep(0.3)


def main():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Quiet)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print("Local test server on 127.0.0.1:%d. Sending traffic..." % PORT)
    for p in ("/", "/index.html", "/about"):
        get(p, "normal")
    get("/search?q=select+a+blue+shirt", "harmless")
    get("/login?user=admin%27%20OR%201=1--", "SQL injection")
    get("/search?q=1%20UNION%20SELECT%20username,password%20FROM%20users", "SQL injection")
    get("/c?t=%3Cscript%3Ealert(1)%3C/script%3E", "XSS")
    get("/dl?f=../../etc/passwd", "traversal")
    print("Connect-scanning 40 closed ports on 127.0.0.1 (your own machine)...")
    for port in range(9000, 9040):
        s = socket.socket()
        s.settimeout(0.2)
        try:
            s.connect(("127.0.0.1", port))
        except OSError:
            pass
        finally:
            s.close()
    time.sleep(1)
    print("Done. Stop the monitor with Ctrl+C to flush flows and save the run.")


if __name__ == "__main__":
    main()
