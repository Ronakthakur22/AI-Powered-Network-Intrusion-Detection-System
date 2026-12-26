"""Traffic simulator: writes SIMULATED traffic to a standard .pcap file.

IMPORTANT - simulated vs. real traffic
--------------------------------------
Everything produced here is made up by random-number generators. It is useful for
safe demos, repeatable tests and for generating a labelled training set in which the
labels are known for certain. It is NOT proof that the system works on a real network:
real traffic is messier. The README explains how to test with real captured traffic.

The generator never sends anything on a network. It only writes bytes to a file.
All addresses are private (10.x.x.x), so the file is harmless.
"""
import json
import random
import socket
import struct
from pathlib import Path

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _aton(ip: str) -> bytes:
    return socket.inet_aton(ip)


def _mac(ip: str) -> bytes:
    o = [int(x) for x in ip.split(".")]
    return bytes([0x02, 0x00, o[0], o[1], o[2], o[3]])  # locally administered MAC


class Simulator:
    """Collects (timestamp, frame) pairs, then writes them sorted by time."""

    def __init__(self, seed: int = 1, start_time: float = 1_700_000_000.0):
        self.rng = random.Random(seed)
        self.t0 = start_time
        self.frames = []
        self.labels = {}  # initiator IP -> label (ground truth)
        self._ident = 0

    # ---- low level: build one frame -------------------------------------------------
    def _emit(self, ts, src, dst, proto, l4):
        self._ident = (self._ident + 1) & 0xFFFF
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), self._ident, 0x4000, 64, proto, 0,
                          _aton(src), _aton(dst))
        hdr = hdr[:10] + struct.pack("!H", _checksum(hdr)) + hdr[12:]
        self.frames.append((ts, _mac(dst) + _mac(src) + b"\x08\x00" + hdr + l4))

    def tcp(self, ts, src, dst, sport, dport, flags, seq, ack, payload=b""):
        hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 65535, 0, 0)
        pseudo = _aton(src) + _aton(dst) + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
        chk = _checksum(pseudo + hdr + payload)
        hdr = hdr[:16] + struct.pack("!H", chk) + hdr[18:]
        self._emit(ts, src, dst, 6, hdr + payload)

    def udp(self, ts, src, dst, sport, dport, payload):
        hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
        pseudo = _aton(src) + _aton(dst) + struct.pack("!BBH", 0, 17, len(hdr) + len(payload))
        chk = _checksum(pseudo + hdr + payload) or 0xFFFF
        self._emit(ts, src, dst, 17, hdr[:6] + struct.pack("!H", chk) + payload)

    # ---- benign behaviours ----------------------------------------------------------
    def _request(self):
        r = self.rng
        path = r.choice(["/", "/index.html", "/news/today", "/images/logo.png", "/api/items?id=%d" % r.randint(1, 999),
                         "/css/site.css", "/search?q=blue+shoes", "/about"])
        ua = r.choice(["Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0", "Mozilla/5.0 (Windows NT 10.0) Chrome/119.0",
                       "curl/8.4.0"])
        return ("GET %s HTTP/1.1\r\nHost: example.test\r\nUser-Agent: %s\r\nAccept: */*\r\n\r\n" % (path, ua)).encode()

    def web_session(self, t, client, server, dport=80, response_body=None):
        r = self.rng
        self.labels.setdefault(client, "BENIGN")
        rtt = r.uniform(0.004, 0.08)
        sport = r.randint(32768, 60999)
        c, s = r.randint(1, 2**31), r.randint(1, 2**31)
        self.tcp(t, client, server, sport, dport, SYN, c, 0)
        t += rtt
        self.tcp(t, server, client, dport, sport, SYN | ACK, s, c + 1)
        t += rtt / 2
        self.tcp(t, client, server, sport, dport, ACK, c + 1, s + 1)
        c += 1
        s += 1
        req = self._request()
        t += r.uniform(0.001, 0.01)
        self.tcp(t, client, server, sport, dport, PSH | ACK, c, s, req)
        c += len(req)
        t += rtt
        size = response_body if response_body is not None else min(int(r.lognormvariate(8.0, 1.3)), 200_000) + 100
        sent = 0
        n = 0
        while sent < size:
            chunk = min(1460, size - sent)
            body = bytes(r.getrandbits(8) % 26 + 97 for _ in range(min(chunk, 24))) * (chunk // 24 + 1)
            self.tcp(t, server, client, dport, sport, ACK | (PSH if sent + chunk >= size else 0), s, c, body[:chunk])
            s += chunk
            sent += chunk
            n += 1
            t += r.uniform(0.0002, 0.003)
            if n % 2 == 0:
                self.tcp(t + rtt / 2, client, server, sport, dport, ACK, c, s)
        t += rtt
        self.tcp(t, server, client, dport, sport, FIN | ACK, s, c)
        t += rtt / 2
        self.tcp(t, client, server, sport, dport, FIN | ACK, c, s + 1)
        t += rtt / 2
        self.tcp(t, server, client, dport, sport, ACK, s + 1, c + 1)

    def dns(self, t, client, resolver):
        r = self.rng
        self.labels.setdefault(client, "BENIGN")
        sport = r.randint(32768, 60999)
        self.udp(t, client, resolver, sport, 53, bytes(r.getrandbits(8) for _ in range(r.randint(30, 60))))
        self.udp(t + r.uniform(0.005, 0.06), resolver, client, 53, sport,
                 bytes(r.getrandbits(8) for _ in range(r.randint(60, 250))))

    def ssh_session(self, t, client, server):
        r = self.rng
        self.labels.setdefault(client, "BENIGN")
        sport = r.randint(32768, 60999)
        c, s = r.randint(1, 2**31), r.randint(1, 2**31)
        self.tcp(t, client, server, sport, 22, SYN, c, 0)
        t += 0.01
        self.tcp(t, server, client, 22, sport, SYN | ACK, s, c + 1)
        t += 0.01
        self.tcp(t, client, server, sport, 22, ACK, c + 1, s + 1)
        c += 1
        s += 1
        for _ in range(r.randint(30, 200)):  # an interactive shell: small packets, human pauses
            t += r.expovariate(1 / 0.4)
            size = r.randint(36, 220)
            if r.random() < 0.5:
                self.tcp(t, client, server, sport, 22, PSH | ACK, c, s, bytes(size))
                c += size
            else:
                self.tcp(t, server, client, 22, sport, PSH | ACK, s, c, bytes(size))
                s += size
        t += 0.05
        self.tcp(t, client, server, sport, 22, FIN | ACK, c, s)
        self.tcp(t + 0.01, server, client, 22, sport, FIN | ACK, s, c + 1)
        self.tcp(t + 0.02, client, server, sport, 22, ACK, c + 1, s + 1)

    def refused(self, t, client, server, dport):
        """A harmless failed connection (e.g. a mistyped port). At flow level it is IDENTICAL in
        shape to one probe of a port scan: a hard negative that no flow-only model can separate."""
        self.labels.setdefault(client, "BENIGN")
        sport = self.rng.randint(32768, 60999)
        self.tcp(t, client, server, sport, dport, SYN, 1000, 0)
        self.tcp(t + self.rng.uniform(0.0005, 0.03), server, client, dport, sport, RST | ACK, 0, 1001)

    # ---- attack behaviours (simulated) ---------------------------------------------
    def portscan(self, t, attacker, victim, ports, open_ports=(22, 80, 443)):
        r = self.rng
        self.labels[attacker] = "PortScan"
        for port in ports:
            sport = r.randint(1024, 65535)
            seq = r.randint(1, 2**31)
            self.tcp(t, attacker, victim, sport, port, SYN, seq, 0)
            t += r.uniform(0.0005, 0.03)
            if port in open_ports:
                self.tcp(t, victim, attacker, port, sport, SYN | ACK, 5000, seq + 1)
                t += 0.0005
                self.tcp(t, attacker, victim, sport, port, RST, seq + 1, 0)
            else:
                self.tcp(t, victim, attacker, port, sport, RST | ACK, 0, seq + 1)
            t += r.uniform(0.0005, 0.008)
        return t

    def synflood(self, t, attacker, victim, count, dport=80):
        r = self.rng
        self.labels[attacker] = "SYNFlood"
        for _ in range(count):
            sport = r.randint(1024, 65535)
            seq = r.randint(1, 2**31)
            self.tcp(t, attacker, victim, sport, dport, SYN, seq, 0)
            if r.random() < 0.3:
                self.tcp(t + 0.0004, victim, attacker, dport, sport, SYN | ACK, 7000, seq + 1)
            t += r.uniform(0.0001, 0.0015)
        return t

    def bruteforce(self, t, attacker, victim, attempts, dport=22):
        r = self.rng
        self.labels[attacker] = "BruteForce"
        for _ in range(attempts):
            sport = r.randint(1024, 65535)
            c, s = r.randint(1, 2**31), r.randint(1, 2**31)
            self.tcp(t, attacker, victim, sport, dport, SYN, c, 0)
            t += 0.002
            self.tcp(t, victim, attacker, dport, sport, SYN | ACK, s, c + 1)
            t += 0.002
            self.tcp(t, attacker, victim, sport, dport, ACK, c + 1, s + 1)
            c += 1
            s += 1
            for size_c, size_s in [(21, 41), (1100, 1050), (300, 320), (60, 70), (84, 80)]:
                t += r.uniform(0.01, 0.06)
                self.tcp(t, attacker, victim, sport, dport, PSH | ACK, c, s, bytes(size_c + r.randint(0, 6)))
                c += size_c
                t += r.uniform(0.005, 0.03)
                self.tcp(t, victim, attacker, dport, sport, PSH | ACK, s, c, bytes(size_s + r.randint(0, 6)))
                s += size_s
            t += 0.01
            self.tcp(t, attacker, victim, sport, dport, FIN | ACK, c, s)
            self.tcp(t + 0.002, victim, attacker, dport, sport, FIN | ACK, s, c + 1)
            self.tcp(t + 0.004, attacker, victim, sport, dport, ACK, c + 1, s + 1)
            t += r.uniform(0.05, 0.4)
        return t

    def raw_http(self, t, client, server, request: bytes, label, response=b"HTTP/1.1 200 OK\r\n\r\nok", dport=80):
        """One short complete HTTP exchange carrying an exact request payload."""
        self.labels.setdefault(client, label)
        sport = self.rng.randint(32768, 60999)
        c, s = 100, 200
        self.tcp(t, client, server, sport, dport, SYN, c, 0)
        self.tcp(t + 0.001, server, client, dport, sport, SYN | ACK, s, c + 1)
        self.tcp(t + 0.002, client, server, sport, dport, ACK, c + 1, s + 1)
        self.tcp(t + 0.003, client, server, sport, dport, PSH | ACK, c + 1, s + 1, request)
        self.tcp(t + 0.006, server, client, dport, sport, PSH | ACK, s + 1, c + 1 + len(request), response)
        self.tcp(t + 0.008, client, server, sport, dport, FIN | ACK, c + 1 + len(request), s + 1 + len(response))
        self.tcp(t + 0.009, server, client, dport, sport, FIN | ACK, s + 1 + len(response), c + 2 + len(request))
        self.tcp(t + 0.010, client, server, sport, dport, ACK, c + 2 + len(request), s + 2 + len(response))

    # ---- output ---------------------------------------------------------------------
    def write(self, path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.frames.sort(key=lambda f: f[0])
        with open(path, "wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))  # classic pcap header, Ethernet
            for ts, frame in self.frames:
                ts += self.t0  # scenario times are offsets from the capture start
                sec = int(ts)
                fh.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(frame), len(frame)))
                fh.write(frame)
        labels_path = path.with_suffix(".labels.json")
        labels_path.write_text(json.dumps(self.labels, indent=1))
        return labels_path


def _ips(rng, prefix, n):
    return ["%s.%d" % (prefix, x) for x in rng.sample(range(2, 250), n)]


def build_training(path, seed=1, scale=1.0):
    """Many flows of BENIGN, PortScan, SYNFlood and BruteForce, with known labels."""
    sim = Simulator(seed)
    r = sim.rng
    clients = _ips(r, "10.1.0", 40)
    servers = ["10.2.0.10", "10.2.0.11", "10.2.0.12"]
    dns = "10.2.0.53"
    span = 3600.0 * scale  # one simulated hour per scale unit
    for _ in range(int(3000 * scale)):
        sim.web_session(r.uniform(0, span), r.choice(clients), r.choice(servers), r.choice([80, 80, 8080, 443]))
    for _ in range(int(1200 * scale)):
        sim.dns(r.uniform(0, span), r.choice(clients), dns)
    for _ in range(int(120 * scale)):
        sim.ssh_session(r.uniform(0, span), r.choice(clients), r.choice(servers))
    for _ in range(int(150 * scale)):
        sim.refused(r.uniform(0, span), r.choice(clients), r.choice(servers), r.randint(1, 10000))
    for i, atk in enumerate(_ips(r, "10.66.1", max(2, int(4 * scale)))):
        ports = r.sample(range(1, 10000), int(r.uniform(300, 700)))
        sim.portscan(r.uniform(0, span), atk, r.choice(servers), ports)
    for atk in _ips(r, "10.66.2", max(2, int(3 * scale))):
        sim.synflood(r.uniform(0, span), atk, r.choice(servers), int(r.uniform(400, 900)))
    for atk in _ips(r, "10.66.3", max(2, int(3 * scale))):
        sim.bruteforce(r.uniform(0, span), atk, r.choice(servers), int(r.uniform(60, 120)))
    return sim.write(path)


def build_demo(path, seed=7):
    """A small, readable capture for demos: normal users + one of each attack + web attacks."""
    sim = Simulator(seed)
    r = sim.rng
    server, web = "10.2.0.10", "10.2.0.20"
    users = ["10.1.0.%d" % i for i in (11, 12, 13, 14, 15)]
    for u in users:
        for _ in range(8):
            sim.web_session(r.uniform(0, 50), u, server)
        for _ in range(4):
            sim.dns(r.uniform(0, 50), u, "10.2.0.53")
    sim.ssh_session(5, users[0], server)
    sim.portscan(10.0, "10.66.1.5", server, list(range(1, 151)))
    sim.synflood(20.0, "10.66.2.5", server, 600)
    sim.bruteforce(28.0, "10.66.3.5", server, 25)
    atk = "10.66.4.5"
    attacks = [
        b"GET /login?user=admin' OR 1=1-- HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        b"GET /search?q=1 UNION SELECT username,password FROM users HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        b"GET /comment?text=<script>alert(document.cookie)</script> HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        b"GET /download?file=../../etc/passwd HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        b"GET /login?user=admin%27%20OR%201=1-- HTTP/1.1\r\nHost: shop.test\r\n\r\n",  # URL-encoded evasion
        b"GET / HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: Mozilla/5.00 (compatible; Nmap Scripting Engine)\r\n\r\n",
    ]
    for i, req in enumerate(attacks):
        sim.raw_http(35.0 + i, atk, web, req, "WebAttack")
    # Benign look-alikes: these show how signatures can raise FALSE POSITIVES.
    sim.raw_http(42.0, users[1], web, b"GET /search?q=select+a+blue+shirt HTTP/1.1\r\nHost: shop.test\r\n\r\n", "BENIGN")
    sim.raw_http(43.0, users[2], web, b"GET /app HTTP/1.1\r\nHost: shop.test\r\n\r\n", "BENIGN",
                 response=b"HTTP/1.1 200 OK\r\n\r\n<html><script src=app.js></script></html>")  # legit page, matches <script
    return sim.write(path)
