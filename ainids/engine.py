"""Starts the C++ engine as a child process and yields its JSON-lines events."""
import json
import subprocess
import threading
from collections import deque

from .config import ENGINE, IS_WINDOWS, RULES_FILE


class EngineNotBuilt(RuntimeError):
    pass


ENGINE_HELP = (
    "C++ engine not found. Use the prebuilt bin\\nids_engine.exe that ships with the project, "
    "or build it with build_windows.bat." if IS_WINDOWS else
    "C++ engine not found. Build it first:  make")


def list_interfaces():
    """Capture interfaces known to libpcap/Npcap: [{index, name, description, loopback}, ...]."""
    if not ENGINE.exists():
        raise EngineNotBuilt(ENGINE_HELP)
    r = subprocess.run([str(ENGINE), "--list-interfaces"], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=30)
    items, error = [], None
    for line in r.stdout.splitlines():
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") == "interface":
            items.append(ev)
        elif ev.get("type") == "error":
            error = ev.get("message")
    if not items and error:
        raise RuntimeError(error)
    return items


class EngineProcess:
    def __init__(self, iface=None, pcap=None, bpf=None, idle=15.0, flow_timeout=120.0, count=0):
        if not ENGINE.exists():
            raise EngineNotBuilt(ENGINE_HELP)
        cmd = [str(ENGINE), "--control-stdin"]  # stdin is our "stop" button (works on every OS)
        cmd += ["-i", iface] if iface else ["-r", str(pcap)]
        if bpf:
            cmd += ["-f", bpf]
        if RULES_FILE.exists() and RULES_FILE.stat().st_size > 0:
            cmd += ["--rules", str(RULES_FILE)]
        cmd += ["--idle-timeout", str(idle), "--flow-timeout", str(flow_timeout)]
        if count:
            cmd += ["--count", str(count)]
        self.cmd = cmd
        self.proc = None
        self.stderr_lines = deque(maxlen=50)

    def start(self):
        self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, bufsize=1, encoding="utf-8", errors="replace")
        threading.Thread(target=self._drain_stderr, daemon=True).start()
        return self

    def _drain_stderr(self):
        for line in self.proc.stderr:
            self.stderr_lines.append(line.rstrip())

    def events(self):
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue

    def stop(self):
        """Ask the engine to finish: it flushes the open flows and prints its final "done" line.
        We write "stop" to its stdin; (Windows cannot send Ctrl+C to a child process like Linux can)."""
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.stdin.write("stop\n")
                self.proc.stdin.flush()
            except (BrokenPipeError, OSError, ValueError):
                pass

    def wait(self, timeout=10):
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return -9
