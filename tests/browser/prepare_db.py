"""Prepares data/nids.db for tests/browser/webtest.mjs: one real demo replay plus ONE deliberately hostile alert."""
import subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
for f in (ROOT / "data").glob("nids.db*"):
    f.unlink()
subprocess.run([sys.executable, "main.py", "replay", "data/demo.pcap", "--plain"], cwd=ROOT, check=True, capture_output=True)
from ainids.db import Database
db = Database()
HOSTILE = '<img src=x onerror=window.__pwned=1>"><script>window.__pwned=2</script> & \'q\' [bold red]x[/]'
db.insert_alert(db.latest_run_id(), {"ts": 1700000100.0, "source": "signature", "rule_id": "SIG-TEST-HOSTILE", "name": HOSTILE,
                "severity": "high", "src_ip": "6.6.6.6", "src_port": 1, "dst_ip": "7.7.7.7", "dst_port": 80, "proto": "TCP", "detail": HOSTILE})
db.close()
print("database ready")
