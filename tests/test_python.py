"""Python tests. Run from the project folder:  python3 -m unittest discover -s tests -v

Honest scope: the CIC-IDS2017 test uses a small file written in the SAME FORMAT as the real
dataset (leading spaces in column names, inf values, a mis-encoded label). It checks the loader
code, not the real dataset, which you must download yourself.
"""
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ainids import dataset, sim, train  # noqa: E402
from ainids.config import ENGINE, FEATURES, ROOT  # noqa: E402


class TestMetrics(unittest.TestCase):
    def test_binary_metrics_by_hand(self):
        # 10 flows: 4 attacks, 6 benign. Model finds 3 attacks, raises 1 false alarm.
        y_true = [1, 1, 1, 1, 0, 0, 0, 0, 0, 0]
        y_pred = [1, 1, 1, 0, 1, 0, 0, 0, 0, 0]
        m = train.binary_metrics(y_true, y_pred)
        self.assertEqual(m["confusion_matrix"], {"tn": 5, "fp": 1, "fn": 1, "tp": 3})
        self.assertAlmostEqual(m["accuracy"], 0.8)
        self.assertAlmostEqual(m["precision"], 0.75)
        self.assertAlmostEqual(m["recall"], 0.75)
        self.assertAlmostEqual(m["f1"], 0.75)
        self.assertAlmostEqual(m["false_positive_rate"], 1 / 6)

    def test_no_division_by_zero(self):
        m = train.binary_metrics([0, 0, 0], [0, 0, 0])
        self.assertEqual((m["precision"], m["recall"], m["f1"]), (0.0, 0.0, 0.0))


@unittest.skipUnless(ENGINE.exists(), "build the engine first: make")
class TestEngineIntegration(unittest.TestCase):
    def test_flow_count_matches_independent_parse(self):
        """The C++ flow table must agree with a separate pure-Python count of bidirectional 5-tuples."""
        with tempfile.TemporaryDirectory() as d:
            pcap = Path(d) / "t.pcap"
            sim.build_demo(pcap, seed=3)
            flows = dataset.engine_flows(pcap)
            import struct
            data = pcap.read_bytes()
            off, tuples = 24, set()
            while off < len(data):
                _, _, incl, _ = struct.unpack("<IIII", data[off:off + 16])
                off += 16
                ip = data[off + 14:off + incl]
                off += incl
                if ip[9] in (6, 17):
                    sp, dp = struct.unpack("!HH", ip[20:24])
                    a, b = (ip[12:16], sp), (ip[16:20], dp)
                    tuples.add((min(a, b), max(a, b), ip[9]))
            self.assertEqual(len(flows), len(tuples))

    def test_signature_alerts_and_no_false_alarm_on_harmless_word(self):
        with tempfile.TemporaryDirectory() as d:
            pcap = Path(d) / "t.pcap"
            sim.build_demo(pcap, seed=3)
            out = subprocess.run([str(ENGINE), "-r", str(pcap)], capture_output=True, text=True, check=True).stdout
            alerts = [json.loads(l) for l in out.splitlines() if l.startswith('{"type":"alert"')]
            sig = [a for a in alerts if a["source"] == "signature"]
            ids = {a["rule_id"] for a in sig}
            self.assertTrue({"SIG-SQLI-001", "SIG-SQLI-002", "SIG-XSS-001", "SIG-TRAV-001", "SIG-TOOL-001"} <= ids)
            # the harmless benign request "select+a+blue+shirt" comes from 10.1.0.12 and must NOT alert
            self.assertFalse([a for a in sig if a["src_ip"] == "10.1.0.12"])
            beh = {a["rule_id"] for a in alerts if a["source"] == "behavior"}
            self.assertEqual(beh, {"BEH-SCAN-001", "BEH-SYNFLOOD-001"})

    def test_custom_rule_file(self):
        with tempfile.TemporaryDirectory() as d:
            pcap, rules = Path(d) / "t.pcap", Path(d) / "my.rules"
            sim.build_demo(pcap, seed=3)
            rules.write_text("# my rules\nCUS-001|Looks for shop.test host|low|host: shop.test\n")
            out = subprocess.run([str(ENGINE), "-r", str(pcap), "--rules", str(rules)],
                                 capture_output=True, text=True, check=True).stdout
            self.assertIn("CUS-001", out)

    def test_rules_file_saved_on_windows(self):
        """Notepad writes \\r\\n line endings (and sometimes a hidden BOM): the rule must still work."""
        with tempfile.TemporaryDirectory() as d:
            for name, raw in (("crlf", b"# c\r\nCUS-001|Cookie|high|document.cookie\r\n"),
                              ("bom", b"\xef\xbb\xbf# c\r\nCUS-001|Cookie|high|document.cookie\r\n")):
                rules = Path(d) / (name + ".rules")
                rules.write_bytes(raw)
                out = subprocess.run([str(ENGINE), "-r", str(ROOT / "data" / "demo.pcap"), "--rules", str(rules)],
                                     capture_output=True, text=True, check=True).stdout
                self.assertIn("CUS-001", out, name)

    def test_bad_inputs_fail_cleanly(self):
        r = subprocess.run([str(ENGINE), "-r", "/nonexistent.pcap"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn('"type":"error"', r.stdout)
        r = subprocess.run([str(ENGINE)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)


def _engine_lines(*args):
    out = subprocess.run([str(ENGINE), *args], capture_output=True, text=True, check=True).stdout
    return [l for l in out.splitlines() if l and '"type":"stats"' not in l]  # stats lines hold wall-clock rates


@unittest.skipUnless(ENGINE.exists(), "build the engine first: make")
class TestPortableReplayAndControl(unittest.TestCase):
    DEMO = ROOT / "data" / "demo.pcap"
    DEMO_NG = ROOT / "data" / "demo.pcapng"

    @unittest.skipUnless(sys.platform.startswith("linux"), "libpcap cross-check runs on Linux only")
    def test_native_reader_matches_libpcap(self):
        """Our own pcap reader (used on Windows) must give the same result as libpcap."""
        self.assertEqual(_engine_lines("-r", str(self.DEMO)), _engine_lines("-r", str(self.DEMO), "--libpcap-replay"))

    @unittest.skipUnless(sys.platform.startswith("linux") and (ROOT / "data" / "demo.pcapng").exists(),
                         "needs Linux and data/demo.pcapng")
    def test_pcapng_gives_same_result_as_pcap(self):
        self.assertEqual(_engine_lines("-r", str(self.DEMO_NG)), _engine_lines("-r", str(self.DEMO)))
        self.assertEqual(_engine_lines("-r", str(self.DEMO_NG)), _engine_lines("-r", str(self.DEMO_NG), "--libpcap-replay"))

    def test_stdin_stop_finishes_cleanly(self):
        """'stop' line, or plain EOF (parent went away): engine must flush, print 'done' and exit 0."""
        for text in ("stop\n", ""):
            p = subprocess.Popen([str(ENGINE), "-r", str(self.DEMO), "--control-stdin"], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            out, _ = p.communicate(input=text, timeout=30)
            self.assertEqual(p.returncode, 0)
            done = [json.loads(l) for l in out.splitlines() if l.startswith('{"type":"done"')]
            self.assertEqual(len(done), 1)
            self.assertLessEqual(done[0]["packets"], 2431)

    def test_engine_exits_by_itself_even_if_stdin_stays_open(self):
        """Regression: with --control-stdin the engine hung at exit (the stdin-reader thread stayed blocked)
        both after a normal replay and after an error. The Python app keeps stdin open, so both must exit."""
        for args, expected_rc in (([ "-r", str(self.DEMO)], 0), (["-r", "/nonexistent.pcap"], 2)):
            p = subprocess.Popen([str(ENGINE), *args, "--control-stdin"], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                out = p.stdout.read()          # returns only when the engine closes stdout, i.e. exits
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                p.kill()
                self.fail("engine did not exit by itself (stdin left open) for %s" % args)
            finally:
                p.stdin.close()
            self.assertEqual(p.returncode, expected_rc)
            self.assertTrue(out.strip())

    def test_filter_rejected_for_file_replay(self):
        r = subprocess.run([str(ENGINE), "-r", str(self.DEMO), "-f", "tcp"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("live capture", r.stdout)

    def test_unknown_file_format_gives_clean_error(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "notacapture.pcap"
            f.write_bytes(b"this is definitely not a capture file at all")
            r = subprocess.run([str(ENGINE), "-r", str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("not a pcap", r.stdout)

    def test_list_interfaces_returns_json(self):
        from ainids.engine import list_interfaces
        try:
            items = list_interfaces()
        except RuntimeError as e:  # e.g. Windows without Npcap: must be a readable message
            self.assertTrue(str(e))
            return
        self.assertTrue(items)
        self.assertTrue({"index", "name", "description", "loopback"} <= set(items[0]))


class TestCicFormatLoader(unittest.TestCase):
    def _fake_cic_file(self, path):
        rng = np.random.default_rng(0)
        n = 300
        df = pd.DataFrame(rng.integers(1, 5000, size=(n, len(FEATURES))), columns=FEATURES).astype(float)
        df["Label"] = ["BENIGN"] * 200 + ["PortScan"] * 70 + ["Web Attack \x96 Brute Force"] * 30
        df["Extra Column CIC Has"] = 1.0                       # columns we do not use
        df.loc[0, "Flow Bytes/s"] = np.inf                     # CIC divides by zero -> inf
        df.loc[1, "Flow Packets/s"] = np.nan
        df.loc[2, "Flow IAT Min"] = -5                         # negative: measurement bug
        df.loc[3] = df.loc[4]                                  # exact duplicate row
        df.columns = [" " + c if c != "Label" else " Label" for c in df.columns]  # leading spaces!
        df.to_csv(path, index=False, encoding="latin-1")

    def test_clean_and_load(self):
        with tempfile.TemporaryDirectory() as d:
            self._fake_cic_file(Path(d) / "Monday-fake.csv")
            self._fake_cic_file(Path(d) / "Friday-fake.csv")
            df = dataset.load_cicids(d, max_rows=10_000)
            self.assertEqual(list(df.columns), FEATURES + ["Label", "__file"])
            self.assertTrue(np.isfinite(df[FEATURES].to_numpy()).all())
            self.assertTrue((df[FEATURES] >= 0).all().all())
            self.assertIn("Web Attack - Brute Force", set(df["Label"]))  # label repaired
            self.assertLess(len(df), 600)                                # bad + duplicate rows removed
            tr, te = train.split_cicids(df, holdout="Friday")            # day-based split
            self.assertTrue(len(tr) > 0 and len(te) > 0)
            tr2, te2 = train.split_cicids(df)                            # random stratified split
            self.assertAlmostEqual(len(te2) / (len(tr2) + len(te2)), 0.3, delta=0.02)


class TestUiSafety(unittest.TestCase):
    def test_hostile_packet_text_is_not_rendered_as_markup(self):
        from rich.console import Console
        from ainids import ui
        buf = io.StringIO()
        ui.console = Console(file=buf, width=160, force_terminal=False)
        evil = {"last_ts": 1.7e9, "severity": "high", "source": "signature", "rule_id": "[bold red]X[/]",
                "src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "dst_port": 80, "count": 1,
                "detail": "pattern [union select] [link=http://evil]x[/link]"}
        ui.console.print(ui.alerts_table([evil]))
        out = buf.getvalue()
        self.assertIn("[union select]", out)
        self.assertIn("[link=http://evil]", out)


if __name__ == "__main__":
    unittest.main()
