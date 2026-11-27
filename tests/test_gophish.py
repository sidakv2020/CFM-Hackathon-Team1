"""Tests for the GoPhish integration (no GoPhish server needed)."""

import smtplib
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from phishsim.config import load_config, resolve
from phishsim.gophish import CampaignStats, calibrate, load_results_csv, smtp_sink, wilson

ROOT = Path(__file__).resolve().parent.parent

CSV = """id,status,ip,latitude,longitude,send_date,reported,modified_date,email,first_name,last_name,position
a1,Email Sent,,0,0,2026-11-27T10:00:00Z,false,2026-11-27T10:00:00Z,a@x.com,A,A,
a2,Email Opened,1.2.3.4,0,0,2026-11-27T10:00:00Z,true,2026-11-27T10:01:00Z,b@x.com,B,B,
a3,Clicked Link,1.2.3.4,0,0,2026-11-27T10:00:00Z,false,2026-11-27T10:02:00Z,c@x.com,C,C,
a4,Submitted Data,1.2.3.4,0,0,2026-11-27T10:00:00Z,false,2026-11-27T10:03:00Z,d@x.com,D,D,
a5,Error,,0,0,2026-11-27T10:00:00Z,false,2026-11-27T10:00:00Z,e@x.com,E,E,
"""


class TestResults(unittest.TestCase):
    def test_csv_funnel(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "results.csv"
            p.write_text(CSV)
            s = load_results_csv(p)
        self.assertEqual((s.total, s.sent, s.opened, s.clicked, s.submitted, s.reported, s.errors),
                         (5, 4, 3, 2, 1, 1, 1))

    def test_wilson(self):
        lo, hi = wilson(2, 8)
        self.assertLess(lo, 0.25)
        self.assertGreater(hi, 0.25)
        self.assertEqual(wilson(0, 0), (0.0, 1.0))

    def test_calibrate(self):
        base = load_config(ROOT / "data" / "configs" / "untrained.json")
        stats = CampaignStats("lab", total=20, sent=20, opened=10, clicked=4, submitted=2, reported=6)
        raw = calibrate(stats, base)
        cfg = resolve(raw)                    # must be a valid config
        self.assertAlmostEqual(cfg["user_training"]["click_rate"], 0.20)
        self.assertAlmostEqual(cfg["user_training"]["report_rate"], 0.30)
        self.assertEqual(cfg["user_training"]["level"], "basic")
        # an obvious lure (high visibility) implies a higher click rate on an average lure
        obvious = calibrate(stats, base, lure_visibility=0.9)["user_training"]["click_rate"]
        self.assertGreater(obvious, 0.20)
        self.assertAlmostEqual(calibrate(stats, base, metric="submitted")["user_training"]["click_rate"], 0.10)
        with self.assertRaises(ValueError):
            calibrate(CampaignStats("x", 0, 0, 0, 0, 0, 0), base)


class TestSink(unittest.TestCase):
    def test_sink_captures_message(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with tempfile.TemporaryDirectory() as d:
            got = []
            t = threading.Thread(target=smtp_sink, daemon=True,
                                 kwargs=dict(port=port, out_dir=d, max_messages=1,
                                             on_message=lambda p, f, r: got.append((p, f, r))))
            t.start()
            for _ in range(50):
                try:
                    smtp = smtplib.SMTP("127.0.0.1", port, timeout=5)
                    break
                except OSError:
                    threading.Event().wait(0.05)
            msg = ("From: IT <it@veridianlabs-support.com>\r\nTo: a@veridianlabs.com\r\n"
                   "Subject: test\r\n\r\n.leading dot line\r\nhello http://127.0.0.1:8888?rid=abc\r\n")
            smtp.sendmail("it@veridianlabs-support.com", ["a@veridianlabs.com"], msg)
            smtp.quit()
            t.join(timeout=5)
            self.assertEqual(len(got), 1)
            body = got[0][0].read_text()
            self.assertIn("X-PhishSim-Envelope-To: a@veridianlabs.com", body)
            self.assertIn("\n.leading dot line", body)        # dot-unstuffing


if __name__ == "__main__":
    unittest.main()
