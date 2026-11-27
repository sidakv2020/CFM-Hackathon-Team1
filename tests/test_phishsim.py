"""Unit tests (standard library unittest - run: python -m unittest -v)."""

import csv
import random
import unittest
from pathlib import Path

from phishsim.analyzer import Analyzer
from phishsim.config import ConfigError, load_config, resolve
from phishsim.domains import lookalike_check, registrable_domain, similarity
from phishsim.parser import parse_email_file, parse_email_text
from phishsim.report import evaluate
from phishsim.simulator import LAYERS, PASSED, build_steps, simulate

ROOT = Path(__file__).resolve().parent.parent
EMAILS = ROOT / "data" / "emails"
CONFIGS = ROOT / "data" / "configs"


def labels():
    with open(ROOT / "data" / "labels.csv", newline="") as fh:
        return {r["file"]: r["label"] for r in csv.DictReader(fh)}


ANALYZER = Analyzer(["veridianlabs.com"], "Veridian Labs")


def analyze(name):
    return ANALYZER.analyze(parse_email_file(EMAILS / name))


class TestDomains(unittest.TestCase):
    def test_registrable(self):
        self.assertEqual(registrable_domain("paypal.com.account-verify.ru"), "account-verify.ru")
        self.assertEqual(registrable_domain("www.onlinesbi.sbi.co.in"), "sbi.co.in")

    def test_lookalikes(self):
        for dom, brand in [("paypa1.com", "paypal.com"), ("rnicrosoft.com", "microsoft.com"),
                           ("xn--ntflix-3of.com", "netflix.com"), ("amazom.com", "amazon.com"),
                           ("paypal.com.evil.ru", "paypal.com"), ("dhl-tracking.top", "dhl.com")]:
            with self.subTest(dom=dom):
                self.assertEqual(lookalike_check(dom).brand, brand)

    def test_legitimate_not_flagged(self):
        for dom in ["paypal.com", "www.amazon.in", "github.com", "login.microsoftonline.com",
                    "hackerdigest.io", "photos.google.com"]:
            with self.subTest(dom=dom):
                self.assertFalse(lookalike_check(dom).is_lookalike)

    def test_similarity_bounds(self):
        self.assertEqual(similarity("abc", "abc"), 1.0)
        self.assertLess(similarity("paypal", "google"), 0.5)


class TestParser(unittest.TestCase):
    def test_html_link_text_vs_href(self):
        e = parse_email_file(EMAILS / "email_01.eml")
        self.assertEqual(e.from_domain, "paypa1-security.com")
        self.assertEqual(e.links[0].host, "paypal.com.account-verify.ru")
        self.assertIn("paypal.com/myaccount", e.links[0].text)
        self.assertEqual(e.auth.spf, "pass")

    def test_attachment_notations(self):
        self.assertEqual(parse_email_file(EMAILS / "email_06.eml").attachments[0].name, "INV-88213.docm")
        att = parse_email_file(EMAILS / "email_11.eml").attachments[0]
        self.assertEqual(att.ext, ".exe")
        self.assertEqual(att.content_type, "application/x-msdownload")
        e = parse_email_text("From: a@b.com\nX-Attachment: x.iso; type=application/x-iso9660-image\n\nhi")
        self.assertEqual(e.attachments[0].ext, ".iso")

    def test_reply_to(self):
        e = parse_email_file(EMAILS / "email_20.eml")
        self.assertEqual(e.reply_to_domain, "sbi-kyc-update.cn")
        self.assertEqual(e.auth.dmarc, "fail")


class TestAnalyzer(unittest.TestCase):
    def test_core_target_18_of_20(self):
        analyses = [analyze(p.name) for p in sorted(EMAILS.glob("*.eml"))]
        ev = evaluate(analyses, labels())
        self.assertEqual(ev["total"], 20)
        self.assertGreaterEqual(ev["correct"], 18)

    def test_specific_rules(self):
        self.assertTrue(analyze("email_20.eml").fired("REPLYTO_MISMATCH"))
        self.assertTrue(analyze("email_20.eml").fired("LINK_TEXT_MISMATCH"))
        self.assertTrue(analyze("email_11.eml").fired("DMARC_FAIL"))
        self.assertTrue(analyze("email_09.eml").fired("FROM_LOOKALIKE_DOMAIN"))
        self.assertTrue(analyze("email_16.eml").fired("LINK_IP_ADDRESS"))
        self.assertTrue(analyze("email_04.eml").fired("FREEMAIL_ROLE_IMPERSONATION"))

    def test_vectors(self):
        self.assertEqual(analyze("email_04.eml").vector, "bec")
        self.assertEqual(analyze("email_06.eml").payload, "macro")
        self.assertEqual(analyze("email_08.eml").vector, "malware_link")
        self.assertEqual(analyze("email_18.eml").vector, "credential")

    def test_advice_present(self):
        a = analyze("email_03.eml")
        self.assertTrue(any("password" in t.lower() for t in a.advice))


class TestConfig(unittest.TestCase):
    def test_training_defaults(self):
        self.assertAlmostEqual(load_config(CONFIGS / "untrained.json")["user_training"]["click_rate"], 0.30)
        self.assertAlmostEqual(load_config(CONFIGS / "trained.json")["user_training"]["click_rate"], 0.05)

    def test_validation(self):
        with self.assertRaises(ConfigError):
            resolve({"antivirus": {"detection_rate": 1.5}})
        with self.assertRaises(ConfigError):
            resolve({"user_training": {"level": "expert"}})


class TestSimulator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        lab = labels()
        cls.phish = [analyze(f) for f, l in sorted(lab.items()) if l == "phishing"]
        cls.untrained = load_config(CONFIGS / "untrained.json")
        cls.trained = load_config(CONFIGS / "trained.json")

    def test_monte_carlo_matches_exact(self):
        r = simulate(self.phish, self.untrained, runs=10_000, seed=1)
        for e in r.emails:
            with self.subTest(e=e.file):
                self.assertLess(abs(e.pass_rate - e.analytic_pass), max(4 * e.ci95, 0.003))

    def test_counts_add_up(self):
        r = simulate(self.phish, self.untrained, runs=2_000, seed=3)
        self.assertEqual(sum(r.stops.values()), r.total_runs)
        self.assertEqual(set(r.stops), set(LAYERS + [PASSED]))

    def test_training_reduces_pass_through(self):
        a = simulate(self.phish, self.untrained, runs=5_000, seed=7)
        b = simulate(self.phish, self.trained, runs=5_000, seed=7)
        self.assertLess(b.pass_rate, a.pass_rate / 2)

    def test_layer_applicability(self):
        bec = next(a for a in self.phish if a.vector == "bec")
        steps = {s.layer: s for s in build_steps(bec, self.untrained)}
        self.assertFalse(steps["Antivirus"].applies)
        self.assertFalse(steps["Segmentation"].applies)
        exe = next(a for a in self.phish if a.payload == "executable" and a.vector == "malware_attachment")
        self.assertEqual({s.layer: s for s in build_steps(exe, self.untrained)}["Email filter"].stop_prob, 1.0)

    def test_reproducible(self):
        a = simulate(self.phish, self.trained, runs=1000, seed=99)
        b = simulate(self.phish, self.trained, runs=1000, seed=99)
        self.assertEqual(a.stops, b.stops)

    def test_quiz_runs_noninteractive(self):
        from phishsim.quiz import run_quiz
        answers = iter(["h", "p", "g", "p"])
        all_a = [analyze(p.name) for p in sorted(EMAILS.glob("*.eml"))]
        score, total = run_quiz(all_a, labels(), n=3, seed=random.randint(0, 9),
                                input_fn=lambda _: next(answers), print_fn=lambda *a: None)
        self.assertEqual(total, 3)


if __name__ == "__main__":
    unittest.main()
