"""PhishScan tests - offline, no API keys needed.

Run from the project folder:
    python -m unittest discover -s tests -v
"""

import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "tests", "samples")
sys.path.insert(0, os.path.join(ROOT, "src"))

from phishscan.analyzers.domains import brand_hits, lookalike_hits  # noqa: E402
from phishscan.cli import run  # noqa: E402
from phishscan.engine import analyze  # noqa: E402
from phishscan.intel import Cache, Intel  # noqa: E402
from phishscan.loader import load_file, looks_like_email  # noqa: E402
from phishscan.utils import defang, reg_domain  # noqa: E402


def offline_intel(tmp):
    return Intel({}, Cache(os.path.join(tmp, "cache.json"), 1), offline=True)


def analyze_sample(name, tmp):
    le = load_file(os.path.join(SAMPLES, name))[0]
    return analyze(le, offline_intel(tmp))


def titles(res):
    return [i["title"] for i in res["indicators"]]


class TestHelpers(unittest.TestCase):
    def test_reg_domain(self):
        self.assertEqual(reg_domain("a.b.example.com"), "example.com")
        self.assertEqual(reg_domain("mail.bank.com.br"), "bank.com.br")
        self.assertEqual(reg_domain("x.y.co.uk"), "y.co.uk")

    def test_defang(self):
        self.assertEqual(defang("https://evil.com/a"), "hxxps://evil[.]com/a")
        self.assertEqual(defang("a@evil.com"), "a@evil[.]com")

    def test_no_false_brand_hits_on_official_domains(self):
        # the old tool flagged these: ".co" matched ".com", and "www" broke the brand check
        self.assertEqual(brand_hits("www.google.com"), [])
        self.assertEqual(brand_hits("login.microsoftonline.com"), [])
        self.assertEqual(brand_hits("www.paypal.com"), [])

    def test_brand_and_lookalike_detection(self):
        self.assertIn("paypal", brand_hits("paypal-secure-login.com"))
        self.assertIn("cloudflare", lookalike_hits("cloudfare.com"))
        self.assertEqual(brand_hits("purchase-orders.com"), [])  # "chase" inside a word is not the bank


class TestVerdicts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_legit_email_is_clean(self):
        res = analyze_sample("legit_github_notification.eml", self.tmp)
        self.assertEqual(res["verdict"], "CLEAN", titles(res))

    def test_m365_spoof_is_malicious_impersonation(self):
        res = analyze_sample("phish_m365_spoof.eml", self.tmp)
        self.assertEqual(res["verdict"], "MALICIOUS")
        t = " | ".join(titles(res))
        for expected in ("SPF failed", "lookalike name", "Forged X-Mailer", "Reply-To goes to a different domain",
                         "password", "Link text shows one domain", "pre-filled with the recipient"):
            self.assertIn(expected, t)
        types = " ".join(a["type"] for a in res["attack_types"])
        self.assertIn("Impersonation", types)
        self.assertIn("Credential phishing", types)
        self.assertEqual(res["summary"]["origin"]["ip"], "146.70.41.164")

    def test_malware_attachment(self):
        res = analyze_sample("phish_malware_attachment.eml", self.tmp)
        self.assertEqual(res["verdict"], "MALICIOUS")
        t = " | ".join(titles(res))
        self.assertIn("HTML/SVG attachment", t)
        self.assertIn("obfuscated", t)
        self.assertIn("Archive contains executable", t)
        self.assertIn("Malware delivery", " ".join(a["type"] for a in res["attack_types"]))
        self.assertEqual(len(res["attachments"]), 2)
        self.assertEqual(len(res["attachments"][0]["sha256"]), 64)

    def test_header_dump_with_blank_lines(self):
        le = load_file(os.path.join(SAMPLES, "headers_only_dump.txt"))[0]
        self.assertTrue(le.msg.get("From"))
        res = analyze(le, offline_intel(self.tmp))
        self.assertIn(res["verdict"], ("MALICIOUS", "SUSPICIOUS"))


class TestRunAndReports(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_batch_run_writes_reports_and_redacts(self):
        out = os.path.join(self.tmp, "out")
        files = [os.path.join(SAMPLES, f) for f in sorted(os.listdir(SAMPLES))]
        summary = run(files, offline_intel(self.tmp), out)
        self.assertEqual(len(summary), 4)
        for row in summary:
            folder = os.path.dirname(row["report"])
            for name in ("report.html", "report.txt", "report.json", "indicators.csv", "iocs.csv", "headers.txt"):
                self.assertTrue(os.path.isfile(os.path.join(folder, name)), name)
            for name in ("report.html", "report.json", "headers.txt", "iocs.csv"):
                with open(os.path.join(folder, name), encoding="utf-8-sig") as f:
                    self.assertNotIn("victim@acme-example.com", f.read().lower(), name)

    def test_non_email_is_skipped(self):
        p = os.path.join(self.tmp, "notes.txt")
        with open(p, "w") as f:
            f.write("just some text\n")
        self.assertFalse(looks_like_email(load_file(p)[0]))
        self.assertEqual(run([p], offline_intel(self.tmp), os.path.join(self.tmp, "o")), [])


if __name__ == "__main__":
    unittest.main()
