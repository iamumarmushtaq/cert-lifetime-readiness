import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cert_lifetime_readiness as clr  # noqa: E402

CERTS = os.path.join(os.path.dirname(__file__), "..", "examples", "certs")
NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)


def d(y, m, day):
    return datetime(y, m, day, tzinfo=timezone.utc)


def raw(org, start, end, cn="x.example.com"):
    return {
        "subject": ((("commonName", cn),),),
        "issuer": ((("organizationName", org),), (("commonName", "Some CA"),)),
        "notBefore": start, "notAfter": end,
        "subjectAltName": (("DNS", cn),),
    }


class Schedule(unittest.TestCase):
    def test_limits_by_issue_date(self):
        self.assertEqual(clr.max_days_for(d(2026, 3, 14)), 398)
        self.assertEqual(clr.max_days_for(d(2026, 3, 15)), 200)
        self.assertEqual(clr.max_days_for(d(2027, 3, 14)), 200)
        self.assertEqual(clr.max_days_for(d(2027, 3, 15)), 100)
        self.assertEqual(clr.max_days_for(d(2029, 3, 15)), 47)
        self.assertEqual(clr.max_days_for(d(2035, 1, 1)), 47)

    def test_next_rule_change(self):
        self.assertEqual(clr.next_rule_change(d(2026, 12, 16)), (d(2027, 3, 15), 100))
        self.assertEqual(clr.next_rule_change(d(2028, 1, 1)), (d(2029, 3, 15), 47))
        self.assertIsNone(clr.next_rule_change(d(2030, 1, 1)))


class Assess(unittest.TestCase):
    def test_acme_issuer_is_ready(self):
        r = clr.assess(raw("Let's Encrypt", "Dec  1 00:00:00 2026 GMT", "Mar  1 00:00:00 2027 GMT"), NOW, "t")
        self.assertEqual(r["status"], "READY")
        self.assertTrue(r["automated_guess"])

    def test_short_lifetime_counts_as_automated(self):
        r = clr.assess(raw("Unknown CA", "Dec  1 00:00:00 2026 GMT", "Feb 20 00:00:00 2027 GMT"), NOW, "t")
        self.assertEqual(r["status"], "READY")

    def test_manual_yearly_cert_renewing_soon_is_act_now(self):
        r = clr.assess(raw("Big CA Inc", "Mar  1 00:00:00 2026 GMT", "Apr  2 00:00:00 2027 GMT"), NOW, "t")
        self.assertEqual(r["status"], "ACT NOW")
        self.assertEqual(r["max_days_at_next_renewal"], 200)
        self.assertEqual(r["next_renewal"], "2027-03-03")

    def test_manual_cert_renewing_late_is_at_risk(self):
        r = clr.assess(raw("Big CA Inc", "Mar  1 00:00:00 2026 GMT", "Sep  1 00:00:00 2026 GMT"),
                       d(2026, 4, 1), "t")
        self.assertEqual(r["status"], "AT RISK")

    def test_after_2027_rule_next_limit_is_100(self):
        r = clr.assess(raw("Big CA Inc", "Sep  1 00:00:00 2026 GMT", "Mar 19 00:00:00 2027 GMT"),
                       d(2027, 3, 1), "t", renew_before=1)
        self.assertEqual(r["max_days_at_next_renewal"], 100)
        self.assertEqual(r["status"], "ACT NOW")

    def test_expired(self):
        r = clr.assess(raw("Big CA Inc", "Jan  1 00:00:00 2026 GMT", "Jul  1 00:00:00 2026 GMT"), NOW, "t")
        self.assertEqual(r["status"], "EXPIRED")
        self.assertIn("expired", r["reasons"][0])

    def test_renewals_per_year(self):
        r = clr.assess(raw("Big CA Inc", "Mar  1 00:00:00 2026 GMT", "Apr  2 00:00:00 2027 GMT"), NOW, "t")
        self.assertIn("at least 1 now, 2 after your next renewal, 8 from 2029", " ".join(r["reasons"]))

    def test_private_ca_overlong_noted(self):
        r = clr.assess(raw("Corp Internal", "Jun  1 00:00:00 2026 GMT", "Jun  1 00:00:00 2028 GMT"), NOW, "t")
        self.assertIn("private CA", " ".join(r["reasons"]))


class Files(unittest.TestCase):
    def test_demo_certs(self):
        rep = clr.run([CERTS], [], NOW)
        self.assertEqual(rep["counts"], {"EXPIRED": 0, "ACT NOW": 2, "AT RISK": 1, "READY": 1})
        names = [c["name"] for c in rep["certificates"]]
        self.assertEqual(names[0], "legacy.example.org")
        self.assertEqual(names[-1], "blog.example.com")

    def test_der_file(self):
        import ssl
        with open(os.path.join(CERTS, "blog.example.com.crt"), encoding="ascii") as fh:
            der = ssl.PEM_cert_to_DER_cert(fh.read())
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "blog.der")
            with open(path, "wb") as fh:
                fh.write(der)
            rep = clr.run([path], [], NOW)
        self.assertEqual(rep["certificates"][0]["name"], "blog.example.com")

    def test_bad_file_is_an_error_not_a_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "junk.crt")
            with open(path, "w", encoding="ascii") as fh:
                fh.write("hello")
            rep = clr.run([path], [], NOW)
        self.assertEqual(len(rep["errors"]), 1)


class Cli(unittest.TestCase):
    def run_main(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = clr.main(list(args))
        return code, buf.getvalue()

    def test_text_output_and_exit_1(self):
        code, out = self.run_main(CERTS, "--now", "2026-12-16")
        self.assertEqual(code, 1)
        self.assertIn("2 act now, 1 at risk, 1 ready", out)

    def test_json(self):
        code, out = self.run_main(CERTS, "--now", "2026-12-16", "--json")
        self.assertEqual(json.loads(out)["counts"]["READY"], 1)

    def test_all_ready_exits_0(self):
        code, _ = self.run_main(os.path.join(CERTS, "blog.example.com.crt"), "--now", "2026-12-16")
        self.assertEqual(code, 0)

    def test_bad_date_exits_2(self):
        self.assertEqual(self.run_main(CERTS, "--now", "soon")[0], 2)

    def test_missing_path_exits_2(self):
        self.assertEqual(self.run_main("/nope/x.crt")[0], 2)


if __name__ == "__main__":
    unittest.main()
