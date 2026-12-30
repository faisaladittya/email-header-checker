import unittest

from email_header_checker import check_headers, parse_headers

GOOD = """From: Alice <alice@example.com>
Reply-To: alice@example.com
Return-Path: <alice@example.com>
To: bob@example.net
Subject: Hello
Date: Mon, 22 Dec 2026 10:00:00 +0600
Message-ID: <abc123@example.com>
Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass
Received: from mail.example.com by mx.example.net with ESMTPS
Received: from laptop by mail.example.com with ESMTPSA
"""

BAD = """From: Bank Support <support@realbank.example>
Reply-To: help@totally-different.example
Subject: Verify now
Authentication-Results: mx.example.net; spf=fail; dkim=fail; dmarc=fail
"""


class TestEmailHeaderChecker(unittest.TestCase):
    def test_empty_input(self):
        r = check_headers("")
        self.assertEqual(r.score, 0)
        self.assertIn("No headers", r.verdict_en)

    def test_parse_folded_lines(self):
        headers = parse_headers("Subject: long\n\tcontinued line\nFrom: a@b.example\n")
        self.assertEqual(headers["subject"], ["long continued line"])

    def test_good_headers_score_low(self):
        r = check_headers(GOOD)
        self.assertLess(r.score, 20)
        self.assertEqual(r.auth, {"spf": "pass", "dkim": "pass", "dmarc": "pass"})

    def test_received_hops_counted(self):
        self.assertEqual(check_headers(GOOD).received_count, 2)

    def test_reply_to_mismatch_flagged(self):
        r = check_headers(BAD)
        self.assertTrue(any("Reply-To" in f.en for f in r.findings))
        self.assertGreaterEqual(r.score, 50)

    def test_auth_failures_flagged(self):
        r = check_headers(BAD)
        highs = [f for f in r.findings if f.level == "high"]
        self.assertGreaterEqual(len(highs), 3)

    def test_missing_auth_results_flagged(self):
        r = check_headers("From: a@example.com\nReceived: from x by y\n")
        self.assertTrue(any("Authentication-Results" in f.en for f in r.findings))

    def test_missing_received_flagged(self):
        r = check_headers("From: a@example.com\n")
        self.assertTrue(any("Received" in f.en for f in r.findings))

    def test_bengali_verdict_present(self):
        self.assertTrue(check_headers(BAD).verdict_bn)

    def test_multiple_from_headers_flagged(self):
        raw = GOOD + "From: Mallory <mallory@evil.example>\n"
        r = check_headers(raw)
        self.assertTrue(any("More than one From" in f.en for f in r.findings))
        self.assertGreaterEqual(r.score, 30)

    def test_single_from_not_flagged_as_multiple(self):
        r = check_headers(GOOD)
        self.assertFalse(any("More than one From" in f.en for f in r.findings))

    def test_punycode_domain_flagged(self):
        raw = GOOD.replace("alice@example.com", "alice@xn--exmple-cua.example")
        r = check_headers(raw)
        self.assertTrue(any("punycode" in f.en for f in r.findings))

    def test_body_after_blank_line_ignored(self):
        headers = parse_headers("From: a@example.com\n\nFrom: fake@evil.example\n")
        self.assertEqual(headers["from"], ["a@example.com"])


if __name__ == "__main__":
    unittest.main()
