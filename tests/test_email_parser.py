import unittest

from backend.app.security.email_parser import parse_email


class TestEmailParser(unittest.TestCase):
    def test_safe_email_parsing_complete_suspicious(self):
        """TEST 1: Complete suspicious email headers, domain mismatch, urgency wording, and URL."""
        raw = b"""From: security@paypal-notice.com
To: victim@example.com
Reply-To: phisher99@gmail.com
Subject: Urgent: Your account has been suspended!
Date: Mon, 30 Nov 2026 10:00:00 +0530
Message-ID: <alert-991@paypal-notice.com>

Dear customer, immediate action required: please verify your account at https://verify-paypal.com/login
"""
        result = parse_email(raw)
        self.assertEqual(result["sender_address"], "security@paypal-notice.com")
        self.assertEqual(result["sender_domain"], "paypal-notice.com")
        self.assertEqual(result["recipient_addresses"], ["victim@example.com"])
        self.assertEqual(result["reply_to_address"], "phisher99@gmail.com")
        self.assertEqual(result["reply_to_domain"], "gmail.com")
        self.assertTrue(result["reply_to_mismatch"])
        self.assertEqual(result["subject"], "Urgent: Your account has been suspended!")
        self.assertEqual(result["date"], "Mon, 30 Nov 2026 10:00:00 +0530")
        self.assertEqual(result["message_id"], "<alert-991@paypal-notice.com>")
        self.assertEqual(result["urls"], ["https://verify-paypal.com/login"])

        signal_titles = [s["title"] for s in result["signals"]]
        self.assertIn("From and Reply-To domains differ", signal_titles)
        self.assertIn("Urgency language", signal_titles)
        self.assertIn("Sensitive-action wording", signal_titles)
        self.assertNotIn("Credential or payment wording", signal_titles)
        for sig in result["signals"]:
            self.assertIn("source", sig)
            self.assertIn("description", sig)

    def test_missing_reply_to_no_mismatch(self):
        """TEST 2: Valid From without Reply-To must NOT generate a domain mismatch finding."""
        raw = b"""From: alice@example.com
To: bob@example.com
Subject: Monthly Newsletter
Date: Mon, 30 Nov 2026 09:00:00 +0000

Hello Bob, here are the notes from our discussion.
"""
        result = parse_email(raw)
        self.assertEqual(result["sender_address"], "alice@example.com")
        self.assertEqual(result["sender_domain"], "example.com")
        self.assertIsNone(result["reply_to"])
        self.assertIsNone(result["reply_to_address"])
        self.assertIsNone(result["reply_to_domain"])
        self.assertFalse(result["reply_to_mismatch"])
        self.assertEqual(result["domain_comparison"]["status"], "insufficient_data")
        self.assertIn("Insufficient sender information", result["domain_comparison"]["message"])

        signal_titles = [s["title"] for s in result["signals"]]
        self.assertNotIn("From and Reply-To domains differ", signal_titles)

    def test_normal_email_no_suspicious_language(self):
        """TEST 3: Normal email prose (including substrings like embankment/repayment) triggers zero findings."""
        raw = b"""From: colleague@university.edu
To: student@university.edu
Reply-To: colleague@university.edu
Subject: Friday seminar room update
Date: Mon, 30 Nov 2026 09:30:00 +0000

Hi team,
We will walk along the river embankment before discussing the thesis repayment model in room 204.
Best regards,
Prof. Rao
"""
        result = parse_email(raw)
        self.assertFalse(result["reply_to_mismatch"])
        self.assertEqual(result["domain_comparison"]["status"], "match")
        self.assertEqual(result["urls"], [])
        self.assertEqual(result["signals"], [])

    def test_multiple_urls_deduplication_and_query_params(self):
        """TEST 4: Extracts multiple unique URLs with query parameters and deduplicates repeats."""
        raw = b"""From: updates@example.org
To: user@example.org
Subject: Reference links

Link one: https://portal.example.org/auth?next=profile&id=12
Link two: https://docs.example.org/guide.
Duplicate link one: https://PORTAL.example.org/auth?next=profile&id=12
Link three (parens): (https://status.example.org/incidents?page=2)
Duplicate plain slash: https://docs.example.org/guide
"""
        result = parse_email(raw)
        self.assertEqual(len(result["urls"]), 3)
        self.assertEqual(
            result["urls"],
            [
                "https://portal.example.org/auth?next=profile&id=12",
                "https://docs.example.org/guide",
                "https://status.example.org/incidents?page=2",
            ],
        )

    def test_html_anchor_extraction_ignores_tracking_assets(self):
        """TEST 5: Extracts HTML anchor hrefs while stripping scripts/styles and ignoring tracking images/xmlns."""
        raw = b"""From: info@test.com
Subject: Review Request
Content-Type: text/html; charset=utf-8

<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
  <head>
    <style>body { background-image: url('https://cdn.example.org/bg.png'); }</style>
    <link rel="stylesheet" href="https://cdn.example.org/main.css" />
  </head>
  <body>
    <script>var hidden = "https://tracker.example.org/script-url";</script>
    <p>Please open <a href="http://example.org/verify?step=1&amp;ref=mail">our verification page</a>.</p>
    <img src="https://tracker.example.org/pixel.png" alt="pixel" />
  </body>
</html>
"""
        result = parse_email(raw)
        self.assertEqual(result["urls"], ["http://example.org/verify?step=1&ref=mail"])

    def test_multipart_email_across_mime_parts(self):
        """Supports URLs split across text/plain and text/html MIME parts with deduplication."""
        raw = b"""From: mailer@shop-alerts.example
To: buyer@example.com
Subject: =?UTF-8?B?T3JkZXIgU3VtbWFyeQ==?=
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="b123"

--b123
Content-Type: text/plain; charset=utf-8

View order: https://orders.example.com/view?id=55
--b123
Content-Type: text/html; charset=utf-8

<p>View order: <a href="https://orders.example.com/view?id=55">Order</a> or
<a href="https://support.example.com/help">Support</a></p>
--b123--
"""
        result = parse_email(raw)
        self.assertEqual(result["subject"], "Order Summary")
        self.assertEqual(
            result["urls"],
            [
                "https://orders.example.com/view?id=55",
                "https://support.example.com/help",
            ],
        )

    def test_missing_headers_handled_gracefully(self):
        """TEST 6: Email missing Subject, Date, and From does not crash or invent header fields."""
        raw = b"\n\nUrgent action required: review https://example.org/notice"
        result = parse_email(raw)
        self.assertIsNone(result["from"])
        self.assertIsNone(result["sender_address"])
        self.assertIsNone(result["sender_domain"])
        self.assertIsNone(result["subject"])
        self.assertIsNone(result["date"])
        self.assertIsNone(result["reply_to"])
        self.assertFalse(result["reply_to_mismatch"])
        self.assertEqual(result["domain_comparison"]["status"], "insufficient_data")
        self.assertEqual(result["urls"], ["https://example.org/notice"])

        # Also check body starting directly with "Urgent: ..." without RFC headers
        prose_only = b"Urgent: verify your account now at https://example.org/check"
        prose_result = parse_email(prose_only)
        self.assertIsNone(prose_result["from"])
        self.assertEqual(prose_result["urls"], ["https://example.org/check"])

    def test_encoded_sender_and_malformed_address(self):
        """Decodes RFC 2047 sender names and refuses mismatch if From address is malformed."""
        raw = b"""From: =?UTF-8?Q?Service_Desk?= <desk@company.com>
To: Alice <alice@example.org>, bob@example.org
Reply-To: desk@company.com
Subject: =?UTF-8?B?UmVwb3J0IFJlYWR5?=

Download your report.
"""
        result = parse_email(raw)
        self.assertEqual(result["sender_name"], "Service Desk")
        self.assertEqual(result["sender_address"], "desk@company.com")
        self.assertEqual(result["recipient_addresses"], ["alice@example.org", "bob@example.org"])
        self.assertEqual(result["subject"], "Report Ready")
        self.assertFalse(result["reply_to_mismatch"])

        malformed = b"""From: Unknown Sender
Reply-To: external@gmail.com

Simple note.
"""
        malformed_result = parse_email(malformed)
        self.assertIsNone(malformed_result["sender_domain"])
        self.assertFalse(malformed_result["reply_to_mismatch"])
        self.assertEqual(malformed_result["domain_comparison"]["status"], "insufficient_data")


if __name__ == "__main__":
    unittest.main()
