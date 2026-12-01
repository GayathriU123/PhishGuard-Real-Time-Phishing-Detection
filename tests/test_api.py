import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.requests import Request

from backend.app import database
from backend.app.api import routes
from backend.app.schemas import EmailScanRequest, ReviewRequest, URLScanRequest
from backend.app.services import model_runtime
from backend.app.services.model_runtime import model_card
from backend.app.services.scanner import build_case, evaluate_email, evaluate_url
from backend.app.services.threat_intel import feed_status


class TestAPIWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls._orig_db_path = database.DATABASE_PATH
        cls._orig_model_path = model_runtime.MODEL_PATH
        cls._orig_report_path = model_runtime.REPORT_PATH
        database.DATABASE_PATH = Path(cls._tmpdir.name) / "test_phishguard.sqlite3"
        model_runtime.MODEL_PATH = Path(cls._tmpdir.name) / "url_model.joblib"
        model_runtime.REPORT_PATH = Path(cls._tmpdir.name) / "model-evaluation.json"
        if cls._orig_model_path.is_file():
            shutil.copy2(cls._orig_model_path, model_runtime.MODEL_PATH)
        if cls._orig_report_path.is_file():
            shutil.copy2(cls._orig_report_path, model_runtime.REPORT_PATH)
        model_runtime._load_artifact.cache_clear()
        database.init_db()

    @classmethod
    def tearDownClass(cls):
        database.DATABASE_PATH = cls._orig_db_path
        model_runtime.MODEL_PATH = cls._orig_model_path
        model_runtime.REPORT_PATH = cls._orig_report_path
        model_runtime._load_artifact.cache_clear()
        cls._tmpdir.cleanup()

    @staticmethod
    def _make_upload_request(payload: bytes) -> Request:
        delivered = False

        async def receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": payload, "more_body": False}
            return {"type": "http.disconnect"}

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/scan/email/upload",
            "headers": [(b"content-type", b"application/octet-stream")],
        }
        return Request(scope, receive)

    def test_evaluate_url_and_case_lifecycle(self):
        url = "https://www.google.com/search?q=cybersecurity"
        eval_result = evaluate_url(url)
        self.assertIn("verdict", eval_result)
        self.assertIn("risk_band", eval_result)
        self.assertIn("features", eval_result)

        case = build_case("url", eval_result, eval_result["model"].get("model_version"))
        saved = database.create_case(case)
        self.assertEqual(saved["id"], case["id"])

        fetched = database.get_case(saved["id"])
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched["id"], saved["id"])

    def test_review_case_workflow(self):
        url = "https://test-analyst-review.example.org/verify"
        eval_result = evaluate_url(url)
        case = build_case("url", eval_result, eval_result["model"].get("model_version"))
        saved = database.create_case(case)

        reviewed = database.review_case(
            saved["id"],
            decision="confirmed_phishing",
            reason="Deceptive brand imitation confirmed via manual review.",
        )
        self.assertIsNotNone(reviewed)
        self.assertEqual(reviewed["review_status"], "reviewed")
        self.assertEqual(reviewed["verdict"], "likely_phishing")
        self.assertEqual(len(reviewed["timeline"]), 1)

    def test_complete_suspicious_email_and_persistence(self):
        """TEST 1 & TEST 8: Evaluate suspicious email, persist in SQLite, list, and reopen identically."""
        raw_text = (
            "From: security@paypal-notice.com\n"
            "To: victim@example.com\n"
            "Reply-To: phisher99@gmail.com\n"
            "Subject: Urgent: Your account has been suspended!\n"
            "Date: Mon, 30 Nov 2026 10:00:00 +0530\n\n"
            "Urgent action required: please verify your account at https://verify-paypal.com/login\n"
        )
        response = routes.scan_email(EmailScanRequest(content=raw_text))
        case = response["case"]
        details = case["details"]

        self.assertEqual(details["email"]["sender_address"], "security@paypal-notice.com")
        self.assertEqual(details["email"]["recipient_addresses"], ["victim@example.com"])
        self.assertEqual(details["email"]["reply_to_address"], "phisher99@gmail.com")
        self.assertTrue(details["email"]["reply_to_mismatch"])
        self.assertEqual(details["email"]["subject"], "Urgent: Your account has been suspended!")
        self.assertEqual(details["email"]["date"], "Mon, 30 Nov 2026 10:00:00 +0530")
        self.assertEqual(len(details["urls"]), 1)
        self.assertEqual(details["urls"][0]["url_display"], "https://verify-paypal.com/login")

        evidence_titles = [e["title"] for e in details["evidence"]]
        self.assertIn("From and Reply-To domains differ", evidence_titles)
        self.assertIn("Urgency language", evidence_titles)
        self.assertIn("Sensitive-action wording (URL)", evidence_titles)
        self.assertTrue(any("Supervised URL model estimate" in t for t in evidence_titles))

        # Reopen from Cases History / Case Detail API
        listing = routes.get_cases(limit=50, offset=0, verdict=None, review_status=None)
        self.assertTrue(any(item["id"] == case["id"] for item in listing["items"]))

        reopened = routes.get_case(case["id"])["case"]
        self.assertEqual(reopened["id"], case["id"])
        self.assertEqual(reopened["verdict"], case["verdict"])
        self.assertEqual(reopened["risk_band"], case["risk_band"])
        self.assertEqual(
            json.dumps(reopened["details"], sort_keys=True),
            json.dumps(case["details"], sort_keys=True),
        )

    def test_zero_url_email_no_model_or_url_claims(self):
        """Emails with 0 URLs must not emit URL findings or fabricate supervised URL model estimates."""
        raw_bytes = (
            b"From: sender@company.com\n"
            b"To: colleague@company.com\n"
            b"Subject: Meeting notes\n"
            b"Date: Mon, 30 Nov 2026 11:00:00 +0530\n\n"
            b"Thanks for attending today's engineering sync.\n"
        )
        result = evaluate_email(raw_bytes)
        self.assertEqual(result["verdict"], "no_known_threat")
        self.assertEqual(result["risk_band"], "low")
        self.assertEqual(result["urls"], [])
        self.assertEqual(result["evidence"], [])
        self.assertEqual(result["model_status"], "not_evaluated")

    def test_eml_upload_matches_paste_scan(self):
        """TEST 7: Uploading a .eml file gives the same parsing & URL analysis behavior as pasted text."""
        eml_bytes = (
            b"From: billing-notice@example-alerts.com\r\n"
            b"To: user@example.com\r\n"
            b"Subject: Action Required\r\n"
            b"Date: Mon, 30 Nov 2026 10:15:00 +0000\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b"<html><body><p>Check details at "
            b"<a href=\"https://portal.example-alerts.com/login?ref=eml\">here</a></p></body></html>"
        )
        paste_case = routes.scan_email(EmailScanRequest(content=eml_bytes.decode("utf-8")))["case"]
        coro = routes.scan_email_upload(self._make_upload_request(eml_bytes))
        try:
            coro.send(None)
        except StopIteration as stop:
            upload_case = stop.value["case"]
        else:
            coro.close()
            self.fail("Expected scan_email_upload coroutine to complete in one step.")

        self.assertEqual(upload_case["verdict"], paste_case["verdict"])
        self.assertEqual(upload_case["risk_band"], paste_case["risk_band"])
        self.assertEqual(upload_case["details"]["email"], paste_case["details"]["email"])
        self.assertEqual(len(upload_case["details"]["urls"]), 1)
        self.assertEqual(
            upload_case["details"]["urls"][0]["url_display"],
            paste_case["details"]["urls"][0]["url_display"],
        )

    def test_untrained_model_does_not_fabricate_scores(self):
        """When no trained model artifact is available, no model scores are fabricated."""
        missing_path = Path(self._tmpdir.name) / "nonexistent_model.joblib"
        raw_bytes = (
            b"From: user@example.com\n"
            b"Subject: Link check\n\n"
            b"Visit https://example.org/info\n"
        )
        with patch("backend.app.services.model_runtime.MODEL_PATH", missing_path):
            result = evaluate_email(raw_bytes)
        self.assertEqual(result["model_status"], "not_trained")
        self.assertEqual(len(result["urls"]), 1)
        self.assertIsNone(result["urls"][0]["model"]["score"])
        self.assertEqual(result["urls"][0]["model"]["status"], "not_trained")

    def test_feed_status_contract(self):
        status = feed_status()
        self.assertIn("provider", status)
        self.assertIn("status", status)

    def test_threat_intel_lookup_endpoint(self):
        hit = routes.lookup_threat_intel(
            URLScanRequest(url="https://paypal.account-verify.security-notice.com/login?id=892")
        )
        self.assertEqual(hit["status"], "available")
        self.assertTrue(hit["matched"])

        miss = routes.lookup_threat_intel(URLScanRequest(url="https://www.google.com/"))
        self.assertFalse(miss["matched"])

    def test_model_card_contract(self):
        card = model_card()
        self.assertIn("status", card)
        self.assertIn("features", card)
        self.assertEqual(len(card["features"]), 16)
        if card["status"] == "available":
            metrics = card["metrics"]
            self.assertGreater(metrics.get("test_positives", 0), 0)
            self.assertGreater(metrics.get("test_negatives", 0), 0)
            self.assertIn("pr_auc", metrics)

    def test_operational_metrics(self):
        metrics = database.operational_metrics()
        self.assertIn("total_scans", metrics)
        self.assertIn("pending_reviews", metrics)

    def test_review_queue_feedback_retrains_and_updates_future_predictions(self):
        """Review decisions (confirmed_phishing / false_positive) retrain model and shift future scores."""
        target_url = "https://portal-account-help.example.org/login"
        initial = routes.scan_url(URLScanRequest(url=target_url))["case"]
        score_before = float(initial["details"]["model"]["score"])
        version_before = initial["model_version"]

        # Uncertain decision must NOT retrain or modify model weights
        uncertain_resp = routes.review_case(
            initial["id"],
            ReviewRequest(
                decision="needs_more_evidence",
                reason="Escalating for additional registrar verification before labeling.",
            ),
        )
        self.assertEqual(uncertain_resp["model_update"]["status"], "skipped")
        self.assertEqual(model_card()["model_version"], version_before)

        # Confirmed phishing review MUST retrain and increase future phishing probability on that pattern
        confirmed_resp = routes.review_case(
            initial["id"],
            ReviewRequest(
                decision="confirmed_phishing",
                reason="Confirmed credential harvesting kit targeting university accounts.",
            ),
        )
        update_phish = confirmed_resp["model_update"]
        self.assertEqual(update_phish["status"], "retrained")
        self.assertGreaterEqual(update_phish["confirmed_phishing_samples"], 1)
        self.assertIn("-feedback", update_phish["model_version"])

        after_phish = routes.scan_url(URLScanRequest(url=target_url))["case"]
        score_after_phish = float(after_phish["details"]["model"]["score"])
        self.assertGreater(score_after_phish, score_before)

        # Overriding the same case as false_positive flips its audited label to 0 and reduces risk score
        fp_resp = routes.review_case(
            initial["id"],
            ReviewRequest(
                decision="false_positive",
                reason="Verified legitimate internal sandbox training portal.",
            ),
        )
        update_fp = fp_resp["model_update"]
        self.assertEqual(update_fp["status"], "retrained")
        self.assertGreaterEqual(update_fp["false_positive_samples"], 1)
        self.assertNotEqual(update_fp["model_version"], update_phish["model_version"])

        after_fp = routes.scan_url(URLScanRequest(url=target_url))["case"]
        score_after_fp = float(after_fp["details"]["model"]["score"])
        self.assertLess(score_after_fp, score_after_phish)

        # Verify immutable audit log captured model retrain events
        conn = sqlite3.connect(database.DATABASE_PATH)
        retrain_audits = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'model_retrained_from_feedback'"
        ).fetchone()[0]
        conn.close()
        self.assertGreaterEqual(retrain_audits, 2)

        # Explicit /model/retrain endpoint works identically
        manual_retrain = routes.trigger_model_retrain()
        self.assertEqual(manual_retrain["model_update"]["status"], "retrained")
        self.assertEqual(
            manual_retrain["model_card"]["model_version"],
            manual_retrain["model_update"]["model_version"],
        )


if __name__ == "__main__":
    unittest.main()
