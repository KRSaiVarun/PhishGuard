import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from phishguard.analyzer import domain_ssl, scan_url, urlhaus
from phishguard.email_scan import scan_email
from phishguard.features import normalize_url
from phishguard.ioc import build_ioc, identify_indicator, normalize_indicator
from phishguard.model import load_model
from phishguard.report import save_report


class IndicatorTests(unittest.TestCase):
    def test_normalize_rejects_non_http_schemes(self):
        with self.assertRaises(ValueError):
            normalize_url("ftp://example.com/file")

    def test_normalize_rejects_invalid_port(self):
        with self.assertRaises(ValueError):
            normalize_url("https://example.com:bad")

    def test_ioc_normalizes_domain_and_ip(self):
        self.assertEqual(normalize_indicator("Example.COM."), "example.com")
        self.assertEqual(normalize_indicator("2001:db8::1"), "2001:db8::1")
        self.assertEqual(identify_indicator("https://example.com"), "url")
        self.assertEqual(build_ioc("analyst@example.com", "test")["type"], "email")


class RiskAssessmentTests(unittest.TestCase):
    @patch("phishguard.analyzer.domain_ssl", return_value={"host": "example.com", "dns": [], "ssl": None, "notes": []})
    def test_unavailable_intelligence_does_not_increase_score(self, _network):
        with patch("phishguard.analyzer.urlhaus", return_value={"available": False, "error": "timeout"}):
            with_intel = scan_url("http://example.com", do_intel=True, do_network=False)
        without_intel = scan_url("http://example.com", do_intel=False, do_network=False)
        self.assertEqual(with_intel["risk_score"], without_intel["risk_score"])
        self.assertNotEqual(with_intel["verdict"], "HIGH")

    @patch("phishguard.analyzer.domain_ssl", return_value={"host": "example.com", "dns": [], "ssl": None, "notes": []})
    @patch("phishguard.analyzer.urlhaus", return_value={
        "available": True, "source": "URLhaus", "confirmed_match": True, "url_status": "online"
    })
    def test_confirmed_threat_intelligence_match_is_high_priority(self, _intel, _network):
        result = scan_url("https://example.com", do_intel=True, do_network=False)
        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(result["indicator"]["status"], "confirmed_malicious")

    def test_sensitive_query_is_not_submitted_to_urlhaus(self):
        with patch("phishguard.analyzer.requests.post") as post:
            result = urlhaus("https://example.com/reset?token=private")
        post.assert_not_called()
        self.assertTrue(result["skipped"])

    @patch("phishguard.analyzer.socket.getaddrinfo", return_value=[
        (2, 1, 6, "", ("127.0.0.1", 0))
    ])
    def test_private_dns_result_prevents_active_tls_check(self, _dns):
        result = domain_ssl("https://localhost")
        self.assertFalse(result["dns"])
        self.assertIsNone(result["ssl"])
        self.assertIn("private", result["notes"][0])


class ReportAndEmailTests(unittest.TestCase):
    def test_report_redacts_sensitive_url_parameters_and_email_local_part(self):
        report_data = {
            "url": "https://example.com/reset?token=abc&campaign=demo",
            "from": "alice@example.com",
            "subject": "Reset token=abc contact alice@example.com",
        }
        with tempfile.TemporaryDirectory() as directory:
            import os
            old_cwd = Path.cwd()
            try:
                os.chdir(directory)
                report_path = save_report(report_data)
                saved = json.loads(Path(report_path).read_text(encoding="utf-8"))
            finally:
                os.chdir(old_cwd)
        self.assertIn("token=%5BREDACTED%5D", saved["url"])
        self.assertIn("a***@example.com", saved["from"])
        self.assertIn("campaign=demo", saved["url"])
        self.assertIn("token=[REDACTED]", saved["subject"])
        self.assertIn("a***@example.com", saved["subject"])

    def test_email_analysis_does_not_render_html_or_execute_attachments(self):
        message = b"""From: Billing <sender@example.com>
To: analyst@example.net
Subject: Urgent: verify your account
Authentication-Results: mx.example; spf=fail; dkim=pass; dmarc=fail
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<form action="https://example.com/login"><img src="https://example.com/pixel"></form>
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.eml"
            path.write_bytes(message)
            result = scan_email(path, do_intel=False, do_network=False)
        self.assertEqual(result["html_indicators"]["forms"], 1)
        self.assertEqual(result["html_indicators"]["remote_images"], 1)
        self.assertFalse(result["html_indicators"]["active_content_executed"])
        self.assertIn("fail", result["authentication_results"]["spf"])
        self.assertTrue(result["flags"])

    def test_related_authentication_failures_are_counted_once(self):
        messages = [
            b"From: sender@example.com\nAuthentication-Results: mx; spf=fail\n\nMessage",
            b"From: sender@example.com\nAuthentication-Results: mx; spf=fail; dmarc=fail\n\nMessage",
        ]
        results = []
        with tempfile.TemporaryDirectory() as directory:
            for index, content in enumerate(messages):
                path = Path(directory) / f"auth-{index}.eml"
                path.write_bytes(content)
                results.append(scan_email(path, do_intel=False, do_network=False))
        self.assertEqual(results[0]["risk_score"], results[1]["risk_score"])
        self.assertEqual(results[0]["risk_score"], 15)


class ModelCompatibilityTests(unittest.TestCase):
    def test_incompatible_model_has_recovery_guidance(self):
        with patch("phishguard.model.MODEL") as model_path:
            model_path.exists.return_value = True
            with patch("phishguard.model.joblib.load", side_effect=TypeError("incompatible pickle")):
                with self.assertRaisesRegex(RuntimeError, "pinned dependencies"):
                    load_model()


if __name__ == "__main__":
    unittest.main()
