import json
import time
import tempfile
from datetime import date, datetime, timedelta, timezone as dt_timezone
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from django.test import SimpleTestCase
from django.urls import Resolver404, resolve
from rest_framework.test import APIRequestFactory

from . import lighthouse_service, services, url_security
from . import views
from .analytics import calculate_report_analytics, parse_analytics_filters
from .models import ScanReport
from .serializers import ScanReportSerializer
from .url_security import UnsafeURLError
from websites.models import Website


def dns_result(address):
    return [(2, 1, 6, "", (address, 443))]


class URLValidationTests(SimpleTestCase):
    @patch("scanner.url_security.socket.getaddrinfo")
    def test_public_hostname_is_accepted(self, getaddrinfo):
        getaddrinfo.return_value = dns_result("93.184.216.34")
        normalized, addresses = url_security.validate_public_url("https://example.org/path#section")
        self.assertEqual(normalized, "https://example.org/path")
        self.assertEqual(str(next(iter(addresses))), "93.184.216.34")

    def test_localhost_and_private_ip_are_rejected(self):
        for url in ("http://localhost/", "http://127.0.0.1/", "http://[::1]/"):
            with self.subTest(url=url), self.assertRaises(UnsafeURLError):
                url_security.validate_public_url(url)

    @patch("scanner.url_security.socket.getaddrinfo")
    def test_hostname_resolving_to_private_ip_is_rejected(self, getaddrinfo):
        getaddrinfo.return_value = dns_result("10.20.30.40")
        with self.assertRaises(UnsafeURLError):
            url_security.validate_public_url("https://private.example.org/")

    @patch("scanner.url_security.socket.getaddrinfo")
    @patch("scanner.url_security.requests.Session")
    def test_redirect_to_private_destination_is_blocked(self, session_class, getaddrinfo):
        getaddrinfo.return_value = dns_result("93.184.216.34")
        response = Mock()
        response.is_redirect = True
        response.is_permanent_redirect = False
        response.headers = {"Location": "http://127.0.0.1/admin"}
        session_class.return_value.get.return_value = response

        with self.assertRaises(UnsafeURLError):
            url_security.safe_request("https://example.org/")

        response.close.assert_called_once()

    @patch("scanner.url_security.socket.getaddrinfo")
    @patch("scanner.url_security.requests.Session")
    def test_safe_request_captures_peer_certificate_after_verified_tls(self, session_class, getaddrinfo):
        getaddrinfo.return_value = dns_result("93.184.216.34")
        response = Mock()
        response.is_redirect = False
        response.is_permanent_redirect = False
        response.headers = {}
        response.raw.connection.sock.getpeercert.return_value = {"notAfter": "Dec 31 23:59:59 2030 GMT"}
        session_class.return_value.get.return_value = response

        result = url_security.safe_request("https://example.org/", read_body=False, capture_tls=True)

        self.assertTrue(result._webguard_tls["verified"])
        self.assertEqual(result._webguard_tls["certificate"]["notAfter"], "Dec 31 23:59:59 2030 GMT")
        self.assertNotIn("verify", session_class.return_value.get.call_args.kwargs)

    @patch("scanner.url_security.socket.getaddrinfo")
    @patch("scanner.url_security.requests.Session")
    def test_response_body_is_limited(self, session_class, getaddrinfo):
        getaddrinfo.return_value = dns_result("93.184.216.34")
        response = Mock()
        response.is_redirect = False
        response.is_permanent_redirect = False
        response.headers = {}
        response.iter_content.return_value = [b"1234", b"5678"]
        session_class.return_value.get.return_value = response

        with self.assertRaises(UnsafeURLError):
            url_security.safe_request("https://example.org/", max_bytes=6)

        response.close.assert_called_once()


class LighthouseSafetyTests(SimpleTestCase):
    @patch("scanner.lighthouse_service.shutil.which")
    def test_command_is_an_argument_list_for_windows_shim(self, which):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shim_dir = root / "npm"
            cli = root / "node_modules" / "lighthouse" / "cli" / "index.js"
            shim_dir.mkdir()
            cli.parent.mkdir(parents=True)
            cli.write_text("", encoding="utf-8")
            shim = shim_dir / "lighthouse.cmd"
            shim.write_text("", encoding="utf-8")
            node = root / "node.exe"
            node.write_text("", encoding="utf-8")
            which.side_effect = lambda name: str(shim if name in {"lighthouse", "lighthouse.cmd"} else node if name == "node" else "")

            argv = lighthouse_service._lighthouse_command("https://example.org/a;echo bad", root / "report.json")

            self.assertEqual(argv[0], str(node))
            self.assertEqual(argv[1], str(cli))
            self.assertIn("https://example.org/a;echo bad", argv)
            self.assertIsInstance(argv, list)

    def test_missing_lighthouse_score_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            report.write_text(json.dumps({"categories": {"performance": {}}, "audits": {}}), encoding="utf-8")
            self.assertIn("error", lighthouse_service.extract_lighthouse_metrics(report))

    def test_extracts_accessibility_score_issues_and_weight_priority(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            report.write_text(json.dumps({
                "categories": {
                    "performance": {"score": 0.91},
                    "accessibility": {"score": 0.72, "auditRefs": [
                        {"id": "high-issue", "weight": 12},
                        {"id": "medium-issue", "weight": 5},
                        {"id": "low-issue", "weight": 1},
                        {"id": "passing", "weight": 20},
                    ]},
                },
                "audits": {
                    "high-issue": {"score": 0, "title": "High title", "description": "High description", "details": {"items": [{"node": "button"}]}},
                    "medium-issue": {"score": 0, "title": "Medium title", "description": "Medium description"},
                    "low-issue": {"score": 0, "title": "Low title", "description": "Low description"},
                    "passing": {"score": 1, "title": "Passing"},
                },
            }), encoding="utf-8")

            result = lighthouse_service.extract_lighthouse_metrics(report)

        self.assertEqual(result["performance_score"], 91)
        accessibility = result["accessibility"]
        self.assertEqual(accessibility["accessibility_score"], 72)
        self.assertEqual(accessibility["issue_counts"], {"total": 3, "high": 1, "medium": 1, "low": 1})
        self.assertEqual(accessibility["issues"][0]["details"]["items"][0]["node"], "button")
        self.assertIn("not an official Lighthouse severity", accessibility["priority_note"])

    def test_missing_or_malformed_accessibility_data_has_no_fake_score(self):
        self.assertIn("error", lighthouse_service.extract_accessibility_results({}, {}))
        result = lighthouse_service.extract_accessibility_results(
            {"accessibility": {"score": 0.8, "auditRefs": None}}, {}
        )
        self.assertEqual(result["accessibility_score"], 80)
        self.assertIn("error", result)

    @patch("scanner.lighthouse_service.validate_public_url", return_value=("https://example.org/", set()))
    @patch("scanner.lighthouse_service.safe_request")
    @patch("scanner.lighthouse_service._lighthouse_command", return_value=["lighthouse", "https://example.org/"])
    @patch("scanner.lighthouse_service.subprocess.run")
    def test_subprocess_uses_shell_false_and_reports_nonzero_exit(
        self, run, _command, safe_request, _validate
    ):
        response = Mock(url="https://example.org/")
        safe_request.return_value = response
        run.return_value = Mock(returncode=1, stderr="failed", stdout="")

        result = lighthouse_service.run_lighthouse("https://example.org/")

        self.assertIn("error", result)
        self.assertEqual(run.call_args.kwargs["shell"], False)
        self.assertEqual(run.call_args.args[0], ["lighthouse", "https://example.org/"])
        response.close.assert_called_once()


class SecurityAnalyzerTests(SimpleTestCase):
    def make_response(self, *, url="https://example.org/", headers=None, cookies=None, tls=True):
        response = Mock()
        response.url = url
        response.headers = headers or {}
        response.raw.headers.getlist.return_value = cookies or []
        response._webguard_tls = {
            "verified": tls,
            "url": url if tls else None,
            "certificate": {
                "notAfter": time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(time.time() + 60 * 86400)),
                "issuer": ((("commonName", "Example CA"),),),
                "subject": ((("commonName", "example.org"),),),
            } if tls else None,
        }
        return response

    @patch("scanner.services.validate_public_url", side_effect=lambda url: (url, set()))
    @patch("scanner.services.safe_request")
    def test_verified_tls_and_all_present_checks_score_100(self, safe_request, _validate):
        headers = {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        }
        safe_request.return_value = self.make_response(headers=headers, cookies=["sid=secret; Secure; HttpOnly; SameSite=Lax"])

        result = services.analyze_website_security("https://example.org/")

        self.assertEqual(result["security_score"], 100)
        self.assertEqual(result["total_issues"], 0)
        self.assertTrue(result["ssl_certificate"]["certificate_valid"])
        self.assertIsNotNone(result["ssl_certificate"]["expiry_date"])
        self.assertTrue(safe_request.call_args.kwargs["capture_tls"])
        self.assertEqual(result["checks"]["cookies"]["cookies_checked"], 1)

    @patch("scanner.services.validate_public_url", side_effect=lambda url: (url, set()))
    @patch("scanner.services.safe_request")
    def test_missing_headers_and_cookie_flags_create_product_priority_issues(self, safe_request, _validate):
        safe_request.return_value = self.make_response(headers={}, cookies=["sid=secret"])

        result = services.analyze_website_security("https://example.org/")

        self.assertGreater(result["total_issues"], 0)
        self.assertGreater(result["issue_counts"]["high"], 0)
        self.assertGreater(result["issue_counts"]["medium"], 0)
        self.assertGreater(result["issue_counts"]["low"], 0)
        self.assertTrue(all(issue["recommended_fix"] for issue in result["issues"]))
        self.assertIn("not official security classifications", result["priority_note"])
        expected = max(0, 100 - sum(issue["deduction"] for issue in result["issues"]))
        self.assertEqual(result["security_score"], expected)

    @patch("scanner.services.validate_public_url", side_effect=lambda url: (url, set()))
    @patch("scanner.services.safe_request")
    def test_timeout_produces_partial_results_and_no_score(self, safe_request, _validate):
        safe_request.side_effect = requests.exceptions.Timeout("timed out")

        result = services.analyze_website_security("https://example.org/")

        self.assertIsNone(result["security_score"])
        self.assertEqual(result["security_status"], "unavailable")
        self.assertIsNone(result["ssl_certificate"]["https_available"])
        self.assertIn("error", result)

    @patch("scanner.services.validate_public_url", side_effect=lambda url: (url, set()))
    @patch("scanner.services.safe_request")
    def test_http_headers_can_be_reported_when_https_probe_times_out(self, safe_request, _validate):
        response = self.make_response(url="http://example.org/", tls=False)
        safe_request.side_effect = [response, requests.exceptions.Timeout("timed out")]

        result = services.analyze_website_security("http://example.org/")

        self.assertEqual(result["security_status"], "partial")
        self.assertIsNone(result["security_score"])
        self.assertTrue(result["checks"]["http_headers"]["available"])
        self.assertIsNone(result["ssl_certificate"]["https_available"])

    @patch("scanner.services.validate_public_url", side_effect=lambda url: (url, set()))
    @patch("scanner.services.safe_request", side_effect=requests.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED"))
    def test_invalid_certificate_is_reported_without_inventing_expiry(self, _safe_request, _validate):
        result = services.analyze_website_security("https://example.org/")

        self.assertFalse(result["ssl_certificate"]["certificate_valid"])
        self.assertIsNone(result["ssl_certificate"]["expiry_date"])
        self.assertIsNone(result["security_score"])
        self.assertEqual(result["issues"][0]["priority"], "High")
        self.assertEqual(result["issues"][0]["id"], "invalid_certificate")


class OverallHealthScoreTests(SimpleTestCase):
    def complete_data(self, *, performance=92, seo_checks=None, accessibility=84, security=76):
        return {
            "performance_results": {"performance_score": performance},
            "seo_results": {"seo_checks": seo_checks or {
                "title_present": True,
                "description_present": True,
                "h1_present": False,
                "canonical_present": True,
            }},
            "accessibility_results": {"accessibility_score": accessibility},
            "security_results": {"security_score": security},
        }

    def calculate(self, **kwargs):
        return services.calculate_overall_health(**kwargs)

    def test_complete_report_uses_equal_25_percent_weights(self):
        result = self.calculate(**self.complete_data())
        self.assertEqual(result["categories_included"], 4)
        self.assertEqual(result["calculation_status"], "complete")
        self.assertEqual(result["overall_score"], 82)
        self.assertEqual(result["health_status"], "Good")
        self.assertEqual(result["category_scores"]["performance"]["applied_weight_percent"], 25)
        self.assertAlmostEqual(
            sum(item["contribution_points"] for item in result["category_scores"].values()),
            81.75,
        )

    def test_partial_report_averages_only_valid_categories_and_lists_missing(self):
        data = self.complete_data(accessibility=None)
        data["accessibility_results"] = {"error": "Lighthouse accessibility score unavailable"}
        result = self.calculate(**data)
        self.assertEqual(result["overall_score"], 81)
        self.assertEqual(result["categories_included"], 3)
        self.assertEqual(result["result_label"], "PARTIAL")
        self.assertEqual(result["category_scores"]["performance"]["applied_weight_percent"], 33.33)
        self.assertEqual(result["unavailable_categories"][0]["category"], "accessibility")

    def test_zero_category_score_is_valid_and_not_treated_as_missing(self):
        result = self.calculate(
            performance_results={"performance_score": 0},
            seo_results={},
            accessibility_results={},
            security_results={},
        )
        self.assertEqual(result["overall_score"], 0)
        self.assertEqual(result["categories_included"], 1)
        self.assertEqual(result["category_scores"]["performance"]["score"], 0)
        self.assertEqual(result["health_status"], "Poor")

    def test_no_available_categories_returns_unavailable_not_zero(self):
        result = self.calculate(
            performance_results={}, seo_results={}, accessibility_results={}, security_results={}
        )
        self.assertIsNone(result["overall_score"])
        self.assertEqual(result["categories_included"], 0)
        self.assertEqual(result["calculation_status"], "unavailable")
        self.assertEqual(len(result["unavailable_categories"]), 4)

    def test_seo_requires_all_four_boolean_checks(self):
        seo = {"seo_checks": {"title_present": True, "description_present": True, "h1_present": False}}
        result = self.calculate(
            performance_results={}, seo_results=seo, accessibility_results={}, security_results={}
        )
        self.assertIsNone(result["category_scores"]["seo"]["score"])
        seo["seo_checks"]["canonical_present"] = 1
        result = self.calculate(
            performance_results={}, seo_results=seo, accessibility_results={}, security_results={}
        )
        self.assertIsNone(result["category_scores"]["seo"]["score"])

    def test_malformed_scores_and_analyzer_errors_are_unavailable(self):
        result = self.calculate(
            performance_results={"performance_score": "90"},
            seo_results={"error": "SEO request failed", "seo_checks": {name: True for name in services.SEO_HEALTH_CHECKS}},
            accessibility_results={"accessibility_score": 101},
            security_results={"security_score": True},
        )
        self.assertIsNone(result["overall_score"])
        self.assertEqual(result["categories_included"], 0)

    def test_health_status_thresholds(self):
        for score, expected in ((90, "Excellent"), (75, "Good"), (50, "Needs Improvement"), (0, "Poor")):
            with self.subTest(score=score):
                result = self.calculate(
                    performance_results={"performance_score": score},
                    seo_results={}, accessibility_results={}, security_results={},
                )
                self.assertEqual(result["health_status"], expected)


class ScanViewReliabilityTests(SimpleTestCase):
    def test_frontend_scan_route_is_the_only_scan_route(self):
        self.assertEqual(resolve("/api/websites/scan/").url_name, "website-scan")
        with self.assertRaises(Resolver404):
            resolve("/api/scans/scan/")

    @patch("scanner.views.ScanReport.objects.create")
    @patch("scanner.views.detect_broken_links", return_value={"broken_links_count": 0})
    @patch("scanner.views.analyze_website_seo", return_value={"seo_checks": {"title_present": True}})
    @patch("scanner.views.run_lighthouse", return_value={"performance_score": 90, "accessibility": {"accessibility_score": 88, "issues": [], "issue_counts": {"total": 0}}})
    @patch("scanner.views.check_website_availability", return_value={"is_accessible": True})
    @patch("scanner.views.validate_public_url")
    @patch("scanner.views.Website.objects.get")
    @patch("scanner.views.analyze_website_security", return_value={"security_score": 92, "total_issues": 0, "issues": []})
    def test_successful_scan_is_complete_with_empty_errors(
        self,
        _security,
        website_get,
        _validate,
        _availability,
        _lighthouse,
        _seo,
        _links,
        report_create,
    ):
        website_get.return_value = Mock(url="https://example.org", domain="example.org")
        report_create.return_value = Mock(id=16, scanned_at="2026-12-07T00:00:00Z")
        request = APIRequestFactory().post(
            "/api/websites/scan/", {"url": "https://example.org"}, format="json"
        )

        response = views.scan_website(request)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["scan_status"], "complete")
        self.assertEqual(response.data["errors"], {})
        self.assertEqual(response.data["accessibility"]["accessibility_score"], 88)
        self.assertEqual(report_create.call_args.kwargs["accessibility_results"]["accessibility_score"], 88)
        self.assertEqual(response.data["security"]["security_score"], 92)
        self.assertEqual(report_create.call_args.kwargs["security_results"]["security_score"], 92)
        self.assertEqual(response.data["overall_health"]["overall_score"], 90)
        self.assertEqual(response.data["overall_health"]["categories_included"], 3)
        self.assertEqual(response.data["overall_health"]["result_label"], "PARTIAL")
        self.assertEqual(report_create.call_args.kwargs["overall_health_score"], 90)

    @patch("scanner.views.ScanReport.objects.create")
    @patch("scanner.views.detect_broken_links", return_value={"website": "https://example.org", "error": "link check failed"})
    @patch("scanner.views.analyze_website_seo", return_value={"url": "https://example.org", "seo_checks": {}})
    @patch("scanner.views.run_lighthouse", return_value={"error": "Lighthouse timed out"})
    @patch("scanner.views.check_website_availability", return_value={"is_accessible": True, "status_code": 200})
    @patch("scanner.views.validate_public_url")
    @patch("scanner.views.Website.objects.get")
    @patch("scanner.views.analyze_website_security", return_value={"security_score": None, "error": "TLS details unavailable"})
    def test_successful_components_are_saved_as_partial_without_zero_score(
        self,
        _security,
        website_get,
        _validate,
        _availability,
        _lighthouse,
        _seo,
        _links,
        report_create,
    ):
        website = Mock(url="https://example.org", domain="example.org")
        website_get.return_value = website
        report_create.return_value = Mock(id=17, scanned_at="2026-12-06T00:00:00Z")
        request = APIRequestFactory().post(
            "/api/scans/scan/", {"url": "https://example.org"}, format="json"
        )

        response = views.scan_website(request)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["scan_status"], "partial")
        self.assertIsNone(response.data["performance"].get("performance_score"))
        self.assertIn("performance", response.data["errors"])
        self.assertIn("broken_links", response.data["errors"])
        self.assertIn("security", response.data["errors"])
        self.assertIsNone(report_create.call_args.kwargs["performance_score"])

    @patch("scanner.views.validate_public_url", side_effect=UnsafeURLError("private target"))
    @patch("scanner.views.Website.objects.get")
    def test_unsafe_target_is_rejected_before_lookup(self, website_get, _validate):
        request = APIRequestFactory().post(
            "/api/scans/scan/", {"url": "http://127.0.0.1"}, format="json"
        )

        response = views.scan_website(request)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.data["scan_status"], "failed")
        self.assertIn("scan", response.data["errors"])
        website_get.assert_not_called()


class ScanReportSerializerTests(SimpleTestCase):
    def make_report(self, *, availability=None, performance=None, seo=None, broken=None):
        website = Website(url="https://example.org", domain="example.org")
        return ScanReport(
            id=4,
            website=website,
            performance_score=90,
            availability_results=availability if availability is not None else {"is_accessible": True},
            performance_results=performance if performance is not None else {"performance_score": 90},
            seo_results=seo if seo is not None else {"seo_checks": {"title_present": True}},
            broken_links_results=broken if broken is not None else {"broken_links_count": 0},
        )

    def test_successful_stored_report_is_complete(self):
        data = ScanReportSerializer(self.make_report()).data
        self.assertEqual(data["scan_status"], "complete")
        self.assertEqual(data["errors"], {})


class ScanAnalyticsCalculationTests(SimpleTestCase):
    def filters(self, *, bucket="day", **params):
        values = {"start_date": "2026-12-01", "end_date": "2026-12-31", "bucket": bucket}
        values.update(params)
        return parse_analytics_filters(values, today=date(2026, 12, 31))

    def row(self, report_id, day, *, performance=None, seo=None, accessibility=None, security=None,
            broken=None, availability=None):
        return {
            "id": report_id,
            "scanned_at": datetime(2026, 12, day, 12, tzinfo=dt_timezone.utc),
            "domain": "example.org",
            "performance_score": performance,
            "performance_results": {"performance_score": performance} if performance is not None else {},
            "seo_results": {"seo_checks": seo} if seo is not None else {},
            "accessibility_results": {"accessibility_score": accessibility} if accessibility is not None else {},
            "security_results": {"security_score": security} if security is not None else {},
            "broken_links_results": broken or {},
            "availability_results": availability or {},
        }

    def test_empty_history_has_no_scores_or_trend(self):
        result = calculate_report_analytics([], filters=self.filters(), domains=[])
        self.assertEqual(result["summary"]["total_scans"], 0)
        self.assertIsNone(result["summary"]["average_website_health_score"])
        self.assertIsNone(result["summary"]["latest_website_health_score"])
        self.assertEqual(result["trends"], [])
        self.assertEqual(sum(result["status_distribution"].values()), 0)

    def test_one_report_keeps_zero_score_and_does_not_claim_comparison(self):
        row = self.row(1, 3, performance=0, availability={"is_accessible": True})
        result = calculate_report_analytics([row], filters=self.filters(), domains=["example.org"])
        self.assertEqual(result["summary"]["average_website_health_score"], 0)
        self.assertEqual(result["summary"]["best_performance_score"], 0)
        self.assertFalse(result["trend_series_available"]["overall_health"])
        self.assertEqual(result["category_comparisons"]["performance"]["direction"], "insufficient_data")

    def test_multiple_reports_compare_categories_with_insufficient_data_handled(self):
        seo = {"title_present": True, "description_present": True, "h1_present": True, "canonical_present": True}
        rows = [
            self.row(1, 2, performance=40, seo=seo, accessibility=80),
            self.row(2, 9, performance=60, seo=seo, accessibility=50),
        ]
        result = calculate_report_analytics(rows, filters=self.filters(), domains=["example.org"])
        comparisons = result["category_comparisons"]
        self.assertEqual(comparisons["performance"]["direction"], "improvement")
        self.assertEqual(comparisons["seo"]["direction"], "no_change")
        self.assertEqual(comparisons["accessibility"]["direction"], "decline")
        self.assertEqual(comparisons["security"]["direction"], "insufficient_data")
        self.assertEqual(result["summary"]["average_website_health_score"], 72)
        self.assertEqual(result["summary"]["health_scores_included"], 2)

    def test_missing_and_malformed_scores_are_unavailable_not_zero(self):
        row = self.row(1, 5, performance="bad", seo={"title_present": False}, accessibility=101, security=None)
        result = calculate_report_analytics([row], filters=self.filters(), domains=[])
        self.assertIsNone(result["summary"]["average_website_health_score"])
        self.assertIsNone(result["category_comparisons"]["performance"]["latest_score"])
        self.assertEqual(result["summary"]["health_scores_included"], 0)

    def test_duplicate_report_ids_are_counted_once(self):
        row = self.row(7, 5, performance=70)
        result = calculate_report_analytics([row, dict(row)], filters=self.filters(), domains=[])
        self.assertEqual(result["summary"]["total_scans"], 1)

    def test_weekly_grouping_uses_monday_and_daily_keeps_days_separate(self):
        rows = [self.row(1, 1, performance=70), self.row(2, 3, performance=80)]
        daily = calculate_report_analytics(rows, filters=self.filters(bucket="day"), domains=[])
        weekly = calculate_report_analytics(rows, filters=self.filters(bucket="week"), domains=[])
        self.assertEqual(len(daily["trends"]), 2)
        self.assertEqual(len(weekly["trends"]), 1)
        self.assertEqual(weekly["trends"][0]["bucket"], "2026-11-30")

    def test_date_filters_default_to_90_days_and_reject_ranges_over_one_year(self):
        parsed = parse_analytics_filters({}, today=date(2026, 12, 31))
        self.assertEqual((parsed["end_date"] - parsed["start_date"]).days + 1, 90)
        with self.assertRaises(ValueError):
            parse_analytics_filters({"start_date": "2025-01-01", "end_date": "2026-01-02"}, today=date(2026, 1, 2))

    def test_domain_filter_is_applied_to_saved_report_query(self):
        from unittest.mock import MagicMock

        queryset = MagicMock()
        queryset.order_by.return_value.values_list.return_value.distinct.return_value = ["example.org", "other.org"]
        queryset.annotate.return_value.order_by.return_value.values.return_value.iterator.return_value = iter([])
        with patch("scanner.views.ScanReport.objects.filter", return_value=queryset) as report_filter:
            request = APIRequestFactory().get("/api/scans/analytics/", {
                "start_date": "2026-12-01", "end_date": "2026-12-31", "domain": "example.org"
            })
            response = views.scan_analytics(request)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["domains"], ["example.org", "other.org"])
        report_filter.assert_called_once()
        filter_kwargs = report_filter.call_args.kwargs
        self.assertEqual(filter_kwargs["scanned_at__gte"], datetime(2026, 12, 1, tzinfo=dt_timezone.utc))
        self.assertEqual(filter_kwargs["scanned_at__lt"], datetime(2027, 1, 1, tzinfo=dt_timezone.utc))
        queryset.filter.assert_called_once_with(website__domain="example.org")

class ScanReportSerializerAdditionalTests(ScanReportSerializerTests):
    def test_accessibility_results_are_serialized(self):
        report = self.make_report()
        report.accessibility_results = {"accessibility_score": 88, "issues": []}
        data = ScanReportSerializer(report).data
        self.assertEqual(data["accessibility_results"]["accessibility_score"], 88)

    def test_security_results_are_serialized_and_security_error_marks_partial(self):
        report = self.make_report()
        report.security_results = {"security_score": None, "error": "TLS details unavailable"}
        data = ScanReportSerializer(report).data
        self.assertIsNone(data["security_results"]["security_score"])
        self.assertEqual(data["errors"]["security"], "TLS details unavailable")
        self.assertEqual(data["scan_status"], "partial")

    def test_historical_report_health_is_calculated_from_saved_analyzer_results(self):
        report = self.make_report(
            performance={"performance_score": 92},
            seo={"seo_checks": {
                "title_present": True,
                "description_present": True,
                "h1_present": False,
                "canonical_present": True,
            }},
        )
        report.accessibility_results = {"accessibility_score": 84}
        report.security_results = {"security_score": 76}
        report.overall_health_score = None

        data = ScanReportSerializer(report).data

        self.assertEqual(data["overall_health_score"], 82)
        self.assertEqual(data["overall_health"]["categories_included"], 4)
        self.assertEqual(data["overall_health"]["calculation_status"], "complete")

    def test_explicit_component_error_marks_report_partial(self):
        data = ScanReportSerializer(
            self.make_report(performance={"error": "Lighthouse timed out"})
        ).data
        self.assertEqual(data["scan_status"], "partial")
        self.assertEqual(data["errors"], {"performance": "Lighthouse timed out"})

    def test_all_failed_analysis_components_mark_report_failed(self):
        data = ScanReportSerializer(
            self.make_report(
                performance={"error": "Lighthouse failed"},
                seo={"error": "SEO request failed"},
                broken={"error": "Link request failed"},
            )
        ).data
        self.assertEqual(data["scan_status"], "failed")
        self.assertEqual(set(data["errors"]), {"performance", "seo", "broken_links"})

    def test_availability_error_alone_does_not_mark_report_failed(self):
        data = ScanReportSerializer(
            self.make_report(availability={"is_accessible": False, "error": "timeout"})
        ).data
        self.assertEqual(data["scan_status"], "partial")
        self.assertEqual(data["errors"], {"availability": "timeout"})

    def test_missing_result_data_is_unknown_without_synthesized_errors(self):
        data = ScanReportSerializer(
            self.make_report(availability={}, performance={}, seo={}, broken={})
        ).data
        self.assertEqual(data["scan_status"], "unknown")
        self.assertEqual(data["errors"], {})
