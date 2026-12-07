import json
import os
from types import SimpleNamespace
from unittest.mock import Mock, patch

import requests
from django.core.cache import cache
from django.test import SimpleTestCase
from django.urls import resolve
from rest_framework.test import APIRequestFactory

from . import services, views


def make_report(**overrides):
    values = {
        "pk": 42,
        "performance_score": None,
        "performance_results": {},
        "seo_results": {},
        "accessibility_results": {},
        "security_results": {},
        "broken_links_results": {},
        "overall_health_score": None,
        "scanned_at": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


class RecommendationCandidateTests(SimpleTestCase):
    def test_candidates_use_only_saved_findings_and_have_backend_priority(self):
        report = make_report(
            performance_results={"performance_score": 40},
            seo_results={"seo_checks": {
                "title_present": False,
                "description_present": True,
                "h1_present": False,
                "canonical_present": True,
            }},
            accessibility_results={"issues": [{
                "id": "image-alt", "title": "Image elements do not have alt attributes", "priority": "High",
            }]},
            security_results={"issues": [{
                "id": "content_security_policy", "title": "CSP missing", "priority": "Medium",
                "description": "The header is missing.", "recommended_fix": "Add a CSP header.",
            }]},
            broken_links_results={"broken_links_count": 3},
        )

        candidates, unavailable, _truncated = services.build_recommendation_candidates(report)

        self.assertEqual({item["category"] for item in candidates}, {"Performance", "SEO", "Accessibility", "Security", "Broken Links"})
        self.assertEqual(next(item for item in candidates if item["candidate_id"] == "performance:low-lighthouse-score")["priority"], "High")
        self.assertEqual(next(item for item in candidates if item["candidate_id"] == "seo:title_present")["priority"], "High")
        self.assertEqual(next(item for item in candidates if item["category"] == "Broken Links")["priority"], "Medium")
        self.assertNotIn("accessibility", unavailable)

    def test_duplicate_accessibility_and_security_findings_are_removed(self):
        report = make_report(
            accessibility_results={"issues": [
                {"id": "color-contrast", "title": "Contrast issue", "priority": "Medium"},
                {"id": "color-contrast", "title": "Duplicate contrast issue", "priority": "Medium"},
            ]},
            security_results={"issues": [
                {"id": "cookie_secure", "title": "Cookie A insecure", "priority": "High"},
                {"id": "cookie_secure", "title": "Cookie B insecure", "priority": "High"},
            ]},
        )
        candidates, _unavailable, _truncated = services.build_recommendation_candidates(report)
        self.assertEqual(len(candidates), 2)
        self.assertEqual(len({item["candidate_id"] for item in candidates}), 2)
        cookie_candidate = next(item for item in candidates if item["category"] == "Security")
        self.assertNotIn("Cookie A", cookie_candidate["problem_description"])
        self.assertNotIn("Cookie B", cookie_candidate["problem_description"])

    def test_missing_analyzer_results_do_not_create_findings(self):
        report = make_report()
        candidates, unavailable, _truncated = services.build_recommendation_candidates(report)
        result = services.generate_recommendations(report)
        self.assertEqual(candidates, [])
        self.assertIn("performance", unavailable)
        self.assertEqual(result["recommendations"], [])
        self.assertNotIn("No actionable issues were detected", result["summary"])
        self.assertEqual(result["provider_status"], "not_needed")

    def test_no_issues_returns_positive_summary_when_results_are_available(self):
        report = make_report(
            performance_results={"performance_score": 95},
            seo_results={"seo_checks": {key: True for key in services.SEO_CHECK_DETAILS}},
            accessibility_results={"accessibility_score": 100, "issues": []},
            security_results={"security_score": 100, "issues": []},
            broken_links_results={"broken_links_count": 0},
            overall_health_score=99,
        )
        result = services.generate_recommendations(report)
        self.assertEqual(result["recommendations"], [])
        self.assertIn("No actionable issues", result["summary"])
        self.assertEqual(result["provider_status"], "not_needed")

    def test_cookie_values_and_link_urls_are_not_sent_to_provider(self):
        report = make_report(
            security_results={"issues": [{"id": "cookie_secure", "title": "session-secret missing Secure", "priority": "High"}]},
            broken_links_results={"broken_links_count": 1, "broken_links": [{"url": "https://private-data.example/token-secret"}]},
        )
        candidates, _unavailable, _truncated = services.build_recommendation_candidates(report)
        provider_view = json.dumps([
            {"candidate_id": item["candidate_id"], "verified_finding": item["provider_finding"]}
            for item in candidates
        ])
        self.assertNotIn("session-secret", provider_view)
        self.assertNotIn("token-secret", provider_view)
        self.assertNotIn("private-data.example", provider_view)


class RecommendationProviderTests(SimpleTestCase):
    def report_with_finding(self):
        return make_report(performance_results={"performance_score": 60})

    def ai_output(self, candidate_id):
        return json.dumps({"recommendations": [{
            "candidate_id": candidate_id,
            "why_it_matters": "Improving measured loading performance can reduce visitor wait time.",
            "impact": "Visitors may reach page content sooner.",
            "suggested_solution": "Review Lighthouse metrics and address the largest measured bottleneck.",
        }]})

    @patch.dict(os.environ, {"OPENAI_API_KEY": "test-key", "OPENAI_MODEL": "test-model"})
    @patch("ai_engine.services.requests.post")
    def test_openai_structured_response_is_validated_and_merged_with_canonical_fields(self, post):
        response = Mock()
        response.json.return_value = {"output_text": self.ai_output("performance:low-lighthouse-score")}
        post.return_value = response

        result = services.generate_recommendations(self.report_with_finding())

        self.assertEqual(result["provider_status"], "ai")
        self.assertEqual(result["recommendations"][0]["priority"], "Medium")
        self.assertEqual(result["recommendations"][0]["category"], "Performance")
        self.assertIn("impact", result["recommendations"][0])
        self.assertEqual(post.call_args.kwargs["timeout"], services.OPENAI_TIMEOUT)
        self.assertEqual(post.call_args.kwargs["json"]["max_output_tokens"], services.MAX_OUTPUT_TOKENS)

    @patch.dict(os.environ, {}, clear=True)
    @patch("ai_engine.services.requests.post")
    def test_missing_api_key_uses_deterministic_fallback(self, post):
        result = services.generate_recommendations(self.report_with_finding())
        post.assert_not_called()
        self.assertEqual(result["provider_status"], "fallback")
        self.assertTrue(result["recommendations"][0]["suggested_solution"])
        self.assertIn("OPENAI_API_KEY is not configured", result["message"])

    @patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"})
    @patch("ai_engine.services.requests.post", side_effect=requests.Timeout("provider timed out"))
    def test_openai_failure_uses_deterministic_fallback(self, _post):
        result = services.generate_recommendations(self.report_with_finding())
        self.assertEqual(result["provider_status"], "fallback")
        self.assertIn("temporarily unavailable", result["message"])
        self.assertEqual(result["recommendations"][0]["id"], "performance:low-lighthouse-score")

    @patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"})
    @patch("ai_engine.services.requests.post")
    def test_invalid_ai_output_with_unknown_id_falls_back(self, post):
        response = Mock()
        response.json.return_value = {"output_text": json.dumps({"recommendations": [{
            "candidate_id": "seo:invented-finding",
            "why_it_matters": "A reason.",
            "impact": "An impact.",
            "suggested_solution": "A fix.",
        }]})}
        post.return_value = response
        result = services.generate_recommendations(self.report_with_finding())
        self.assertEqual(result["provider_status"], "fallback")
        self.assertEqual(result["recommendations"][0]["id"], "performance:low-lighthouse-score")

    @patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"})
    @patch("ai_engine.services.requests.post")
    def test_invalid_json_and_duplicate_candidate_response_fall_back(self, post):
        response = Mock()
        response.json.return_value = {"output_text": "not json"}
        post.return_value = response
        self.assertEqual(services.generate_recommendations(self.report_with_finding())["provider_status"], "fallback")

        response.json.return_value = {"output_text": json.dumps({"recommendations": [
            {"candidate_id": "performance:low-lighthouse-score", "why_it_matters": "Why.", "impact": "Impact.", "suggested_solution": "Fix."},
            {"candidate_id": "performance:low-lighthouse-score", "why_it_matters": "Why.", "impact": "Impact.", "suggested_solution": "Fix."},
        ]})}
        self.assertEqual(services.generate_recommendations(self.report_with_finding())["provider_status"], "fallback")


class RecommendationEndpointTests(SimpleTestCase):
    def test_endpoint_is_registered(self):
        self.assertEqual(resolve("/api/recommendations/reports/42/").url_name, "report-recommendations")

    @patch("ai_engine.views.cache.set")
    @patch("ai_engine.views.cache.get", return_value=None)
    @patch("ai_engine.views.generate_recommendations")
    @patch("ai_engine.views.get_object_or_404")
    @patch("ai_engine.views.RecommendationRateThrottle.allow_request", return_value=True)
    def test_endpoint_loads_saved_report_and_returns_recommendations(self, _throttle, get_report, generate, _cache_get, _cache_set):
        report = make_report(pk=42)
        get_report.return_value = report
        generate.return_value = {
            "report_id": 42,
            "summary": "A grounded recommendation.",
            "recommendations": [],
            "unavailable_categories": [],
            "truncated_recommendations": 0,
            "provider_status": "not_needed",
            "message": None,
        }
        request = APIRequestFactory().post("/api/recommendations/reports/42/", {}, format="json")
        response = views.report_recommendations(request, 42)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["report_id"], 42)
        get_report.assert_called_once()
        generate.assert_called_once_with(report)

    @patch("ai_engine.views.cache.set")
    @patch("ai_engine.views.cache.get")
    @patch("ai_engine.views.generate_recommendations")
    @patch("ai_engine.views.get_object_or_404")
    @patch("ai_engine.views.RecommendationRateThrottle.allow_request", return_value=True)
    def test_endpoint_reuses_cached_recommendations(self, _throttle, get_report, generate, cache_get, _cache_set):
        report = make_report(pk=42)
        get_report.return_value = report
        cached_result = {"report_id": 42, "recommendations": [], "provider_status": "not_needed"}
        cache_get.return_value = cached_result
        request = APIRequestFactory().post("/api/recommendations/reports/42/", {}, format="json")
        response = views.report_recommendations(request, 42)
        self.assertEqual(response.data, cached_result)
        generate.assert_not_called()

    @patch("ai_engine.views.generate_recommendations")
    @patch("ai_engine.views.get_object_or_404")
    def test_endpoint_rate_limits_recommendation_requests(self, get_report, generate):
        cache.clear()
        get_report.return_value = make_report(pk=100)
        generate.return_value = {
            "report_id": 100,
            "summary": "Grounded result.",
            "recommendations": [],
            "unavailable_categories": [],
            "truncated_recommendations": 0,
            "provider_status": "not_needed",
            "message": None,
        }
        statuses = []
        for _ in range(11):
            request = APIRequestFactory().post("/api/recommendations/reports/100/", {}, format="json")
            statuses.append(views.report_recommendations(request, 100).status_code)
        cache.clear()
        self.assertEqual(statuses[:10], [200] * 10)
        self.assertEqual(statuses[10], 429)
