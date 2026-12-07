from django.core.cache import cache
from django.shortcuts import get_object_or_404
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import SimpleRateThrottle

from scanner.models import ScanReport

from .services import RECOMMENDATION_CACHE_SECONDS, generate_recommendations


class RecommendationRateThrottle(SimpleRateThrottle):
    scope = "ai_recommendations"

    def get_rate(self):
        return "10/hour"

    def get_cache_key(self, request, view):
        ident = self.get_ident(request)
        return self.cache_format % {"scope": self.scope, "ident": ident}


@api_view(["POST"])
@permission_classes([AllowAny])
@throttle_classes([RecommendationRateThrottle])
def report_recommendations(request, report_id):
    """Return recommendations grounded in a stored report, with a short server cache."""
    report = get_object_or_404(ScanReport, pk=report_id)
    scanned_at = report.scanned_at.isoformat() if report.scanned_at else "unsaved"
    cache_key = f"webguard:recommendations:{report.pk}:{scanned_at}"
    result = cache.get(cache_key)
    if result is None:
        result = generate_recommendations(report)
        cache.set(cache_key, result, RECOMMENDATION_CACHE_SECONDS)
    return Response(result)
