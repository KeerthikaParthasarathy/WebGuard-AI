from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework import status, generics
from rest_framework.permissions import AllowAny
from datetime import datetime, time, timedelta
from django.db.models import F
from django.utils import timezone

from websites.models import Website
from .models import ScanReport
from .serializers import ScanReportSerializer

from .services import (
    check_website_availability,
    analyze_website_seo,
    detect_broken_links,
    analyze_website_security,
    calculate_overall_health,
)

from .lighthouse_service import run_lighthouse
from .url_security import UnsafeURLError, validate_public_url
from .analytics import calculate_report_analytics, parse_analytics_filters


def _failed_scan_response(message, http_status, *, errors=None, extra=None):
    payload = {
        "error": message,
        "scan_status": "failed",
        "errors": errors or {"scan": message},
    }
    if extra:
        payload.update(extra)
    return Response(payload, status=http_status)


# Website Scan API
@api_view(["POST"])
def scan_website(request):

    raw_url = request.data.get("url", "")

    if not isinstance(raw_url, str) or not raw_url.strip():
        message = "Website URL is required."
        return _failed_scan_response(message, status.HTTP_400_BAD_REQUEST)

    url = raw_url.strip()
    try:
        validate_public_url(url)
    except UnsafeURLError as error:
        return _failed_scan_response(str(error), status.HTTP_400_BAD_REQUEST)

    try:
        website = Website.objects.get(url=url)

    except Website.DoesNotExist:
        message = "Please register this website first."
        return _failed_scan_response(message, status.HTTP_404_NOT_FOUND)

    availability = check_website_availability(url)

    if not availability.get("is_accessible"):
        message = "Website is not accessible."
        return _failed_scan_response(
            message,
            status.HTTP_400_BAD_REQUEST,
            errors={"availability": availability.get("error", message)},
            extra={"availability": availability},
        )

    performance = run_lighthouse(url)
    accessibility = (
        performance.pop("accessibility", None)
        if isinstance(performance, dict)
        else None
    )
    if not isinstance(accessibility, dict):
        accessibility = {"error": "Lighthouse accessibility data is unavailable."}
    seo = analyze_website_seo(url)
    broken_links = detect_broken_links(url)
    security = analyze_website_security(url)
    overall_health = calculate_overall_health(
        performance_results=performance,
        performance_score=performance.get("performance_score"),
        seo_results=seo,
        accessibility_results=accessibility,
        security_results=security,
    )

    component_errors = {
        name: result["error"]
        for name, result in (
            ("performance", performance),
            ("accessibility", accessibility),
            ("seo", seo),
            ("broken_links", broken_links),
            ("security", security),
        )
        if result.get("error")
    }

    performance_score = performance.get("performance_score")

    scan_report = ScanReport.objects.create(
        website=website,
        performance_score=performance_score,
        availability_results=availability,
        performance_results=performance,
        seo_results=seo,
        broken_links_results=broken_links,
        accessibility_results=accessibility,
        security_results=security,
        overall_health_score=overall_health["overall_score"],
    )

    return Response({
        "message": (
            "Website scan completed with partial results."
            if component_errors
            else "Website scanned and report saved successfully."
        ),
        "scan_status": "partial" if component_errors else "complete",
        "errors": component_errors,
        "report_id": scan_report.id,
        "scanned_at": scan_report.scanned_at,
        "website": website.url,
        "domain": website.domain,
        "availability": availability,
        "performance": performance,
        "accessibility": accessibility,
        "seo": seo,
        "broken_links": broken_links,
        "security": security,
        "overall_health": overall_health,
    }, status=status.HTTP_200_OK)


# Scan History API
class ScanReportListAPIView(generics.ListAPIView):

    queryset = ScanReport.objects.select_related(
        "website"
    ).order_by("-scanned_at")

    serializer_class = ScanReportSerializer
    permission_classes = [AllowAny]


# Single Scan Report API
class ScanReportDetailAPIView(generics.RetrieveAPIView):

    queryset = ScanReport.objects.select_related("website")
    serializer_class = ScanReportSerializer
    permission_classes = [AllowAny]


@api_view(["GET"])
def scan_analytics(request):
    try:
        filters = parse_analytics_filters(request.query_params)
    except ValueError as error:
        return Response({"error": str(error)}, status=status.HTTP_400_BAD_REQUEST)

    start_at = timezone.make_aware(datetime.combine(filters["start_date"], time.min))
    end_before = timezone.make_aware(
        datetime.combine(filters["end_date"] + timedelta(days=1), time.min)
    )
    reports = ScanReport.objects.filter(
        scanned_at__gte=start_at,
        scanned_at__lt=end_before,
    )
    domains = list(
        reports.order_by()
        .values_list("website__domain", flat=True)
        .distinct()
    )
    if filters["domain"]:
        reports = reports.filter(website__domain=filters["domain"])

    rows = reports.annotate(domain=F("website__domain")).order_by(
        "scanned_at", "pk"
    ).values(
        "id",
        "scanned_at",
        "domain",
        "performance_score",
        "overall_health_score",
        "availability_results",
        "performance_results",
        "seo_results",
        "broken_links_results",
        "accessibility_results",
        "security_results",
    ).iterator(chunk_size=2000)
    return Response(calculate_report_analytics(rows, filters=filters, domains=domains))
