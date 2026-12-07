from django.urls import path

from .views import (
    ScanReportListAPIView,
    ScanReportDetailAPIView,
    scan_analytics,
)

urlpatterns = [
    path("analytics/", scan_analytics, name="scan-analytics"),
    path("history/", ScanReportListAPIView.as_view(), name="scan-history"),
    path(
        "history/<int:pk>/",
        ScanReportDetailAPIView.as_view(),
        name="scan-report-detail"
    ),
]
