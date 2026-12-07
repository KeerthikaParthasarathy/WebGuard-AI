from django.urls import path

from .views import WebsiteListCreateAPIView
from scanner.views import scan_website


urlpatterns = [
    path(
        "",
        WebsiteListCreateAPIView.as_view(),
        name="website-list-create"
    ),

    path(
        "scan/",
        scan_website,
        name="website-scan"
    ),
]