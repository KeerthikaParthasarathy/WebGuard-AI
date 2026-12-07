from django.contrib import admin
from django.urls import path, include

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/websites/", include("websites.urls")),
    path("api/scans/", include("scanner.urls")),
    path("api/recommendations/", include("ai_engine.urls")),
]
