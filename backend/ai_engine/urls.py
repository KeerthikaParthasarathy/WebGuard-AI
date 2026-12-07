from django.urls import path

from .views import report_recommendations


urlpatterns = [
    path("reports/<int:report_id>/", report_recommendations, name="report-recommendations"),
]
