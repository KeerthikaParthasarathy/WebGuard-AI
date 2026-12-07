from django.db import models
from websites.models import Website


class ScanReport(models.Model):
    website = models.ForeignKey(
        Website,
        on_delete=models.CASCADE,
        related_name="scan_reports"
    )

    performance_score = models.IntegerField(null=True, blank=True)

    seo_results = models.JSONField(default=dict, blank=True)
    availability_results = models.JSONField(default=dict, blank=True)
    performance_results = models.JSONField(default=dict, blank=True)
    broken_links_results = models.JSONField(default=dict, blank=True)
    accessibility_results = models.JSONField(default=dict, blank=True)
    security_results = models.JSONField(default=dict, blank=True)

    overall_health_score = models.IntegerField(null=True, blank=True)

    scanned_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.website.domain} - {self.scanned_at}"
