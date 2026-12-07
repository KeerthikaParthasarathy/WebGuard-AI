from rest_framework import serializers
from .models import ScanReport
from .services import calculate_overall_health


class ScanReportSerializer(serializers.ModelSerializer):

    website_url = serializers.CharField(
        source="website.url",
        read_only=True
    )

    domain = serializers.CharField(
        source="website.domain",
        read_only=True
    )

    scan_status = serializers.SerializerMethodField()
    errors = serializers.SerializerMethodField()
    overall_health_score = serializers.SerializerMethodField()
    overall_health = serializers.SerializerMethodField()

    RESULT_FIELDS = {
        "availability": "availability_results",
        "performance": "performance_results",
        "seo": "seo_results",
        "broken_links": "broken_links_results",
        "accessibility": "accessibility_results",
        "security": "security_results",
    }

    def get_errors(self, obj):
        errors = {}
        for name, field in self.RESULT_FIELDS.items():
            result = getattr(obj, field, None)
            if not isinstance(result, dict):
                continue
            error = result.get("error")
            if isinstance(error, str) and error.strip():
                errors[name] = error
        return errors

    def get_scan_status(self, obj):
        errors = self.get_errors(obj)
        # Keep status compatibility for reports created before accessibility was added.
        analysis_names = ("performance", "seo", "broken_links")
        failed_analyses = sum(name in errors for name in analysis_names)

        if failed_analyses == len(analysis_names):
            return "failed"
        if errors:
            return "partial"

        has_all_analysis_results = all(
            isinstance(getattr(obj, self.RESULT_FIELDS[name], None), dict)
            and bool(getattr(obj, self.RESULT_FIELDS[name], None))
            for name in analysis_names
        )
        has_availability_result = isinstance(
            getattr(obj, self.RESULT_FIELDS["availability"], None), dict
        ) and bool(getattr(obj, self.RESULT_FIELDS["availability"], None))

        if has_all_analysis_results and has_availability_result:
            return "complete"
        return "unknown"

    def _health_data(self, obj):
        if not hasattr(self, "_health_cache"):
            self._health_cache = {}
        if obj.pk not in self._health_cache:
            self._health_cache[obj.pk] = calculate_overall_health(
                performance_results=obj.performance_results,
                performance_score=obj.performance_score,
                seo_results=obj.seo_results,
                accessibility_results=obj.accessibility_results,
                security_results=obj.security_results,
            )
        return self._health_cache[obj.pk]

    def get_overall_health_score(self, obj):
        return self._health_data(obj)["overall_score"]

    def get_overall_health(self, obj):
        return self._health_data(obj)

    class Meta:
        model = ScanReport
        fields = [
            "id",
            "website",
            "website_url",
            "domain",
            "performance_score",
            "overall_health_score",
            "overall_health",
            "availability_results",
            "performance_results",
            "seo_results",
            "broken_links_results",
            "accessibility_results",
            "security_results",
            "scanned_at",
            "scan_status",
            "errors",
        ]
