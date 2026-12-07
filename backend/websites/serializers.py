from rest_framework import serializers
from .models import Website
from urllib.parse import urlparse


class WebsiteSerializer(serializers.ModelSerializer):

    class Meta:
        model = Website
        fields = [
            "id",
            "url",
            "domain",
            "created_at",
            "updated_at",
        ]

        read_only_fields = [
            "id",
            "domain",
            "created_at",
            "updated_at",
        ]

    def validate_url(self, value):

        parsed_url = urlparse(value)

        if parsed_url.scheme not in ["http", "https"]:
            raise serializers.ValidationError(
                "Only HTTP and HTTPS URLs are allowed."
            )

        if not parsed_url.hostname:
            raise serializers.ValidationError(
                "Please enter a valid website URL."
            )

        return value