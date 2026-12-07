from django.db import models


class Website(models.Model):

    url = models.URLField(
        max_length=500,
        unique=True
    )

    domain = models.CharField(
        max_length=255,
        blank=True
    )

    created_at = models.DateTimeField(
        auto_now_add=True
    )

    updated_at = models.DateTimeField(
        auto_now=True
    )

    def save(self, *args, **kwargs):
        from urllib.parse import urlparse

        self.domain = urlparse(self.url).netloc.lower()

        super().save(*args, **kwargs)

    def __str__(self):
        return self.domain