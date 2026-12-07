from rest_framework import generics
from rest_framework.permissions import AllowAny

from .models import Website
from .serializers import WebsiteSerializer


class WebsiteListCreateAPIView(generics.ListCreateAPIView):

    queryset = Website.objects.all()
    serializer_class = WebsiteSerializer
    permission_classes = [AllowAny]