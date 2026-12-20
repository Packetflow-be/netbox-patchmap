from django.db.models import Count

from netbox.api.viewsets import NetBoxModelViewSet

from .. import filtersets
from ..models import Installation, Software
from .serializers import InstallationSerializer, SoftwareSerializer


class SoftwareViewSet(NetBoxModelViewSet):
    queryset = Software.objects.annotate(installation_count=Count('installations')).select_related('manufacturer') \
        .prefetch_related('tags')
    serializer_class = SoftwareSerializer
    filterset_class = filtersets.SoftwareFilterSet


class InstallationViewSet(NetBoxModelViewSet):
    queryset = Installation.objects.select_related('software', 'device', 'virtual_machine') \
        .prefetch_related('depends_on', 'services', 'tags')
    serializer_class = InstallationSerializer
    filterset_class = filtersets.InstallationFilterSet
