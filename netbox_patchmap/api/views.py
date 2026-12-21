from django.db.models import Count

from netbox.api.viewsets import NetBoxModelViewSet

from .. import filtersets
from ..models import Advisory, AdvisoryMatch, Installation, Software
from .serializers import AdvisoryMatchSerializer, AdvisorySerializer, InstallationSerializer, SoftwareSerializer


class SoftwareViewSet(NetBoxModelViewSet):
    queryset = Software.objects.annotate(installation_count=Count('installations')) \
        .select_related('manufacturer', 'platform').prefetch_related('tags')
    serializer_class = SoftwareSerializer
    filterset_class = filtersets.SoftwareFilterSet


class InstallationViewSet(NetBoxModelViewSet):
    queryset = Installation.objects.select_related('software', 'device', 'virtual_machine') \
        .prefetch_related('depends_on', 'services', 'tags')
    serializer_class = InstallationSerializer
    filterset_class = filtersets.InstallationFilterSet


class AdvisoryViewSet(NetBoxModelViewSet):
    queryset = Advisory.objects.prefetch_related('tags')
    serializer_class = AdvisorySerializer
    filterset_class = filtersets.AdvisoryFilterSet


class AdvisoryMatchViewSet(NetBoxModelViewSet):
    queryset = AdvisoryMatch.objects.select_related(
        'advisory', 'installation__software', 'installation__device', 'installation__virtual_machine',
    ).prefetch_related('tags')
    serializer_class = AdvisoryMatchSerializer
    filterset_class = filtersets.AdvisoryMatchFilterSet
