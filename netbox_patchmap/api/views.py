from django.db.models import Count

from netbox.api.viewsets import NetBoxModelViewSet

from .. import filtersets
from ..models import Advisory, AdvisoryMatch, ExpectedRun, Installation, Software, Todo
from .serializers import (
    AdvisoryMatchSerializer,
    AdvisorySerializer,
    ExpectedRunSerializer,
    InstallationSerializer,
    SoftwareSerializer,
    TodoSerializer,
)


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


class TodoViewSet(NetBoxModelViewSet):
    queryset = Todo.objects.select_related('site', 'device', 'virtual_machine', 'advisory').prefetch_related('tags')
    serializer_class = TodoSerializer
    filterset_class = filtersets.TodoFilterSet


class ExpectedRunViewSet(NetBoxModelViewSet):
    queryset = ExpectedRun.objects.select_related('site').prefetch_related('tags')
    serializer_class = ExpectedRunSerializer
    filterset_class = filtersets.ExpectedRunFilterSet
