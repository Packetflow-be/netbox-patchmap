from django.db.models import Count
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from netbox.api.viewsets import NetBoxModelViewSet
from netbox.plugins import get_plugin_config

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


class SettingsView(APIView):
    """What automation may do, from PLUGINS_CONFIG (read-only)."""
    _ignore_model_permissions = True
    schema = None

    def get(self, request):
        if not request.user.has_perm('netbox_patchmap.view_installation'):
            raise PermissionDenied()
        return Response({'vm_platforms': bool(get_plugin_config('netbox_patchmap', 'vm_platforms'))})
