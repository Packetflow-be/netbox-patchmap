import re

from django.db.models import Count
from django.shortcuts import get_object_or_404
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from dcim.models import Device
from netbox.api.viewsets import NetBoxModelViewSet
from netbox.plugins import get_plugin_config
from virtualization.models import VirtualMachine

from .. import filtersets
from ..models import Advisory, AdvisoryMatch, ExpectedRun, Installation, Software, Todo
from ..packages import report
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


class PackageReportSerializer(serializers.Serializer):
    device = serializers.IntegerField(required=False)
    virtual_machine = serializers.IntegerField(required=False)
    environments = serializers.DictField(
        child=serializers.DictField(child=serializers.CharField(max_length=100)),
        help_text='{path of the virtual environment: {package: version}}, all of them on this host')

    def validate_environments(self, value):
        for path, packages in value.items():
            if not path or len(path) > 200:
                raise serializers.ValidationError('An environment path has 1 to 200 characters.')
            if any(not re.fullmatch(r'[A-Za-z0-9]([A-Za-z0-9._-]{0,78}[A-Za-z0-9])?', n) for n in packages):
                raise serializers.ValidationError(f'{path}: not a Python package name.')
        return value

    def validate(self, data):
        if ('device' in data) == ('virtual_machine' in data):
            raise serializers.ValidationError('Give a device or a virtual machine (one of them).')
        return data


class PackagesView(APIView):
    """POST: every Python package in a host's virtual environments, as automation found them. The whole set: what
    isn't in it any more becomes removed."""
    _ignore_model_permissions = True
    schema = None

    def post(self, request):
        user = request.user
        if not all(user.has_perm(f'netbox_patchmap.{p}') for p in (
                'add_software', 'add_installation', 'change_installation')):
            raise PermissionDenied()
        s = PackageReportSerializer(data=request.data)
        s.is_valid(raise_exception=True)
        model, pk = (Device, s.validated_data['device']) if 'device' in s.validated_data \
            else (VirtualMachine, s.validated_data['virtual_machine'])
        host = get_object_or_404(model.objects.restrict(user, 'view'), pk=pk)
        return Response(report(host, s.validated_data['environments']))
