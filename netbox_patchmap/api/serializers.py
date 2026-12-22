from rest_framework import serializers

from dcim.api.serializers import DeviceSerializer, ManufacturerSerializer, PlatformSerializer, SiteSerializer
from ipam.api.serializers import ServiceSerializer
from ipam.models import Service
from netbox.api.fields import ChoiceField, SerializedPKRelatedField
from netbox.api.serializers import PrimaryModelSerializer
from virtualization.api.serializers import VirtualMachineSerializer

from ..choices import (
    AdvisorySourceChoices,
    DistributionChoices,
    EcosystemChoices,
    InstallationSourceChoices,
    InstallationStatusChoices,
    MatchStatusChoices,
    PriorityChoices,
    SeverityChoices,
    SoftwareKindChoices,
    TodoKindChoices,
    TodoPriorityChoices,
    TodoStatusChoices,
)
from ..models import Advisory, AdvisoryMatch, ExpectedRun, Installation, Software, Todo

__all__ = ('AdvisoryMatchSerializer', 'AdvisorySerializer', 'ExpectedRunSerializer', 'InstallationSerializer',
           'SoftwareSerializer', 'TodoSerializer')


class SoftwareSerializer(PrimaryModelSerializer):
    manufacturer = ManufacturerSerializer(nested=True, required=False, allow_null=True)
    kind = ChoiceField(choices=SoftwareKindChoices, required=False)
    platform = PlatformSerializer(nested=True, required=False, allow_null=True)
    installation_count = serializers.IntegerField(read_only=True, default=None)

    class Meta:
        model = Software
        fields = (
            'id', 'url', 'display_url', 'display', 'name', 'slug', 'manufacturer', 'kind', 'platform', 'purl', 'cpe',
            'eol_product', 'advisory_match', 'homepage', 'installation_count', 'description', 'owner', 'comments',
            'tags', 'custom_fields', 'created', 'last_updated',
        )
        brief_fields = ('id', 'url', 'display', 'name', 'slug', 'description')


class InstallationSerializer(PrimaryModelSerializer):
    software = SoftwareSerializer(nested=True)
    device = DeviceSerializer(nested=True, required=False, allow_null=True)
    virtual_machine = VirtualMachineSerializer(nested=True, required=False, allow_null=True)
    status = ChoiceField(choices=InstallationStatusChoices, required=False)
    source = ChoiceField(choices=InstallationSourceChoices, required=False)
    distribution = ChoiceField(choices=DistributionChoices, required=False, allow_blank=True)
    ecosystem = ChoiceField(choices=EcosystemChoices, required=False, allow_blank=True)
    depends_on = serializers.PrimaryKeyRelatedField(
        queryset=Installation.objects.all(), many=True, required=False,
        help_text='IDs of the installations this one depends on',
    )
    services = SerializedPKRelatedField(
        queryset=Service.objects.all(), serializer=ServiceSerializer, nested=True, required=False, many=True,
    )

    class Meta:
        model = Installation
        fields = (
            'id', 'url', 'display_url', 'display', 'software', 'version', 'instance', 'device', 'virtual_machine',
            'status', 'depends_on', 'services', 'source', 'last_seen', 'package', 'package_version', 'source_package',
            'origin', 'distribution', 'distribution_release', 'ecosystem', 'description', 'owner', 'comments', 'tags',
            'custom_fields', 'created', 'last_updated',
        )
        brief_fields = ('id', 'url', 'display', 'software', 'version', 'instance', 'description')

    def validate(self, data):
        data = super().validate(data)
        device = data.get('device', getattr(self.instance, 'device', None))
        vm = data.get('virtual_machine', getattr(self.instance, 'virtual_machine', None))
        if bool(device) == bool(vm):
            raise serializers.ValidationError('Give a device or a virtual machine (one of them).')
        if self.instance and 'depends_on' in data and (cycle := self.instance.dependency_cycle(data['depends_on'])):
            raise serializers.ValidationError({'depends_on': f'{cycle} already depends on this one.'})
        return data


class AdvisorySerializer(PrimaryModelSerializer):
    source = ChoiceField(choices=AdvisorySourceChoices, required=False)
    severity = ChoiceField(choices=SeverityChoices, required=False, allow_blank=True)

    class Meta:
        model = Advisory
        fields = (
            'id', 'url', 'display_url', 'display', 'identifier', 'source', 'title', 'document_url', 'severity', 'cvss',
            'epss', 'cves', 'kev', 'products', 'summary', 'published', 'updated', 'description', 'owner',
            'comments', 'tags', 'custom_fields', 'created', 'last_updated',
        )
        brief_fields = ('id', 'url', 'display', 'identifier', 'title', 'description')


class AdvisoryMatchSerializer(PrimaryModelSerializer):
    advisory = AdvisorySerializer(nested=True)
    installation = InstallationSerializer(nested=True)
    status = ChoiceField(choices=MatchStatusChoices, required=False)
    priority = ChoiceField(choices=PriorityChoices, required=False)

    class Meta:
        model = AdvisoryMatch
        fields = (
            'id', 'url', 'display_url', 'display', 'advisory', 'installation', 'status', 'priority', 'cves',
            'known_exploited', 'reviewed', 'reason', 'description', 'owner', 'comments', 'tags', 'custom_fields',
            'created', 'last_updated',
        )
        read_only_fields = ('reason',)
        brief_fields = ('id', 'url', 'display', 'status', 'priority', 'description')


class TodoSerializer(PrimaryModelSerializer):
    site = SiteSerializer(nested=True, required=False, allow_null=True)
    device = DeviceSerializer(nested=True, required=False, allow_null=True)
    virtual_machine = VirtualMachineSerializer(nested=True, required=False, allow_null=True)
    advisory = AdvisorySerializer(nested=True, required=False, allow_null=True)
    status = ChoiceField(choices=TodoStatusChoices, required=False)
    priority = ChoiceField(choices=TodoPriorityChoices, required=False)
    kind = ChoiceField(choices=TodoKindChoices, required=False)

    class Meta:
        model = Todo
        fields = (
            'id', 'url', 'display_url', 'display', 'channel', 'key', 'site', 'site_slug', 'kind', 'source', 'title',
            'summary', 'priority', 'status', 'host', 'device', 'virtual_machine', 'advisory', 'link', 'action',
            'log_url', 'first_seen', 'last_seen', 'closed', 'occurrences', 'description', 'owner', 'comments',
            'tags', 'custom_fields', 'created', 'last_updated',
        )
        brief_fields = ('id', 'url', 'display', 'title', 'priority', 'status', 'description')


class ExpectedRunSerializer(PrimaryModelSerializer):
    site = SiteSerializer(nested=True, required=False, allow_null=True)

    class Meta:
        model = ExpectedRun
        fields = (
            'id', 'url', 'display_url', 'display', 'site', 'site_slug', 'unit', 'every', 'enabled', 'learned',
            'host', 'last_run', 'last_result', 'last_success', 'description', 'owner', 'comments', 'tags',
            'custom_fields', 'created', 'last_updated',
        )
        brief_fields = ('id', 'url', 'display', 'unit', 'site_slug', 'every', 'description')
