import datetime

import django_filters
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext as _

from dcim.models import Device, Manufacturer
from netbox.filtersets import PrimaryModelFilterSet
from netbox.plugins import get_plugin_config
from virtualization.models import VirtualMachine

from .choices import InstallationSourceChoices, InstallationStatusChoices, SoftwareKindChoices
from .models import Installation, Software

__all__ = ('InstallationFilterSet', 'SoftwareFilterSet', 'stale_q')


def stale_q():
    """Reported by automation but not seen for stale_days: the host or the collector stopped reporting."""
    days = get_plugin_config('netbox_patchmap', 'stale_days')
    cutoff = timezone.now() - datetime.timedelta(days=days)
    return ~Q(source=InstallationSourceChoices.MANUAL) & (Q(last_seen__isnull=True) | Q(last_seen__lt=cutoff))


class SoftwareFilterSet(PrimaryModelFilterSet):
    manufacturer_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Manufacturer.objects.all(), distinct=False, label=_('Vendor (ID)'),
    )
    kind = django_filters.MultipleChoiceFilter(choices=SoftwareKindChoices, distinct=False)

    class Meta:
        model = Software
        fields = ('id', 'name', 'slug', 'purl', 'cpe', 'eol_product', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(name__icontains=value) | Q(purl__icontains=value) | Q(cpe__icontains=value)
            | Q(description__icontains=value)
        )


class InstallationFilterSet(PrimaryModelFilterSet):
    software_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Software.objects.all(), distinct=False, label=_('Software (ID)'),
    )
    software = django_filters.ModelMultipleChoiceFilter(
        field_name='software__slug', queryset=Software.objects.all(), to_field_name='slug', distinct=False,
        label=_('Software (slug)'),
    )
    device_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Device.objects.all(), distinct=False, label=_('Device (ID)'),
    )
    device = django_filters.ModelMultipleChoiceFilter(
        field_name='device__name', queryset=Device.objects.all(), to_field_name='name', distinct=False,
        label=_('Device (name)'),
    )
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(
        queryset=VirtualMachine.objects.all(), distinct=False, label=_('Virtual machine (ID)'),
    )
    virtual_machine = django_filters.ModelMultipleChoiceFilter(
        field_name='virtual_machine__name', queryset=VirtualMachine.objects.all(), to_field_name='name',
        distinct=False, label=_('Virtual machine (name)'),
    )
    depends_on_id = django_filters.ModelMultipleChoiceFilter(
        field_name='depends_on', queryset=Installation.objects.all(), label=_('Depends on (ID)'),
    )
    required_by_id = django_filters.ModelMultipleChoiceFilter(
        field_name='required_by', queryset=Installation.objects.all(), label=_('Required by (ID)'),
    )
    status = django_filters.MultipleChoiceFilter(choices=InstallationStatusChoices, distinct=False)
    source = django_filters.MultipleChoiceFilter(choices=InstallationSourceChoices, distinct=False)
    stale = django_filters.BooleanFilter(method='filter_stale', label=_('Stale'))

    class Meta:
        model = Installation
        fields = ('id', 'version', 'instance', 'last_seen', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(software__name__icontains=value) | Q(version__icontains=value) | Q(instance__icontains=value)
            | Q(device__name__icontains=value) | Q(virtual_machine__name__icontains=value)
            | Q(description__icontains=value)
        )

    def filter_stale(self, queryset, name, value):
        if value is None:
            return queryset
        return queryset.filter(stale_q()) if value else queryset.exclude(stale_q())
