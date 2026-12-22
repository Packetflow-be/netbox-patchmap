import datetime

import django_filters
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext as _

from dcim.models import Device, Manufacturer, Platform, Site
from netbox.filtersets import PrimaryModelFilterSet
from netbox.plugins import get_plugin_config
from virtualization.models import VirtualMachine

from .choices import (
    AdvisorySourceChoices,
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
from .models import Advisory, AdvisoryMatch, ExpectedRun, Installation, Software, Todo

__all__ = ('AdvisoryFilterSet', 'AdvisoryMatchFilterSet', 'ExpectedRunFilterSet', 'InstallationFilterSet',
           'SoftwareFilterSet', 'TodoFilterSet', 'stale_q')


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
    is_package = django_filters.BooleanFilter(method='filter_is_package', label=_('Language package'))
    platform_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Platform.objects.all(), distinct=False, label=_('Platform family (ID)'),
    )
    platform = django_filters.ModelMultipleChoiceFilter(
        field_name='platform__slug', queryset=Platform.objects.all(), to_field_name='slug', distinct=False,
        label=_('Platform family (slug)'),
    )

    def filter_is_package(self, queryset, name, value):
        q = Q(purl__startswith='pkg:pypi/', slug__startswith='pypi-')
        return queryset.filter(q) if value else queryset.exclude(q)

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
    ecosystem = django_filters.MultipleChoiceFilter(choices=EcosystemChoices, distinct=False)
    is_package = django_filters.BooleanFilter(method='filter_is_package', label=_('Language package'))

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

    def filter_is_package(self, queryset, name, value):
        return queryset.exclude(ecosystem='') if value else queryset.filter(ecosystem='')

    def filter_stale(self, queryset, name, value):
        if value is None:
            return queryset
        return queryset.filter(stale_q()) if value else queryset.exclude(stale_q())


class AdvisoryFilterSet(PrimaryModelFilterSet):
    source = django_filters.MultipleChoiceFilter(choices=AdvisorySourceChoices, distinct=False)
    severity = django_filters.MultipleChoiceFilter(choices=SeverityChoices, distinct=False)
    cve = django_filters.CharFilter(method='filter_cve', label=_('CVE'))
    known_exploited = django_filters.BooleanFilter(method='filter_kev', label=_('Known exploited'))
    software_id = django_filters.ModelMultipleChoiceFilter(
        field_name='matches__installation__software', queryset=Software.objects.all(), label=_('Software (ID)'),
    )
    open = django_filters.BooleanFilter(method='filter_open', label=_('Open on an installation'))

    class Meta:
        model = Advisory
        fields = ('id', 'identifier', 'title', 'published', 'updated')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(Q(identifier__icontains=value) | Q(title__icontains=value)
                               | Q(cves__contains=[value.strip().upper()]))

    def filter_cve(self, queryset, name, value):
        return queryset.filter(cves__contains=[value.strip().upper()]) if value else queryset

    def filter_kev(self, queryset, name, value):
        if value is None:
            return queryset
        return queryset.exclude(kev={}) if value else queryset.filter(kev={})

    def filter_open(self, queryset, name, value):
        if value is None:
            return queryset
        q = Q(matches__status__in=MatchStatusChoices.OPEN)
        return queryset.filter(q).distinct() if value else queryset.exclude(q)


class AdvisoryMatchFilterSet(PrimaryModelFilterSet):
    advisory_id = django_filters.ModelMultipleChoiceFilter(queryset=Advisory.objects.all(), distinct=False,
                                                           label=_('Advisory (ID)'))
    installation_id = django_filters.ModelMultipleChoiceFilter(queryset=Installation.objects.all(), distinct=False,
                                                               label=_('Installation (ID)'))
    software_id = django_filters.ModelMultipleChoiceFilter(field_name='installation__software',
                                                           queryset=Software.objects.all(), distinct=False,
                                                           label=_('Software (ID)'))
    device_id = django_filters.ModelMultipleChoiceFilter(field_name='installation__device',
                                                         queryset=Device.objects.all(), distinct=False,
                                                         label=_('Device (ID)'))
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(field_name='installation__virtual_machine',
                                                                  queryset=VirtualMachine.objects.all(),
                                                                  distinct=False, label=_('Virtual machine (ID)'))
    status = django_filters.MultipleChoiceFilter(choices=MatchStatusChoices, distinct=False)
    priority = django_filters.MultipleChoiceFilter(choices=PriorityChoices, distinct=False)
    open = django_filters.BooleanFilter(method='filter_open', label=_('Open (affected or check)'))

    class Meta:
        model = AdvisoryMatch
        fields = ('id', 'known_exploited', 'reviewed')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(Q(advisory__identifier__icontains=value) | Q(advisory__title__icontains=value)
                               | Q(installation__software__name__icontains=value)
                               | Q(installation__device__name__icontains=value)
                               | Q(installation__virtual_machine__name__icontains=value))

    def filter_open(self, queryset, name, value):
        if value is None:
            return queryset
        q = Q(status__in=MatchStatusChoices.OPEN)
        return queryset.filter(q) if value else queryset.exclude(q)


class TodoFilterSet(PrimaryModelFilterSet):
    status = django_filters.MultipleChoiceFilter(choices=TodoStatusChoices, distinct=False)
    priority = django_filters.MultipleChoiceFilter(choices=TodoPriorityChoices, distinct=False)
    kind = django_filters.MultipleChoiceFilter(choices=TodoKindChoices, distinct=False)
    site_id = django_filters.ModelMultipleChoiceFilter(queryset=Site.objects.all(), distinct=False,
                                                       label=_('Site (ID)'))
    site = django_filters.ModelMultipleChoiceFilter(field_name='site__slug', queryset=Site.objects.all(),
                                                    to_field_name='slug', distinct=False, label=_('Site (slug)'))
    device_id = django_filters.ModelMultipleChoiceFilter(queryset=Device.objects.all(), distinct=False,
                                                         label=_('Device (ID)'))
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(queryset=VirtualMachine.objects.all(),
                                                                  distinct=False, label=_('Virtual machine (ID)'))
    advisory_id = django_filters.ModelMultipleChoiceFilter(queryset=Advisory.objects.all(), distinct=False,
                                                           label=_('Advisory (ID)'))
    open = django_filters.BooleanFilter(method='filter_open', label=_('Open'))

    class Meta:
        model = Todo
        fields = ('id', 'channel', 'key', 'site_slug', 'source', 'host', 'title', 'first_seen', 'last_seen', 'closed')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(Q(title__icontains=value) | Q(key__icontains=value) | Q(host__icontains=value)
                               | Q(summary__icontains=value))

    def filter_open(self, queryset, name, value):
        if value is None:
            return queryset
        q = Q(status=TodoStatusChoices.OPEN)
        return queryset.filter(q) if value else queryset.exclude(q)


class ExpectedRunFilterSet(PrimaryModelFilterSet):
    site_id = django_filters.ModelMultipleChoiceFilter(queryset=Site.objects.all(), distinct=False,
                                                       label=_('Site (ID)'))
    overdue = django_filters.BooleanFilter(method='filter_overdue', label=_('Overdue'))

    class Meta:
        model = ExpectedRun
        fields = ('id', 'site_slug', 'unit', 'every', 'enabled', 'learned', 'host', 'last_result')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(Q(unit__icontains=value) | Q(host__icontains=value) | Q(site_slug__icontains=value))

    def filter_overdue(self, queryset, name, value):
        if value is None:
            return queryset
        ids = [e.pk for e in queryset if e.is_overdue]
        return queryset.filter(pk__in=ids) if value else queryset.exclude(pk__in=ids)
