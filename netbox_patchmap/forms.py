from django import forms
from django.utils.translation import gettext_lazy as _

from dcim.models import Device, Manufacturer, Platform
from ipam.models import Service
from netbox.forms import PrimaryModelBulkEditForm, PrimaryModelFilterSetForm, PrimaryModelForm, PrimaryModelImportForm
from utilities.forms import add_blank_choice
from utilities.forms.fields import (
    CSVChoiceField,
    CSVModelChoiceField,
    DynamicModelChoiceField,
    DynamicModelMultipleChoiceField,
    SlugField,
    TagFilterField,
)
from utilities.forms.rendering import FieldSet
from utilities.forms.widgets import DateTimePicker
from virtualization.models import VirtualMachine

from .choices import (
    AdvisorySourceChoices,
    InstallationSourceChoices,
    InstallationStatusChoices,
    MatchStatusChoices,
    PriorityChoices,
    SeverityChoices,
    SoftwareKindChoices,
)
from .models import Advisory, AdvisoryMatch, Installation, Software

__all__ = (
    'AdvisoryFilterForm',
    'AdvisoryForm',
    'AdvisoryMatchBulkEditForm',
    'AdvisoryMatchFilterForm',
    'AdvisoryMatchForm',
    'InstallationBulkEditForm',
    'InstallationFilterForm',
    'InstallationForm',
    'InstallationImportForm',
    'SoftwareBulkEditForm',
    'SoftwareFilterForm',
    'SoftwareForm',
    'SoftwareImportForm',
)


#
# Software
#

class SoftwareForm(PrimaryModelForm):
    slug = SlugField()
    manufacturer = DynamicModelChoiceField(label=_('Vendor'), queryset=Manufacturer.objects.all(), required=False)
    platform = DynamicModelChoiceField(
        label=_('Platform family'), queryset=Platform.objects.all(), required=False,
        help_text=_('Hosts on this platform or below it run this software (installation source: platform)'),
    )

    fieldsets = (
        FieldSet('name', 'slug', 'manufacturer', 'kind', 'platform', 'homepage', 'description', 'tags',
                 name=_('Software')),
        FieldSet('purl', 'cpe', 'eol_product', 'advisory_match', name=_('Identifiers (advisories, end of life)')),
    )

    class Meta:
        model = Software
        fields = ('name', 'slug', 'manufacturer', 'kind', 'platform', 'homepage', 'purl', 'cpe', 'eol_product',
                  'advisory_match', 'description', 'owner', 'comments', 'tags')


class SoftwareBulkEditForm(PrimaryModelBulkEditForm):
    manufacturer = DynamicModelChoiceField(label=_('Vendor'), queryset=Manufacturer.objects.all(), required=False)
    kind = forms.ChoiceField(label=_('Kind'), choices=add_blank_choice(SoftwareKindChoices), required=False)
    platform = DynamicModelChoiceField(label=_('Platform family'), queryset=Platform.objects.all(), required=False)

    model = Software
    fieldsets = (FieldSet('manufacturer', 'kind', 'platform', 'description'),)
    nullable_fields = ('manufacturer', 'platform', 'description', 'comments')


class SoftwareImportForm(PrimaryModelImportForm):
    manufacturer = CSVModelChoiceField(label=_('Vendor'), queryset=Manufacturer.objects.all(), required=False,
                                       to_field_name='name')
    kind = CSVChoiceField(label=_('Kind'), choices=SoftwareKindChoices, required=False)
    platform = CSVModelChoiceField(label=_('Platform family'), queryset=Platform.objects.all(), required=False,
                                   to_field_name='slug')

    class Meta:
        model = Software
        fields = ('name', 'slug', 'manufacturer', 'kind', 'platform', 'homepage', 'purl', 'cpe', 'eol_product',
                  'advisory_match', 'description', 'owner', 'comments', 'tags')


class SoftwareFilterForm(PrimaryModelFilterSetForm):
    model = Software
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('manufacturer_id', 'kind', 'platform_id', name=_('Software')),
    )
    manufacturer_id = DynamicModelMultipleChoiceField(
        queryset=Manufacturer.objects.all(), required=False, label=_('Vendor'),
    )
    platform_id = DynamicModelMultipleChoiceField(
        queryset=Platform.objects.all(), required=False, label=_('Platform family'),
    )
    kind = forms.MultipleChoiceField(label=_('Kind'), choices=SoftwareKindChoices, required=False)
    tag = TagFilterField(model)


#
# Installations
#

class InstallationForm(PrimaryModelForm):
    software = DynamicModelChoiceField(label=_('Software'), queryset=Software.objects.all())
    device = DynamicModelChoiceField(label=_('Device'), queryset=Device.objects.all(), required=False)
    virtual_machine = DynamicModelChoiceField(
        label=_('Virtual machine'), queryset=VirtualMachine.objects.all(), required=False,
    )
    depends_on = DynamicModelMultipleChoiceField(
        label=_('Depends on'), queryset=Installation.objects.all(), required=False,
        help_text=_('What this needs to run, e.g. NetBox depends on PostgreSQL and Redis'),
    )
    services = DynamicModelMultipleChoiceField(
        label=_('Services'), queryset=Service.objects.all(), required=False,
        help_text=_('Ports it listens on (IPAM services)'),
    )

    fieldsets = (
        FieldSet('software', 'version', 'instance', 'status', 'description', 'tags', name=_('Installation')),
        FieldSet('device', 'virtual_machine', name=_('Runs on (one of)')),
        FieldSet('depends_on', 'services', name=_('Relations')),
        FieldSet('source', 'last_seen', name=_('Record')),
        FieldSet('package', 'package_version', 'source_package', 'origin', 'distribution', 'distribution_release',
                 name=_('Package')),
    )

    class Meta:
        model = Installation
        fields = ('software', 'version', 'instance', 'device', 'virtual_machine', 'status', 'depends_on', 'services',
                  'source', 'last_seen', 'package', 'package_version', 'source_package', 'origin', 'distribution',
                  'distribution_release', 'description', 'owner', 'comments', 'tags')
        widgets = {'last_seen': DateTimePicker()}

    def clean(self):
        super().clean()
        if bool(self.cleaned_data.get('device')) == bool(self.cleaned_data.get('virtual_machine')):
            raise forms.ValidationError(_('Give a device or a virtual machine (one of them).'))
        deps = self.cleaned_data.get('depends_on') or []
        if cycle := self.instance.dependency_cycle(deps):
            raise forms.ValidationError({'depends_on': _('{dep} already depends on this one.').format(dep=cycle)})
        return self.cleaned_data


class InstallationBulkEditForm(PrimaryModelBulkEditForm):
    version = forms.CharField(label=_('Version'), max_length=100, required=False)
    status = forms.ChoiceField(label=_('Status'), choices=add_blank_choice(InstallationStatusChoices), required=False)
    source = forms.ChoiceField(label=_('Source'), choices=add_blank_choice(InstallationSourceChoices), required=False)

    model = Installation
    fieldsets = (FieldSet('version', 'status', 'source', 'description'),)
    nullable_fields = ('description', 'comments')


class InstallationImportForm(PrimaryModelImportForm):
    software = CSVModelChoiceField(label=_('Software'), queryset=Software.objects.all(), to_field_name='name')
    device = CSVModelChoiceField(label=_('Device'), queryset=Device.objects.all(), required=False,
                                 to_field_name='name')
    virtual_machine = CSVModelChoiceField(label=_('Virtual machine'), queryset=VirtualMachine.objects.all(),
                                          required=False, to_field_name='name')
    status = CSVChoiceField(label=_('Status'), choices=InstallationStatusChoices, required=False)
    source = CSVChoiceField(label=_('Source'), choices=InstallationSourceChoices, required=False)

    class Meta:
        model = Installation
        fields = ('software', 'version', 'instance', 'device', 'virtual_machine', 'status', 'source', 'description',
                  'owner', 'comments', 'tags')


class InstallationFilterForm(PrimaryModelFilterSetForm):
    model = Installation
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('software_id', 'version', 'status', 'source', 'stale', name=_('Installation')),
        FieldSet('device_id', 'virtual_machine_id', name=_('Runs on')),
    )
    software_id = DynamicModelMultipleChoiceField(queryset=Software.objects.all(), required=False,
                                                  label=_('Software'))
    version = forms.CharField(label=_('Version'), required=False)
    status = forms.MultipleChoiceField(label=_('Status'), choices=InstallationStatusChoices, required=False)
    source = forms.MultipleChoiceField(label=_('Source'), choices=InstallationSourceChoices, required=False)
    stale = forms.NullBooleanField(
        label=_('Stale'), required=False,
        widget=forms.Select(choices=((None, '---------'), (True, _('Yes')), (False, _('No')))),
    )
    device_id = DynamicModelMultipleChoiceField(queryset=Device.objects.all(), required=False, label=_('Device'))
    virtual_machine_id = DynamicModelMultipleChoiceField(
        queryset=VirtualMachine.objects.all(), required=False, label=_('Virtual machine'),
    )
    tag = TagFilterField(model)


#
# Advisories
#

class AdvisoryForm(PrimaryModelForm):
    fieldsets = (
        FieldSet('identifier', 'source', 'title', 'document_url', 'severity', 'cvss', 'cves', 'published', 'tags',
                 name=_('Advisory')),
        FieldSet('summary', name=_('Summary')),
    )

    class Meta:
        model = Advisory
        fields = ('identifier', 'source', 'title', 'document_url', 'severity', 'cvss', 'cves', 'published', 'summary',
                  'description', 'owner', 'comments', 'tags')
        widgets = {'published': DateTimePicker()}


class AdvisoryFilterForm(PrimaryModelFilterSetForm):
    model = Advisory
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('source', 'severity', 'cve', 'known_exploited', 'open', 'software_id', name=_('Advisory')),
    )
    source = forms.MultipleChoiceField(label=_('Source'), choices=AdvisorySourceChoices, required=False)
    severity = forms.MultipleChoiceField(label=_('Severity'), choices=SeverityChoices, required=False)
    cve = forms.CharField(label=_('CVE'), required=False)
    known_exploited = forms.NullBooleanField(label=_('Known exploited'), required=False, widget=forms.Select(
        choices=((None, '---------'), (True, _('Yes')), (False, _('No')))))
    open = forms.NullBooleanField(label=_('Open on an installation'), required=False, widget=forms.Select(
        choices=((None, '---------'), (True, _('Yes')), (False, _('No')))))
    software_id = DynamicModelMultipleChoiceField(queryset=Software.objects.all(), required=False,
                                                  label=_('Software'))
    tag = TagFilterField(model)


class AdvisoryMatchForm(PrimaryModelForm):
    advisory = DynamicModelChoiceField(label=_('Advisory'), queryset=Advisory.objects.all())
    installation = DynamicModelChoiceField(label=_('Installation'), queryset=Installation.objects.all())

    fieldsets = (
        FieldSet('advisory', 'installation', 'status', 'priority', 'reviewed', 'description', 'tags',
                 name=_('Match')),
    )

    class Meta:
        model = AdvisoryMatch
        fields = ('advisory', 'installation', 'status', 'priority', 'reviewed', 'description', 'owner', 'comments',
                  'tags')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not self.instance.pk:
            self.initial.setdefault('reviewed', True)

    def clean(self):
        super().clean()
        # A person who changes the status reviewed it: the import keeps it from now on
        if self.instance.pk and 'status' in self.changed_data:
            self.cleaned_data['reviewed'] = True
        return self.cleaned_data


class AdvisoryMatchBulkEditForm(PrimaryModelBulkEditForm):
    status = forms.ChoiceField(label=_('Status'), choices=add_blank_choice(MatchStatusChoices), required=False)
    reviewed = forms.NullBooleanField(label=_('Reviewed'), required=False, widget=forms.Select(
        choices=((None, '---------'), (True, _('Yes')), (False, _('No')))))

    model = AdvisoryMatch
    fieldsets = (FieldSet('status', 'reviewed', 'description'),)
    nullable_fields = ('description', 'comments')


class AdvisoryMatchFilterForm(PrimaryModelFilterSetForm):
    model = AdvisoryMatch
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('open', 'status', 'priority', 'known_exploited', 'reviewed', name=_('Match')),
        FieldSet('software_id', 'device_id', 'virtual_machine_id', name=_('Where')),
    )
    open = forms.NullBooleanField(label=_('Open'), required=False, widget=forms.Select(
        choices=((None, '---------'), (True, _('Yes')), (False, _('No')))))
    status = forms.MultipleChoiceField(label=_('Status'), choices=MatchStatusChoices, required=False)
    priority = forms.MultipleChoiceField(label=_('Priority'), choices=PriorityChoices, required=False)
    known_exploited = forms.NullBooleanField(label=_('Known exploited'), required=False, widget=forms.Select(
        choices=((None, '---------'), (True, _('Yes')), (False, _('No')))))
    reviewed = forms.NullBooleanField(label=_('Reviewed'), required=False, widget=forms.Select(
        choices=((None, '---------'), (True, _('Yes')), (False, _('No')))))
    software_id = DynamicModelMultipleChoiceField(queryset=Software.objects.all(), required=False,
                                                  label=_('Software'))
    device_id = DynamicModelMultipleChoiceField(queryset=Device.objects.all(), required=False, label=_('Device'))
    virtual_machine_id = DynamicModelMultipleChoiceField(queryset=VirtualMachine.objects.all(), required=False,
                                                         label=_('Virtual machine'))
    tag = TagFilterField(model)
