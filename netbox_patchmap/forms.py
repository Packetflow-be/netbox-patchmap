from django import forms
from django.utils import timezone
from django.utils.text import slugify
from django.utils.translation import gettext_lazy as _

from dcim.models import Device, Manufacturer, Platform, Site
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
    TodoKindChoices,
    TodoPriorityChoices,
    TodoStatusChoices,
)
from .models import Advisory, AdvisoryMatch, ExpectedRun, Installation, Software, Todo

__all__ = (
    'ExpectedRunBulkEditForm',
    'ExpectedRunFilterForm',
    'ExpectedRunForm',
    'ExpectedRunImportForm',
    'TodoBulkEditForm',
    'TodoFilterForm',
    'TodoForm',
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
        FieldSet('software_id', 'version', 'status', 'source', 'stale', 'is_package', name=_('Installation')),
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
    is_package = forms.NullBooleanField(
        label=_('Language package'), required=False,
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


YES_NO = ((None, '---------'), (True, _('Yes')), (False, _('No')))


#
# To-dos
#

class TodoForm(PrimaryModelForm):
    site = DynamicModelChoiceField(label=_('Site'), queryset=Site.objects.all(), required=False)
    device = DynamicModelChoiceField(label=_('Device'), queryset=Device.objects.all(), required=False)
    virtual_machine = DynamicModelChoiceField(label=_('Virtual machine'), queryset=VirtualMachine.objects.all(),
                                              required=False)
    key = forms.CharField(label=_('Key'), max_length=200, required=False,
                          help_text=_('Left empty for a to-do entered by hand: made from the title'))

    fieldsets = (
        FieldSet('title', 'status', 'priority', 'channel', 'key', 'site', 'tags', name=_('To-do')),
        FieldSet('device', 'virtual_machine', 'link', 'action', 'summary', name=_('Details')),
    )

    class Meta:
        model = Todo
        fields = ('title', 'status', 'priority', 'channel', 'key', 'site', 'device', 'virtual_machine', 'link',
                  'action', 'summary', 'description', 'owner', 'comments', 'tags')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not self.instance.pk:
            self.initial.setdefault('channel', 'manual')

    def clean(self):
        super().clean()
        data = self.cleaned_data
        if not self.instance.pk:
            self.instance.kind = TodoKindChoices.MANUAL
            self.instance.source = 'manual'
        if not data.get('key'):
            stamp = f'{timezone.now():%Y%m%d%H%M%S}'
            data['key'] = self.instance.key or f"{slugify(data.get('title') or 'todo')[:150]}-{stamp}"
        site = data.get('site')
        self.instance.site_slug = site.slug if site else (self.instance.site_slug if self.instance.pk else '')
        return data


class TodoBulkEditForm(PrimaryModelBulkEditForm):
    status = forms.ChoiceField(label=_('Status'), choices=add_blank_choice(TodoStatusChoices), required=False)
    priority = forms.ChoiceField(label=_('Priority'), choices=add_blank_choice(TodoPriorityChoices), required=False)

    model = Todo
    fieldsets = (FieldSet('status', 'priority', 'description'),)
    nullable_fields = ('description', 'comments')


class TodoFilterForm(PrimaryModelFilterSetForm):
    model = Todo
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('open', 'status', 'priority', 'kind', 'channel', name=_('To-do')),
        FieldSet('site_id', 'device_id', 'virtual_machine_id', name=_('Where')),
    )
    open = forms.NullBooleanField(label=_('Open'), required=False, widget=forms.Select(choices=YES_NO))
    status = forms.MultipleChoiceField(label=_('Status'), choices=TodoStatusChoices, required=False)
    priority = forms.MultipleChoiceField(label=_('Priority'), choices=TodoPriorityChoices, required=False)
    kind = forms.MultipleChoiceField(label=_('Kind'), choices=TodoKindChoices, required=False)
    channel = forms.MultipleChoiceField(label=_('Channel'), required=False, choices=(
        ('runs', 'runs'), ('patching', 'patching'), ('advisories', 'advisories'), ('patchmap', 'patchmap'),
        ('manual', 'manual')))
    site_id = DynamicModelMultipleChoiceField(queryset=Site.objects.all(), required=False, label=_('Site'))
    device_id = DynamicModelMultipleChoiceField(queryset=Device.objects.all(), required=False, label=_('Device'))
    virtual_machine_id = DynamicModelMultipleChoiceField(queryset=VirtualMachine.objects.all(), required=False,
                                                         label=_('Virtual machine'))
    tag = TagFilterField(model)


#
# Expected runs
#

class ExpectedRunForm(PrimaryModelForm):
    site = DynamicModelChoiceField(label=_('Site'), queryset=Site.objects.all(), required=False)

    fieldsets = (
        FieldSet('unit', 'site', 'site_slug', 'every', 'enabled', 'host', 'description', 'tags',
                 name=_('Expected run')),
    )

    class Meta:
        model = ExpectedRun
        fields = ('unit', 'site', 'site_slug', 'every', 'enabled', 'host', 'description', 'owner', 'comments',
                  'tags')

    def clean(self):
        super().clean()
        site = self.cleaned_data.get('site')
        if site and not self.cleaned_data.get('site_slug'):
            self.cleaned_data['site_slug'] = site.slug
        return self.cleaned_data


class ExpectedRunImportForm(PrimaryModelImportForm):
    site = CSVModelChoiceField(label=_('Site'), queryset=Site.objects.all(), required=False, to_field_name='slug')

    class Meta:
        model = ExpectedRun
        fields = ('unit', 'site', 'site_slug', 'every', 'enabled', 'host', 'description', 'comments', 'tags')

    def clean(self):
        super().clean()
        site = self.cleaned_data.get('site')
        if site and not self.cleaned_data.get('site_slug'):
            self.cleaned_data['site_slug'] = site.slug
        return self.cleaned_data


class ExpectedRunBulkEditForm(PrimaryModelBulkEditForm):
    every = forms.IntegerField(label=_('Every (minutes)'), min_value=1, required=False)
    enabled = forms.NullBooleanField(label=_('Enabled'), required=False, widget=forms.Select(choices=YES_NO))

    model = ExpectedRun
    fieldsets = (FieldSet('every', 'enabled', 'description'),)
    nullable_fields = ('description', 'comments')


class ExpectedRunFilterForm(PrimaryModelFilterSetForm):
    model = ExpectedRun
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('site_id', 'enabled', 'learned', 'overdue', name=_('Expected run')),
    )
    site_id = DynamicModelMultipleChoiceField(queryset=Site.objects.all(), required=False, label=_('Site'))
    enabled = forms.NullBooleanField(label=_('Enabled'), required=False, widget=forms.Select(choices=YES_NO))
    learned = forms.NullBooleanField(label=_('Learned'), required=False, widget=forms.Select(choices=YES_NO))
    overdue = forms.NullBooleanField(label=_('Overdue'), required=False, widget=forms.Select(choices=YES_NO))
    tag = TagFilterField(model)
