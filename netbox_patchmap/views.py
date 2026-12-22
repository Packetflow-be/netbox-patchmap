import datetime

from django.db.models import Count, Q
from django.shortcuts import render
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django.views.generic import View

from dcim.models import Device
from extras.ui.panels import CustomFieldsPanel, TagsPanel
from netbox.plugins import get_plugin_config
from netbox.ui import actions, attrs, layout, panels
from netbox.views import generic
from utilities.views import ContentTypePermissionRequiredMixin, ViewTab, register_model_view
from virtualization.models import VirtualMachine

from . import filtersets, forms, tables
from .choices import InstallationStatusChoices, MatchStatusChoices, TodoStatusChoices
from .filtersets import stale_q
from .models import Advisory, AdvisoryMatch, ExpectedRun, Installation, Software, Todo
from .packages import package_groups
from .stack import dependency_rows, host_rows
from .versions import version_key

INSTALLATION_RELATED = ('software', 'device', 'virtual_machine')


#
# Panels
#

class SoftwarePanel(panels.ObjectAttributesPanel):
    name = attrs.TextAttr('name')
    manufacturer = attrs.RelatedObjectAttr('manufacturer', linkify=True, label=_('Vendor'))
    kind = attrs.ChoiceAttr('kind')
    platform = attrs.RelatedObjectAttr('platform', linkify=True, label=_('Platform family'))
    homepage = attrs.TextAttr('homepage', label=_('Homepage'))
    description = attrs.TextAttr('description')


class SoftwareIdentifiersPanel(panels.ObjectAttributesPanel):
    title = _('Identifiers')
    purl = attrs.TextAttr('purl', label=_('Package URL'), copy_button=True)
    cpe = attrs.TextAttr('cpe', label=_('CPE'), copy_button=True)
    eol_product = attrs.TextAttr('eol_product', label=_('endoflife.date'))
    advisory_match = attrs.TextAttr('advisory_match', label=_('Advisory match'), style='font-monospace')


class VersionsPanel(panels.Panel):
    """Versions in use across all hosts; the newest first."""
    template_name = 'netbox_patchmap/inc/versions_panel.html'
    title = _('Versions in use')

    def get_context(self, context):
        return {**super().get_context(context), 'versions': context['object'].versions_in_use()}


class InstallationPanel(panels.ObjectAttributesPanel):
    software = attrs.RelatedObjectAttr('software', linkify=True)
    version = attrs.TextAttr('version')
    instance = attrs.TextAttr('instance')
    device = attrs.RelatedObjectAttr('device', linkify=True)
    virtual_machine = attrs.RelatedObjectAttr('virtual_machine', linkify=True, label=_('Virtual machine'))
    status = attrs.ChoiceAttr('status')
    services = attrs.RelatedObjectListAttr('services', linkify=True, label=_('Services'))
    description = attrs.TextAttr('description')


class RecordPanel(panels.ObjectAttributesPanel):
    title = _('Record')
    source = attrs.ChoiceAttr('source')
    last_seen = attrs.DateTimeAttr('last_seen', label=_('Last seen'))
    package = attrs.TextAttr('package', label=_('Package'))
    package_version = attrs.TextAttr('package_version', label=_('Package version'), style='font-monospace')
    source_package = attrs.TextAttr('source_package', label=_('Source package'))
    origin = attrs.TextAttr('origin', label=_('Origin'))
    distribution = attrs.ChoiceAttr('distribution')
    distribution_release = attrs.TextAttr('distribution_release', label=_('Release'))


class TreePanel(panels.Panel):
    """An installation's dependencies (or what needs it) as an indented tree, with versions."""
    template_name = 'netbox_patchmap/inc/tree_panel.html'

    def __init__(self, relation, empty, **kwargs):
        super().__init__(**kwargs)
        self.relation = relation
        self.empty = empty

    def get_context(self, context):
        return {**super().get_context(context), 'rows': dependency_rows(context['object'], self.relation),
                'empty': self.empty}


#
# Software
#

@register_model_view(Software, 'list', path='', detail=False)
class SoftwareListView(generic.ObjectListView):
    queryset = Software.objects.annotate(installation_count=Count('installations')) \
        .select_related('manufacturer', 'platform')
    filterset = filtersets.SoftwareFilterSet
    filterset_form = forms.SoftwareFilterForm
    table = tables.SoftwareTable


@register_model_view(Software)
class SoftwareView(generic.ObjectView):
    queryset = Software.objects.all()
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[SoftwarePanel(), SoftwareIdentifiersPanel(), TagsPanel()],
        right_panels=[VersionsPanel(), CustomFieldsPanel(), panels.CommentsPanel()],
        bottom_panels=[
            panels.ObjectsTablePanel(
                'netbox_patchmap.installation',
                filters={'software_id': lambda ctx: ctx['object'].pk},
                exclude_columns=['software'],
                title=_('Where it runs'),
                actions=[actions.AddObject('netbox_patchmap.installation', label=_('Add installation'),
                                           url_params={'software': lambda ctx: ctx['object'].pk})],
            ),
        ],
    )


@register_model_view(Software, 'add', detail=False)
@register_model_view(Software, 'edit')
class SoftwareEditView(generic.ObjectEditView):
    queryset = Software.objects.all()
    form = forms.SoftwareForm


@register_model_view(Software, 'delete')
class SoftwareDeleteView(generic.ObjectDeleteView):
    queryset = Software.objects.all()


@register_model_view(Software, 'bulk_import', path='import', detail=False)
class SoftwareBulkImportView(generic.BulkImportView):
    queryset = Software.objects.all()
    model_form = forms.SoftwareImportForm


@register_model_view(Software, 'bulk_edit', path='edit', detail=False)
class SoftwareBulkEditView(generic.BulkEditView):
    queryset = Software.objects.all()
    filterset = filtersets.SoftwareFilterSet
    table = tables.SoftwareTable
    form = forms.SoftwareBulkEditForm


@register_model_view(Software, 'bulk_delete', path='delete', detail=False)
class SoftwareBulkDeleteView(generic.BulkDeleteView):
    queryset = Software.objects.all()
    filterset = filtersets.SoftwareFilterSet
    table = tables.SoftwareTable


#
# Installations
#

def installation_queryset():
    return Installation.objects.select_related(*INSTALLATION_RELATED).prefetch_related(
        'depends_on__software', 'tags')


@register_model_view(Installation, 'list', path='', detail=False)
class InstallationListView(generic.ObjectListView):
    queryset = installation_queryset()
    filterset = filtersets.InstallationFilterSet
    filterset_form = forms.InstallationFilterForm
    table = tables.InstallationTable


@register_model_view(Installation)
class InstallationView(generic.ObjectView):
    queryset = Installation.objects.select_related(*INSTALLATION_RELATED).prefetch_related('services')
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[InstallationPanel(), RecordPanel(), TagsPanel()],
        bottom_panels=[
            panels.ObjectsTablePanel(
                'netbox_patchmap.advisorymatch',
                filters={'installation_id': lambda ctx: ctx['object'].pk, 'open': 'true'},
                exclude_columns=['installation', 'host'],
                title=_('Open advisories'),
            ),
        ],
        right_panels=[
            TreePanel('depends_on', _('Depends on nothing recorded.'), title=_('Depends on')),
            TreePanel('required_by', _('Nothing recorded needs it.'), title=_('Required by')),
            CustomFieldsPanel(),
            panels.CommentsPanel(),
        ],
    )


@register_model_view(Installation, 'add', detail=False)
@register_model_view(Installation, 'edit')
class InstallationEditView(generic.ObjectEditView):
    queryset = Installation.objects.all()
    form = forms.InstallationForm


@register_model_view(Installation, 'delete')
class InstallationDeleteView(generic.ObjectDeleteView):
    queryset = Installation.objects.all()


@register_model_view(Installation, 'bulk_import', path='import', detail=False)
class InstallationBulkImportView(generic.BulkImportView):
    queryset = Installation.objects.all()
    model_form = forms.InstallationImportForm


@register_model_view(Installation, 'bulk_edit', path='edit', detail=False)
class InstallationBulkEditView(generic.BulkEditView):
    queryset = installation_queryset()
    filterset = filtersets.InstallationFilterSet
    table = tables.InstallationTable
    form = forms.InstallationBulkEditForm


@register_model_view(Installation, 'bulk_delete', path='delete', detail=False)
class InstallationBulkDeleteView(generic.BulkDeleteView):
    queryset = installation_queryset()
    filterset = filtersets.InstallationFilterSet
    table = tables.InstallationTable


#
# The stack of a device or VM (a tab)
#

class HostStackView(generic.ObjectView):
    template_name = 'netbox_patchmap/host_stack.html'
    host_field = None

    def get_extra_context(self, request, instance):
        visible = Installation.objects.restrict(request.user, 'view')
        return {
            'rows': host_rows(instance, visible.filter(ecosystem='')),
            **dict(zip(('packages', 'quiet'), package_groups(visible.filter(**{self.host_field: instance})))),
            'host_field': self.host_field,
            'stale_days': get_plugin_config('netbox_patchmap', 'stale_days'),
        }


def _tab():
    return ViewTab(
        label=_('Software'),
        badge=lambda host: host.patchmap_installations.count(),
        permission='netbox_patchmap.view_installation',
        weight=1500,
    )


@register_model_view(Device, name='patchmap', path='software')
class DeviceStackView(HostStackView):
    queryset = Device.objects.all()
    host_field = 'device'
    tab = _tab()


@register_model_view(VirtualMachine, name='patchmap', path='software')
class VirtualMachineStackView(HostStackView):
    queryset = VirtualMachine.objects.all()
    host_field = 'virtual_machine'
    tab = _tab()


#
# Overview (dashboard page)
#

def overview_context(user):
    """Per software: versions in use, how many hosts, how many stale; plus totals."""
    installations = Installation.objects.restrict(user, 'view')
    active = installations.filter(status=InstallationStatusChoices.ACTIVE, ecosystem='')
    packages = installations.filter(status=InstallationStatusChoices.ACTIVE).exclude(ecosystem='')
    stale = active.filter(stale_q())
    rows = []
    for sw in Software.objects.restrict(user, 'view').annotate(
            n=Count('installations', filter=Q(installations__status=InstallationStatusChoices.ACTIVE,
                                              installations__ecosystem=''))).filter(n__gt=0):
        versions = {}
        for v in active.filter(software=sw).values_list('version', flat=True):
            versions[v] = versions.get(v, 0) + 1
        versions = sorted(versions.items(), key=lambda kv: version_key(kv[0]), reverse=True)
        rows.append({
            'software': sw,
            'versions': versions,
            'spread': len(versions) > 1,
            'hosts': sw.n,
            'stale': stale.filter(software=sw).count(),
        })
    rows.sort(key=lambda r: (not r['spread'], -r['stale'], r['software'].name))
    hosts = (active.exclude(device=None).values('device').distinct().count()
             + active.exclude(virtual_machine=None).values('virtual_machine').distinct().count())
    cutoff = timezone.now() - datetime.timedelta(days=7)
    open_matches = AdvisoryMatch.objects.restrict(user, 'view').filter(
        status__in=MatchStatusChoices.OPEN, installation__status=InstallationStatusChoices.ACTIVE)
    from .todos import data_as_of
    as_of, data_sources = data_as_of()
    todos = Todo.objects.restrict(user, 'view').filter(status=TodoStatusChoices.OPEN)
    return {
        'data_as_of': as_of,
        'data_sources': data_sources,
        'data_stale': bool(as_of and (timezone.now() - as_of).days >= get_plugin_config(
            'netbox_patchmap', 'advisory_max_age_days')),
        'todo_count': todos.count(),
        'todo_urgent': todos.filter(priority__in=('p1', 'p2')).count(),
        'p1_count': open_matches.filter(priority='p1').count(),
        'p2_count': open_matches.filter(priority='p2').count(),
        'open_count': open_matches.count(),
        'open_matches': open_matches.exclude(priority='p3').select_related(
            'advisory', 'installation__software', 'installation__device', 'installation__virtual_machine')
        .order_by('priority', '-advisory__published')[:20],
        'package_count': packages.count(),
        'package_open': packages.filter(advisory_matches__status__in=MatchStatusChoices.OPEN).distinct().count(),
        'rows': rows,
        'software_count': len(rows),
        'installation_count': active.count(),
        'host_count': hosts,
        'spread_count': sum(1 for r in rows if r['spread']),
        'stale_count': stale.count(),
        'stale': stale.select_related(*INSTALLATION_RELATED)[:25],
        'recent': installations.filter(last_updated__gte=cutoff, ecosystem='').select_related(*INSTALLATION_RELATED)
        .order_by('-last_updated')[:15],
        'stale_days': get_plugin_config('netbox_patchmap', 'stale_days'),
    }


class OverviewView(ContentTypePermissionRequiredMixin, View):
    def get_required_permission(self):
        return 'netbox_patchmap.view_installation'

    def get(self, request):
        return render(request, 'netbox_patchmap/overview.html', overview_context(request.user))


class PackagesView(ContentTypePermissionRequiredMixin, View):
    """Python packages: the ones with open advisories, the rest folded; the search looks through all of them."""

    def get_required_permission(self):
        return 'netbox_patchmap.view_installation'

    def get(self, request):
        query = request.GET.get('q', '').strip()
        rows, quiet = package_groups(Installation.objects.restrict(request.user, 'view'), query)
        return render(request, 'netbox_patchmap/packages.html', {
            'packages': rows, 'quiet': quiet, 'query': query, 'show_host': True})


#
# Advisories
#

class AdvisoryPanel(panels.ObjectAttributesPanel):
    identifier = attrs.TextAttr('identifier', copy_button=True)
    title = attrs.TextAttr('title')
    source = attrs.ChoiceAttr('source')
    severity = attrs.ChoiceAttr('severity')
    cvss = attrs.TextAttr('cvss', label=_('CVSS'))
    epss = attrs.TextAttr('epss', label=_('EPSS'))
    document_url = attrs.TemplatedAttr('document_url', label=_('Document'),
                                       template_name='netbox_patchmap/inc/link_attr.html')
    published = attrs.DateTimeAttr('published', spec='minutes')
    updated = attrs.DateTimeAttr('updated', spec='minutes')


class AdvisoryDetailPanel(panels.Panel):
    """CVEs (known exploited marked), affected products with version ranges, summary."""
    template_name = 'netbox_patchmap/inc/advisory_detail.html'
    title = _('Details')


@register_model_view(Advisory, 'list', path='', detail=False)
class AdvisoryListView(generic.ObjectListView):
    queryset = Advisory.objects.annotate(
        open_count=Count('matches', filter=Q(matches__status__in=MatchStatusChoices.OPEN)))
    filterset = filtersets.AdvisoryFilterSet
    filterset_form = forms.AdvisoryFilterForm
    table = tables.AdvisoryTable


@register_model_view(Advisory)
class AdvisoryView(generic.ObjectView):
    queryset = Advisory.objects.all()
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[AdvisoryPanel(), TagsPanel()],
        right_panels=[AdvisoryDetailPanel(), CustomFieldsPanel(), panels.CommentsPanel()],
        bottom_panels=[
            panels.ObjectsTablePanel(
                'netbox_patchmap.advisorymatch',
                filters={'advisory_id': lambda ctx: ctx['object'].pk},
                exclude_columns=['advisory', 'title', 'severity'],
                title=_('Installations'),
            ),
        ],
    )


@register_model_view(Advisory, 'add', detail=False)
@register_model_view(Advisory, 'edit')
class AdvisoryEditView(generic.ObjectEditView):
    queryset = Advisory.objects.all()
    form = forms.AdvisoryForm


@register_model_view(Advisory, 'delete')
class AdvisoryDeleteView(generic.ObjectDeleteView):
    queryset = Advisory.objects.all()


@register_model_view(Advisory, 'bulk_delete', path='delete', detail=False)
class AdvisoryBulkDeleteView(generic.BulkDeleteView):
    queryset = Advisory.objects.all()
    filterset = filtersets.AdvisoryFilterSet
    table = tables.AdvisoryTable


def match_queryset():
    return AdvisoryMatch.objects.select_related(
        'advisory', 'installation__software', 'installation__device', 'installation__virtual_machine')


class MatchPanel(panels.ObjectAttributesPanel):
    advisory = attrs.RelatedObjectAttr('advisory', linkify=True)
    installation = attrs.RelatedObjectAttr('installation', linkify=True)
    status = attrs.ChoiceAttr('status')
    priority = attrs.ChoiceAttr('priority')
    known_exploited = attrs.BooleanAttr('known_exploited', label=_('Known exploited'))
    reviewed = attrs.BooleanAttr('reviewed')
    reason = attrs.TemplatedAttr('reason', label=_('Reason'), template_name='netbox_patchmap/inc/reason_attr.html')
    cves = attrs.TemplatedAttr('cves', label=_('CVEs'), template_name='netbox_patchmap/inc/cves_attr.html')
    description = attrs.TextAttr('description')


@register_model_view(AdvisoryMatch, 'list', path='', detail=False)
class AdvisoryMatchListView(generic.ObjectListView):
    queryset = match_queryset()
    filterset = filtersets.AdvisoryMatchFilterSet
    filterset_form = forms.AdvisoryMatchFilterForm
    table = tables.AdvisoryMatchTable


@register_model_view(AdvisoryMatch)
class AdvisoryMatchView(generic.ObjectView):
    queryset = match_queryset()
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[MatchPanel(), TagsPanel()],
        right_panels=[CustomFieldsPanel(), panels.CommentsPanel()],
    )


@register_model_view(AdvisoryMatch, 'add', detail=False)
@register_model_view(AdvisoryMatch, 'edit')
class AdvisoryMatchEditView(generic.ObjectEditView):
    queryset = AdvisoryMatch.objects.all()
    form = forms.AdvisoryMatchForm


@register_model_view(AdvisoryMatch, 'delete')
class AdvisoryMatchDeleteView(generic.ObjectDeleteView):
    queryset = AdvisoryMatch.objects.all()


@register_model_view(AdvisoryMatch, 'bulk_edit', path='edit', detail=False)
class AdvisoryMatchBulkEditView(generic.BulkEditView):
    queryset = match_queryset()
    filterset = filtersets.AdvisoryMatchFilterSet
    table = tables.AdvisoryMatchTable
    form = forms.AdvisoryMatchBulkEditForm

    def post_save_operations(self, form, obj):
        super().post_save_operations(form, obj)
        # A status set by a person sticks: the import keeps reviewed matches' status
        if form.cleaned_data.get('status') and not obj.reviewed:
            obj.reviewed = True
            obj.save(update_fields=['reviewed', 'reason'])


@register_model_view(AdvisoryMatch, 'bulk_delete', path='delete', detail=False)
class AdvisoryMatchBulkDeleteView(generic.BulkDeleteView):
    queryset = match_queryset()
    filterset = filtersets.AdvisoryMatchFilterSet
    table = tables.AdvisoryMatchTable


#
# To-dos
#

class TodoPanel(panels.ObjectAttributesPanel):
    title = attrs.TextAttr('title')
    status = attrs.ChoiceAttr('status')
    priority = attrs.ChoiceAttr('priority')
    kind = attrs.ChoiceAttr('kind')
    channel = attrs.TextAttr('channel')
    key = attrs.TextAttr('key', style='font-monospace', copy_button=True)
    site = attrs.RelatedObjectAttr('site', linkify=True)
    device = attrs.RelatedObjectAttr('device', linkify=True)
    virtual_machine = attrs.RelatedObjectAttr('virtual_machine', linkify=True, label=_('Virtual machine'))
    host = attrs.TextAttr('host', label=_('Host (as reported)'))
    advisory = attrs.RelatedObjectAttr('advisory', linkify=True)


class TodoRecordPanel(panels.ObjectAttributesPanel):
    title = _('Record')
    source = attrs.TextAttr('source')
    first_seen = attrs.DateTimeAttr('first_seen', spec='minutes', label=_('First seen'))
    last_seen = attrs.DateTimeAttr('last_seen', spec='minutes', label=_('Last seen'))
    closed = attrs.DateTimeAttr('closed', spec='minutes')
    occurrences = attrs.TextAttr('occurrences', label=_('Reports'))
    announced = attrs.DateTimeAttr('announced', spec='minutes', label=_('Announced'))


class TodoDetailPanel(panels.Panel):
    """What to do, the summary, the links (log kept by feedhub)."""
    template_name = 'netbox_patchmap/inc/todo_detail.html'
    title = _('Details')


@register_model_view(Todo, 'list', path='', detail=False)
class TodoListView(generic.ObjectListView):
    queryset = Todo.objects.select_related('site', 'device', 'virtual_machine', 'advisory')
    filterset = filtersets.TodoFilterSet
    filterset_form = forms.TodoFilterForm
    table = tables.TodoTable


@register_model_view(Todo)
class TodoView(generic.ObjectView):
    queryset = Todo.objects.select_related('site', 'device', 'virtual_machine', 'advisory')
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[TodoPanel(), TodoRecordPanel(), TagsPanel()],
        right_panels=[TodoDetailPanel(), CustomFieldsPanel(), panels.CommentsPanel()],
    )


@register_model_view(Todo, 'add', detail=False)
@register_model_view(Todo, 'edit')
class TodoEditView(generic.ObjectEditView):
    queryset = Todo.objects.all()
    form = forms.TodoForm


@register_model_view(Todo, 'delete')
class TodoDeleteView(generic.ObjectDeleteView):
    queryset = Todo.objects.all()


@register_model_view(Todo, 'bulk_edit', path='edit', detail=False)
class TodoBulkEditView(generic.BulkEditView):
    queryset = Todo.objects.select_related('site', 'device', 'virtual_machine', 'advisory')
    filterset = filtersets.TodoFilterSet
    table = tables.TodoTable
    form = forms.TodoBulkEditForm


@register_model_view(Todo, 'bulk_delete', path='delete', detail=False)
class TodoBulkDeleteView(generic.BulkDeleteView):
    queryset = Todo.objects.all()
    filterset = filtersets.TodoFilterSet
    table = tables.TodoTable


#
# Expected runs
#

class ExpectedRunPanel(panels.ObjectAttributesPanel):
    unit = attrs.TextAttr('unit', style='font-monospace', copy_button=True)
    site = attrs.RelatedObjectAttr('site', linkify=True)
    site_slug = attrs.TextAttr('site_slug', label=_('Site (as reported)'))
    every = attrs.TextAttr('every', label=_('Every (minutes)'))
    enabled = attrs.BooleanAttr('enabled')
    learned = attrs.BooleanAttr('learned')
    host = attrs.TextAttr('host')
    last_run = attrs.DateTimeAttr('last_run', spec='minutes', label=_('Last run'))
    last_result = attrs.TextAttr('last_result', label=_('Last result'))
    last_success = attrs.DateTimeAttr('last_success', spec='minutes', label=_('Last success'))
    description = attrs.TextAttr('description')


@register_model_view(ExpectedRun, 'list', path='', detail=False)
class ExpectedRunListView(generic.ObjectListView):
    queryset = ExpectedRun.objects.select_related('site')
    filterset = filtersets.ExpectedRunFilterSet
    filterset_form = forms.ExpectedRunFilterForm
    table = tables.ExpectedRunTable


@register_model_view(ExpectedRun)
class ExpectedRunView(generic.ObjectView):
    queryset = ExpectedRun.objects.select_related('site')
    template_name = 'generic/object.html'
    layout = layout.SimpleLayout(
        left_panels=[ExpectedRunPanel(), TagsPanel()],
        right_panels=[CustomFieldsPanel(), panels.CommentsPanel()],
    )


@register_model_view(ExpectedRun, 'add', detail=False)
@register_model_view(ExpectedRun, 'edit')
class ExpectedRunEditView(generic.ObjectEditView):
    queryset = ExpectedRun.objects.all()
    form = forms.ExpectedRunForm


@register_model_view(ExpectedRun, 'delete')
class ExpectedRunDeleteView(generic.ObjectDeleteView):
    queryset = ExpectedRun.objects.all()


@register_model_view(ExpectedRun, 'bulk_import', path='import', detail=False)
class ExpectedRunBulkImportView(generic.BulkImportView):
    queryset = ExpectedRun.objects.all()
    model_form = forms.ExpectedRunImportForm


@register_model_view(ExpectedRun, 'bulk_edit', path='edit', detail=False)
class ExpectedRunBulkEditView(generic.BulkEditView):
    queryset = ExpectedRun.objects.select_related('site')
    filterset = filtersets.ExpectedRunFilterSet
    table = tables.ExpectedRunTable
    form = forms.ExpectedRunBulkEditForm


@register_model_view(ExpectedRun, 'bulk_delete', path='delete', detail=False)
class ExpectedRunBulkDeleteView(generic.BulkDeleteView):
    queryset = ExpectedRun.objects.all()
    filterset = filtersets.ExpectedRunFilterSet
    table = tables.ExpectedRunTable
