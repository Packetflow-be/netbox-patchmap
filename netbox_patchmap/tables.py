import django_tables2 as tables
from django.utils.translation import gettext_lazy as _

from netbox.tables import PrimaryModelTable, columns

from .models import Advisory, AdvisoryMatch, ExpectedRun, Installation, Software, Todo

__all__ = ('AdvisoryMatchTable', 'AdvisoryTable', 'ExpectedRunTable', 'InstallationTable', 'SoftwareTable',
           'TodoTable')

VERSIONS = (
    '{% for version, count in record.versions_in_use %}'
    '<span class="badge text-bg-{% if forloop.first %}green{% else %}orange{% endif %}">'
    '{{ version|default:"?" }}{% if count > 1 %} &times;{{ count }}{% endif %}</span> '
    '{% empty %}{{ \'\'|placeholder }}{% endfor %}'
)
DEPENDS_ON = (
    '{% for dep in record.depends_on.all %}'
    '<a href="{{ dep.get_absolute_url }}">{{ dep.software }} {{ dep.version }}</a>'
    '{% if not forloop.last %}, {% endif %}{% empty %}{{ \'\'|placeholder }}{% endfor %}'
)


class SoftwareTable(PrimaryModelTable):
    name = tables.Column(verbose_name=_('Name'), linkify=True)
    manufacturer = tables.Column(verbose_name=_('Vendor'), linkify=True)
    kind = columns.ChoiceFieldColumn(verbose_name=_('Kind'))
    platform = tables.Column(verbose_name=_('Platform family'), linkify=True)
    versions = columns.TemplateColumn(verbose_name=_('Versions in use'), template_code=VERSIONS, orderable=False)
    installation_count = columns.LinkedCountColumn(
        viewname='plugins:netbox_patchmap:installation_list', url_params={'software_id': 'pk'},
        verbose_name=_('Installations'),
    )
    tags = columns.TagColumn(url_name='plugins:netbox_patchmap:software_list')

    class Meta(PrimaryModelTable.Meta):
        model = Software
        fields = (
            'pk', 'id', 'name', 'slug', 'manufacturer', 'kind', 'platform', 'versions', 'installation_count', 'purl',
            'cpe',
            'eol_product', 'advisory_match', 'homepage', 'description', 'comments', 'tags', 'created', 'last_updated',
        )
        default_columns = ('pk', 'name', 'manufacturer', 'kind', 'versions', 'installation_count', 'description')


class InstallationTable(PrimaryModelTable):
    installation = tables.Column(verbose_name=_('Installation'), linkify=True, accessor='pk', orderable=False)
    software = tables.Column(verbose_name=_('Software'), linkify=True)
    version = tables.Column(verbose_name=_('Version'))
    host = tables.Column(verbose_name=_('Runs on'), linkify=True, orderable=False)
    status = columns.ChoiceFieldColumn(verbose_name=_('Status'))
    source = columns.ChoiceFieldColumn(verbose_name=_('Source'))
    depends_on = columns.TemplateColumn(verbose_name=_('Depends on'), template_code=DEPENDS_ON, orderable=False)
    last_seen = columns.DateTimeColumn(verbose_name=_('Last seen'))
    tags = columns.TagColumn(url_name='plugins:netbox_patchmap:installation_list')

    class Meta(PrimaryModelTable.Meta):
        model = Installation
        fields = (
            'pk', 'id', 'installation', 'software', 'version', 'instance', 'host', 'device', 'virtual_machine',
            'status', 'depends_on', 'source', 'last_seen', 'package', 'package_version', 'origin', 'distribution',
            'distribution_release', 'ecosystem', 'description', 'comments', 'tags', 'created', 'last_updated',
        )
        default_columns = ('pk', 'software', 'version', 'instance', 'host', 'status', 'depends_on', 'source',
                           'last_seen')

    def render_installation(self, record):
        return str(record)


CVES = (
    '{% for cve in value %}<a href="https://www.cve.org/CVERecord?id={{ cve }}" target="_blank" rel="noopener">'
    '{{ cve }}</a>{% if not forloop.last %}, {% endif %}{% endfor %}'
)


class AdvisoryTable(PrimaryModelTable):
    identifier = tables.Column(verbose_name=_('Advisory'), linkify=True)
    title = tables.Column(verbose_name=_('Title'))
    source = columns.ChoiceFieldColumn(verbose_name=_('Source'))
    severity = columns.ChoiceFieldColumn(verbose_name=_('Severity'))
    known_exploited = columns.TemplateColumn(
        verbose_name=_('KEV'), orderable=False,
        template_code='{% if record.kev %}<span class="badge text-bg-red">{{ record.kev|length }}</span>{% endif %}',
    )
    open_count = columns.LinkedCountColumn(
        viewname='plugins:netbox_patchmap:advisorymatch_list', url_params={'advisory_id': 'pk'},
        verbose_name=_('Open'),
    )
    published = columns.DateTimeColumn(verbose_name=_('Published'), timespec='minutes')
    tags = columns.TagColumn(url_name='plugins:netbox_patchmap:advisory_list')

    class Meta(PrimaryModelTable.Meta):
        model = Advisory
        fields = ('pk', 'id', 'identifier', 'title', 'source', 'severity', 'cvss', 'epss', 'known_exploited',
                  'open_count', 'published', 'updated', 'document_url', 'description', 'comments', 'tags', 'created',
                  'last_updated')
        default_columns = ('pk', 'identifier', 'title', 'severity', 'known_exploited', 'open_count', 'published')


class AdvisoryMatchTable(PrimaryModelTable):
    match = tables.Column(verbose_name=_('Match'), linkify=True, accessor='pk', orderable=False)
    priority = columns.ChoiceFieldColumn(verbose_name=_('Priority'))
    status = columns.ChoiceFieldColumn(verbose_name=_('Status'))
    advisory = tables.Column(verbose_name=_('Advisory'), linkify=True)
    title = tables.Column(verbose_name=_('Title'), accessor='advisory__title', orderable=False)
    severity = columns.ChoiceFieldColumn(verbose_name=_('Severity'), accessor='advisory__severity')
    installation = tables.Column(verbose_name=_('Installation'), linkify=True)
    host = tables.Column(verbose_name=_('Runs on'), accessor='installation__host', linkify=True, orderable=False)
    cves = columns.TemplateColumn(verbose_name=_('CVEs'), template_code=CVES, orderable=False)
    known_exploited = columns.BooleanColumn(verbose_name=_('KEV'))
    reviewed = columns.BooleanColumn(verbose_name=_('Reviewed'))
    tags = columns.TagColumn(url_name='plugins:netbox_patchmap:advisorymatch_list')

    class Meta(PrimaryModelTable.Meta):
        model = AdvisoryMatch
        fields = ('pk', 'id', 'match', 'priority', 'status', 'advisory', 'title', 'severity', 'installation', 'host',
                  'cves', 'known_exploited', 'reviewed', 'reason', 'description', 'comments', 'tags', 'created',
                  'last_updated')
        default_columns = ('pk', 'priority', 'status', 'advisory', 'title', 'installation', 'host',
                           'known_exploited', 'reviewed')

    def render_match(self, record):
        return str(record)


TARGET = ('{% if record.target %}<a href="{{ record.target.get_absolute_url }}">{{ record.target }}</a>'
          '{% else %}{{ record.host|placeholder }}{% endif %}')


class TodoTable(PrimaryModelTable):
    title = tables.Column(verbose_name=_('To-do'), linkify=True)
    priority = columns.ChoiceFieldColumn(verbose_name=_('Priority'))
    status = columns.ChoiceFieldColumn(verbose_name=_('Status'))
    kind = columns.ChoiceFieldColumn(verbose_name=_('Kind'))
    channel = tables.Column(verbose_name=_('Channel'))
    site = tables.Column(verbose_name=_('Site'), linkify=True)
    target = columns.TemplateColumn(verbose_name=_('On'), template_code=TARGET, orderable=False)
    device = tables.Column(verbose_name=_('Device'), linkify=True)
    virtual_machine = tables.Column(verbose_name=_('Virtual machine'), linkify=True)
    advisory = tables.Column(verbose_name=_('Advisory'), linkify=True)
    first_seen = columns.DateTimeColumn(verbose_name=_('First seen'), timespec='minutes')
    last_seen = columns.DateTimeColumn(verbose_name=_('Last seen'), timespec='minutes')
    closed = columns.DateTimeColumn(verbose_name=_('Closed'), timespec='minutes')
    tags = columns.TagColumn(url_name='plugins:netbox_patchmap:todo_list')

    class Meta(PrimaryModelTable.Meta):
        model = Todo
        fields = ('pk', 'id', 'title', 'priority', 'status', 'kind', 'channel', 'key', 'site', 'site_slug',
                  'target', 'host', 'device', 'virtual_machine', 'advisory', 'source', 'action', 'occurrences',
                  'first_seen', 'last_seen', 'closed', 'description', 'comments', 'tags', 'created', 'last_updated')
        default_columns = ('pk', 'priority', 'title', 'target', 'site', 'channel', 'status', 'first_seen',
                           'last_seen')


class ExpectedRunTable(PrimaryModelTable):
    unit = tables.Column(verbose_name=_('Unit'), linkify=True)
    site = tables.Column(verbose_name=_('Site'), linkify=True)
    every = tables.Column(verbose_name=_('Every (min)'))
    enabled = columns.BooleanColumn(verbose_name=_('Enabled'))
    learned = columns.BooleanColumn(verbose_name=_('Learned'))
    last_run = columns.DateTimeColumn(verbose_name=_('Last run'), timespec='minutes')
    last_result = columns.TemplateColumn(
        verbose_name=_('Result'), orderable=False,
        template_code='{% if value %}{% badge value bg_color=record.get_result_color %}{% endif %}'
                      '{% if record.is_overdue %} <span class="badge text-bg-orange">overdue</span>{% endif %}',
    )
    last_success = columns.DateTimeColumn(verbose_name=_('Last success'), timespec='minutes')
    tags = columns.TagColumn(url_name='plugins:netbox_patchmap:expectedrun_list')

    class Meta(PrimaryModelTable.Meta):
        model = ExpectedRun
        fields = ('pk', 'id', 'unit', 'site', 'site_slug', 'every', 'enabled', 'learned', 'host', 'last_run',
                  'last_result', 'last_success', 'description', 'comments', 'tags', 'created', 'last_updated')
        default_columns = ('pk', 'unit', 'site_slug', 'every', 'host', 'last_run', 'last_result', 'enabled')
