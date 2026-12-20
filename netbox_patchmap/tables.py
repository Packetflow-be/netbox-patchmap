import django_tables2 as tables
from django.utils.translation import gettext_lazy as _

from netbox.tables import PrimaryModelTable, columns

from .models import Installation, Software

__all__ = ('InstallationTable', 'SoftwareTable')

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
    versions = columns.TemplateColumn(verbose_name=_('Versions in use'), template_code=VERSIONS, orderable=False)
    installation_count = columns.LinkedCountColumn(
        viewname='plugins:netbox_patchmap:installation_list', url_params={'software_id': 'pk'},
        verbose_name=_('Installations'),
    )
    tags = columns.TagColumn(url_name='plugins:netbox_patchmap:software_list')

    class Meta(PrimaryModelTable.Meta):
        model = Software
        fields = (
            'pk', 'id', 'name', 'slug', 'manufacturer', 'kind', 'versions', 'installation_count', 'purl', 'cpe',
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
            'status', 'depends_on', 'source', 'last_seen', 'description', 'comments', 'tags', 'created',
            'last_updated',
        )
        default_columns = ('pk', 'software', 'version', 'instance', 'host', 'status', 'depends_on', 'source',
                           'last_seen')

    def render_installation(self, record):
        return str(record)
