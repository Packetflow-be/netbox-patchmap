from django.urls import reverse

from dcim.models import Manufacturer
from utilities.testing import TestCase, ViewTestCases, create_tags, create_test_device, create_test_virtualmachine

from netbox_patchmap.models import Installation, Software


class PluginURLMixin:
    def _get_base_url(self):
        return f'plugins:netbox_patchmap:{self.model._meta.model_name}_{{}}'


class SoftwareViewTest(PluginURLMixin, ViewTestCases.PrimaryObjectViewTestCase):
    model = Software

    @classmethod
    def setUpTestData(cls):
        vendor = Manufacturer.objects.create(name='PostgreSQL GDG', slug='postgresql-gdg')
        Software.objects.bulk_create([
            Software(name='PostgreSQL', slug='postgresql', kind='database', manufacturer=vendor),
            Software(name='NetBox', slug='netbox', kind='application'),
            Software(name='Redis', slug='redis', kind='database'),
        ])
        tags = create_tags('Alpha', 'Bravo', 'Charlie')
        cls.form_data = {
            'name': 'Zabbix', 'slug': 'zabbix', 'kind': 'service', 'manufacturer': vendor.pk,
            'purl': 'pkg:deb/zabbix/zabbix-server-pgsql', 'cpe': 'cpe:/a:zabbix:zabbix',
            'eol_product': 'zabbix', 'advisory_match': r'(?i)\bzabbix\b', 'tags': [t.pk for t in tags],
        }
        cls.csv_data = (
            'name,slug,kind',
            'Python,python,runtime',
            'nginx,nginx,service',
            'HAProxy,haproxy,service',
        )
        cls.csv_update_data = (
            'id,description',
            *(f'{s.pk},updated' for s in Software.objects.all()),
        )
        cls.bulk_edit_data = {'kind': 'library', 'description': 'Bulk'}


class InstallationViewTest(PluginURLMixin, ViewTestCases.PrimaryObjectViewTestCase):
    model = Installation

    @classmethod
    def setUpTestData(cls):
        vm = create_test_virtualmachine('nbx01')
        cls.pi = create_test_device('gw0001')
        pg = Software.objects.create(name='PostgreSQL', slug='postgresql')
        netbox = Software.objects.create(name='NetBox', slug='netbox')
        zabbix = Software.objects.create(name='Zabbix agent', slug='zabbix-agent')
        Installation.objects.bulk_create([
            Installation(software=pg, version='18.7', virtual_machine=vm),
            Installation(software=netbox, version='4.7.7', virtual_machine=vm),
            Installation(software=zabbix, version='8.0.0', device=cls.pi),
        ])
        dep = Installation.objects.get(software=pg)
        tags = create_tags('Alpha', 'Bravo', 'Charlie')
        cls.form_data = {
            'software': netbox.pk, 'version': '4.7.7', 'instance': 'demo', 'virtual_machine': vm.pk,
            'status': 'active', 'source': 'manual', 'depends_on': [dep.pk], 'tags': [t.pk for t in tags],
        }
        cls.csv_data = (
            'software,version,virtual_machine,device,status',
            'PostgreSQL,16.16,,gw0001,active',
            'NetBox,4.7.5,,gw0001,planned',
            'Zabbix agent,8.0.0,nbx01,,active',
        )
        cls.csv_update_data = (
            'id,version',
            *(f'{i.pk},9.9.9' for i in Installation.objects.all()),
        )
        cls.bulk_edit_data = {'status': 'decommissioning', 'source': 'ansible'}


class StackPagesTest(TestCase):
    user_permissions = ('netbox_patchmap.view_installation', 'netbox_patchmap.view_software', 'dcim.view_device',
                        'virtualization.view_virtualmachine')

    @classmethod
    def setUpTestData(cls):
        cls.vm = create_test_virtualmachine('nbx01')
        cls.pi = create_test_device('gw0001')
        pg = Software.objects.create(name='PostgreSQL', slug='postgresql', kind='database')
        nb = Software.objects.create(name='NetBox', slug='netbox', kind='application')
        cls.pg = Installation.objects.create(software=pg, version='18.7', virtual_machine=cls.vm)
        Installation.objects.create(software=pg, version='16.16', device=cls.pi, source='ansible')  # stale
        cls.nb = Installation.objects.create(software=nb, version='4.7.7', virtual_machine=cls.vm)
        cls.nb.depends_on.add(cls.pg)

    def test_vm_tab(self):
        r = self.client.get(reverse('virtualization:virtualmachine_patchmap', kwargs={'pk': self.vm.pk}))
        self.assertHttpStatus(r, 200)
        body = r.content.decode()
        self.assertIn('NetBox', body)
        self.assertIn('18.7', body)
        self.assertIn('mdi-subdirectory-arrow-right', body)  # PostgreSQL indented under NetBox

    def test_device_tab(self):
        r = self.client.get(reverse('dcim:device_patchmap', kwargs={'pk': self.pi.pk}))
        self.assertHttpStatus(r, 200)
        self.assertIn('16.16', r.content.decode())

    def test_installation_detail_tree(self):
        r = self.client.get(self.pg.get_absolute_url())
        self.assertHttpStatus(r, 200)
        self.assertIn('NetBox', r.content.decode())  # required by

    def test_overview(self):
        r = self.client.get(reverse('plugins:netbox_patchmap:overview'))
        self.assertHttpStatus(r, 200)
        body = r.content.decode()
        self.assertIn('PostgreSQL', body)
        self.assertIn('16.16', body)
        self.assertEqual(r.context['spread_count'], 1)
        self.assertEqual(r.context['stale_count'], 1)

    def test_overview_needs_permission(self):
        self.remove_permissions('netbox_patchmap.view_installation')
        r = self.client.get(reverse('plugins:netbox_patchmap:overview'))
        self.assertHttpStatus(r, 403)

    def test_widget(self):
        from netbox_patchmap.widgets import SoftwareStackWidget
        request = self.client.get(reverse('home')).wsgi_request
        html = SoftwareStackWidget().render(request)
        self.assertIn('PostgreSQL', html)
