from django.urls import reverse
from rest_framework import status

from utilities.testing import APITestCase, APIViewTestCases, create_test_device, create_test_virtualmachine

from netbox_patchmap.models import Installation, Software


class SoftwareAPITest(
    APIViewTestCases.GetObjectViewTestCase,
    APIViewTestCases.ListObjectsViewTestCase,
    APIViewTestCases.CreateObjectViewTestCase,
    APIViewTestCases.UpdateObjectViewTestCase,
    APIViewTestCases.DeleteObjectViewTestCase,
):
    model = Software
    view_namespace = 'plugins-api:netbox_patchmap'
    brief_fields = ['description', 'display', 'id', 'name', 'slug', 'url']
    bulk_update_data = {'kind': 'library'}

    @classmethod
    def setUpTestData(cls):
        Software.objects.bulk_create([
            Software(name='PostgreSQL', slug='postgresql'),
            Software(name='NetBox', slug='netbox'),
            Software(name='Redis', slug='redis'),
        ])
        cls.create_data = [
            {'name': 'Zabbix', 'slug': 'zabbix', 'kind': 'service', 'advisory_match': r'(?i)\bzabbix\b'},
            {'name': 'Python', 'slug': 'python', 'kind': 'runtime'},
            {'name': 'nginx', 'slug': 'nginx', 'homepage': 'https://nginx.org/'},
        ]


class InstallationAPITest(
    APIViewTestCases.GetObjectViewTestCase,
    APIViewTestCases.ListObjectsViewTestCase,
    APIViewTestCases.CreateObjectViewTestCase,
    APIViewTestCases.UpdateObjectViewTestCase,
    APIViewTestCases.DeleteObjectViewTestCase,
):
    model = Installation
    view_namespace = 'plugins-api:netbox_patchmap'
    brief_fields = ['description', 'display', 'id', 'instance', 'software', 'url', 'version']
    bulk_update_data = {'status': 'decommissioning'}
    user_permissions = ('netbox_patchmap.view_software', 'dcim.view_device', 'virtualization.view_virtualmachine')

    @classmethod
    def setUpTestData(cls):
        vm = create_test_virtualmachine('nbx01')
        pi = create_test_device('gw0001')
        pg = Software.objects.create(name='PostgreSQL', slug='postgresql')
        nb = Software.objects.create(name='NetBox', slug='netbox')
        za = Software.objects.create(name='Zabbix agent', slug='zabbix-agent')
        Installation.objects.bulk_create([
            Installation(software=pg, version='18.7', virtual_machine=vm),
            Installation(software=nb, version='4.7.7', virtual_machine=vm),
            Installation(software=za, version='8.0.0', device=pi),
        ])
        dep = Installation.objects.get(software=pg)
        cls.create_data = [
            {'software': za.pk, 'version': '8.0.0', 'virtual_machine': vm.pk, 'source': 'ansible'},
            {'software': pg.pk, 'version': '16.16', 'device': pi.pk},
            {'software': nb.pk, 'version': '4.7.7', 'instance': 'demo', 'virtual_machine': vm.pk,
             'depends_on': [dep.pk]},
        ]


class InstallationAPIValidationTest(APITestCase):
    @classmethod
    def setUpTestData(cls):
        cls.vm = create_test_virtualmachine('nbx01')
        cls.pi = create_test_device('gw0001')
        cls.pg = Software.objects.create(name='PostgreSQL', slug='postgresql')

    def test_needs_exactly_one_host(self):
        self.add_permissions('netbox_patchmap.add_installation', 'netbox_patchmap.view_software',
                             'dcim.view_device', 'virtualization.view_virtualmachine')
        url = reverse('plugins-api:netbox_patchmap-api:installation-list')
        for data in ({'software': self.pg.pk}, {'software': self.pg.pk, 'device': self.pi.pk,
                                                'virtual_machine': self.vm.pk}):
            r = self.client.post(url, data, format='json', **self.header)
            self.assertHttpStatus(r, status.HTTP_400_BAD_REQUEST)

    def test_filter_by_host_and_stale(self):
        self.add_permissions('netbox_patchmap.view_installation')
        Installation.objects.create(software=self.pg, version='18.7', virtual_machine=self.vm, source='ansible')
        url = reverse('plugins-api:netbox_patchmap-api:installation-list')
        r = self.client.get(f'{url}?virtual_machine=nbx01&stale=true', **self.header)
        self.assertEqual(r.data['count'], 1)
        r = self.client.get(f'{url}?device=gw0001', **self.header)
        self.assertEqual(r.data['count'], 0)
