from django.urls import reverse

from dcim.models import Platform
from utilities.testing import APITestCase, TestCase, create_test_device, create_test_virtualmachine

from netbox_patchmap.models import Advisory, AdvisoryMatch, Installation, Software
from netbox_patchmap.platforms import platform_version, sync


def tree():
    family = Platform.objects.create(name='FortiOS', slug='fortios')
    line = Platform.objects.create(name='FortiOS 7.4', slug='fortios-7-4', parent=family)
    exact = Platform.objects.create(name='FortiOS 7.4.9', slug='fortios-7-4-9', parent=line)
    newer = Platform.objects.create(name='FortiOS 7.4.13', slug='fortios-7-4-13', parent=line)
    other = Platform.objects.create(name='RouterOS', slug='routeros')
    return family, line, exact, newer, other


def on(device, platform):
    device.platform = platform
    device.save()
    return device


class PlatformVersionTest(TestCase):
    def test_versions(self):
        family, line, exact, _, other = tree()
        self.assertEqual(platform_version(exact, family), '7.4.9')
        self.assertEqual(platform_version(line, family), '')  # a line has children: no version
        self.assertEqual(platform_version(family, family), '')
        odd = Platform.objects.create(name='Fortinet OS v7.6.2', slug='odd', parent=family)
        self.assertEqual(platform_version(odd, family), '7.6.2')  # not named after the family: the trailing version
        odd.name = 'FortiOS next'
        self.assertEqual(platform_version(odd, family), '')  # no version in the name


class PlatformSyncTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.family, cls.line, cls.exact, cls.newer, cls.other = tree()
        cls.fw1 = create_test_device('fw1')
        cls.fw2 = create_test_device('fw2')
        cls.fw3 = create_test_device('fw3')
        cls.gw = create_test_device('gw')
        cls.vm = create_test_virtualmachine('vm1')
        for d, p in ((cls.fw1, cls.exact), (cls.fw2, cls.line), (cls.fw3, cls.family), (cls.gw, cls.other)):
            d.platform = p
            d.save()
        cls.vm.platform = cls.exact
        cls.vm.save()

    def platform_installs(self, sw):
        return {(i.host.name, i.version, i.status) for i in Installation.objects.filter(software=sw, source='platform')}

    def test_linking_software_creates_installations_at_once(self):
        sw = Software.objects.create(name='FortiOS', slug='fortios', advisory_match=r'(?i)\bfortios\b',
                                     platform=self.family)
        self.assertEqual(self.platform_installs(sw), {
            ('fw1', '7.4.9', 'active'), ('fw2', '', 'active'), ('fw3', '', 'active'), ('vm1', '7.4.9', 'active')})
        self.assertEqual(Installation.objects.get(software=sw, device=self.fw1).description,
                         'From platform FortiOS 7.4.9')
        counts, _ = sync()
        self.assertEqual(counts, {'created': 0, 'updated': 0, 'removed': 0})  # nothing left to do

    def test_collector_record_wins(self):
        sw = Software.objects.create(name='FortiOS', slug='fortios')
        Installation.objects.create(software=sw, device=self.fw1, version='7.4.9', source='ansible')
        sw.platform = self.family
        sw.save()
        self.assertFalse(Installation.objects.filter(software=sw, device=self.fw1, source='platform').exists())
        self.assertTrue(Installation.objects.filter(software=sw, device=self.fw2, source='platform').exists())

    def test_host_follows_its_platform(self):
        sw = Software.objects.create(name='FortiOS', slug='fortios', platform=self.family)
        on(self.fw1, self.newer)  # upgraded: the signal moves the version
        inst = Installation.objects.get(software=sw, device=self.fw1)
        self.assertEqual((inst.version, inst.status), ('7.4.13', 'active'))
        on(self.fw1, self.other)  # not a FortiGate any more
        inst.refresh_from_db()
        self.assertEqual(inst.status, 'removed')
        on(self.fw1, self.exact)  # back
        inst.refresh_from_db()
        self.assertEqual((inst.version, inst.status), ('7.4.9', 'active'))
        self.assertEqual(Installation.objects.filter(software=sw, device=self.fw1).count(), 1)

    def test_unlinking_software_removes(self):
        sw = Software.objects.create(name='FortiOS', slug='fortios', platform=self.family)
        sw.platform = None
        sw.save()
        self.assertEqual({s for _, _, s in self.platform_installs(sw)}, {'removed'})

    def test_matches_follow_the_platform(self):
        Advisory.objects.create(identifier='FG-IR-26-268', source='feed', title='Numeric truncation', cvss=9.6,
                                products=[{'name': 'Fortinet PSIRT / FortiOS / FortiOS/>=7.4.0|<=7.4.12',
                                           'range': 'FortiOS/>=7.4.0|<=7.4.12', 'cves': ['CVE-2026-1']}])
        sw = Software.objects.create(name='FortiOS', slug='fortios', advisory_match=r'(?i)\bfortios\b',
                                     platform=self.family)
        m = AdvisoryMatch.objects.get(installation__device=self.fw1, installation__software=sw)
        self.assertEqual((m.status, m.priority), ('affected', 'p2'))
        self.assertEqual(AdvisoryMatch.objects.get(installation__device=self.fw2).status, 'check')  # line only
        on(self.fw1, self.newer)
        m.refresh_from_db()
        self.assertEqual(m.status, 'fixed')


class PlatformAPITest(APITestCase):
    def test_software_platform_field_and_filter(self):
        family, *_ = tree()
        Software.objects.create(name='FortiOS', slug='fortios', platform=family)
        Software.objects.create(name='Redis', slug='redis')
        self.add_permissions('netbox_patchmap.view_software')
        url = reverse('plugins-api:netbox_patchmap-api:software-list')
        r = self.client.get(f'{url}?platform=fortios', **self.header)
        self.assertEqual([s['name'] for s in r.data['results']], ['FortiOS'])
        self.assertEqual(r.data['results'][0]['platform']['slug'], 'fortios')
        r = self.client.get(f'{url}?platform_id={family.pk}', **self.header)
        self.assertEqual(r.data['count'], 1)
