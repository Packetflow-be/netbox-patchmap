import io
import json
import zipfile

from django.test import TestCase
from django.urls import reverse

from dcim.models import Device, DeviceRole, DeviceType, Manufacturer, Site
from utilities.testing import APITestCase
from utilities.testing import TestCase as ViewTestCase

from ..choices import MatchStatusChoices, TodoStatusChoices
from ..importer import rematch, run
from ..models import Advisory, AdvisoryMatch, Installation, Software, Todo
from ..osv import affected, fixed_in, normalize
from ..packages import report
from ..todos import sync_advisories

VENV = '/opt/app/venv'


def make_device(name='h1'):
    site, _ = Site.objects.get_or_create(name='S', slug='s')
    m, _ = Manufacturer.objects.get_or_create(name='M', slug='m')
    t, _ = DeviceType.objects.get_or_create(manufacturer=m, model='T', slug='t')
    r, _ = DeviceRole.objects.get_or_create(name='R', slug='r')
    return Device.objects.create(name=name, site=site, device_type=t, role=r)


def entry(name, *events, versions=()):
    return {'package': {'ecosystem': 'PyPI', 'name': name}, 'versions': list(versions),
            'ranges': [{'type': 'ECOSYSTEM', 'events': list(events)}]}


def record(ident, *entries, aliases=(), severity=None, **kw):
    return {'id': ident, 'aliases': list(aliases), 'summary': f'About {ident}', 'details': 'Text',
            'published': '2026-11-01T00:00:00Z', 'modified': '2026-11-02T00:00:00Z', 'affected': list(entries),
            'database_specific': {'severity': severity} if severity else {}, **kw}


def fetcher(*records, kev=(), broken=False):
    def fetch(url, timeout=0, headers=None, raw=False):
        if url.endswith('/all.zip'):
            if broken:
                raise OSError('unreachable')
            out = io.BytesIO()
            with zipfile.ZipFile(out, 'w') as z:
                for r in records:
                    z.writestr(f"{r['id']}.json", json.dumps(r))
            return out.getvalue()
        if 'epss' in url:
            return {'data': []}
        return {'vulnerabilities': [{'cveID': c, 'vendorProject': 'V', 'product': 'P'} for c in kev]}
    return fetch


class VersionTest(TestCase):
    def test_ranges(self):
        e = entry('x', {'introduced': '0'}, {'fixed': '1.2'}, {'introduced': '2.0'}, {'fixed': '2.3'})
        for version, expected in (('1.1', True), ('1.2', False), ('1.9', False), ('2.0', True), ('2.3', False),
                                  ('2.3rc1', True), ('not a version', False)):
            self.assertIs(affected(version, e), expected, version)

    def test_last_affected_and_listed(self):
        self.assertTrue(affected('1.5', entry('x', {'introduced': '1'}, {'last_affected': '1.5'})))
        self.assertFalse(affected('1.6', entry('x', {'introduced': '1'}, {'last_affected': '1.5'})))
        self.assertTrue(affected('9', {'versions': ['9']}))

    def test_unreadable_end(self):
        self.assertTrue(affected('4.0', entry('x', {'introduced': '0'}, {'last_affected': '4.1.0-NA'})))
        self.assertFalse(affected('7.8.0', entry('x', {'introduced': '0'}, {'last_affected': '4.1.0-NA'})))
        self.assertTrue(affected('4.0', entry('x', {'introduced': '0'}, {'last_affected': 'unknown'})))

    def test_git_ranges_are_ignored(self):
        self.assertFalse(affected('1', {'ranges': [{'type': 'GIT', 'events': [{'introduced': '0'}]}]}))

    def test_fixed_in(self):
        self.assertEqual(fixed_in('2.1', ['1.2', '2.3', '3.0']), '2.3')
        self.assertEqual(fixed_in('2.1', ['1.2']), '')

    def test_normalize(self):
        self.assertEqual(normalize('Ruamel.YAML_clib'), 'ruamel-yaml-clib')


class ReportTest(TestCase):
    def test_a_host_over_time(self):
        d = make_device()
        self.assertEqual(report(d, {VENV: {'Foo_Bar': '1.0', 'baz': '2'}, '/srv/b': {'baz': '2'}})['added'], 3)
        sw = Software.objects.get(slug='pypi-foo-bar')
        self.assertEqual((sw.name, sw.purl), ('foo-bar (Python)', 'pkg:pypi/foo-bar'))
        before = Installation.objects.get(software=sw)
        self.assertEqual(report(d, {VENV: {'foo-bar': '1.0', 'baz': '3'}}),
                         {'added': 0, 'changed': 1, 'removed': 1, 'same': 1})
        after = Installation.objects.get(software=sw)
        self.assertGreater(after.last_seen, before.last_seen)
        self.assertEqual(after.last_updated, before.last_updated)
        self.assertEqual(report(d, {})['removed'], 2)
        self.assertEqual(report(d, {VENV: {'baz': '3'}})['changed'], 1)

    def test_other_installations_are_left_alone(self):
        d = make_device()
        sw = Software.objects.create(name='pip', slug='pip')
        Installation.objects.create(software=sw, device=d, version='24', source='ansible')
        report(d, {VENV: {'pip': '25'}})
        report(d, {})
        self.assertEqual(Installation.objects.get(software=sw).status, 'active')


class ImportTest(TestCase):
    def setUp(self):
        self.d = make_device()
        report(self.d, {VENV: {'foo': '1.0', 'bar': '1.0'}})

    def go(self, *records, **kw):
        logs = []
        run(fetcher=fetcher(*records, **kw), log=logs.append)
        return logs

    def test_one_match_per_problem(self):
        self.go(record('PYSEC-1', entry('foo', {'introduced': '0'}, {'fixed': '2'}), aliases=['CVE-2026-1', 'GHSA-a']),
                record('GHSA-a', entry('Foo', {'introduced': '0'}, {'fixed': '1.5'}), aliases=['CVE-2026-1'],
                       severity='CRITICAL'),
                record('GHSA-w', entry('foo', {'introduced': '0'}), withdrawn='2026-11-03T00:00:00Z'),
                record('GHSA-o', entry('other', {'introduced': '0'})),
                record('GHSA-n', entry('bar', {'introduced': '2'})))
        m = AdvisoryMatch.objects.get()
        self.assertEqual((m.advisory.identifier, m.status, m.priority, m.cves),
                         ('GHSA-a', 'affected', 'p2', ['CVE-2026-1']))
        self.assertEqual(m.advisory.source, 'osv')

    def test_known_exploited_is_p1(self):
        self.go(record('GHSA-a', entry('foo', {'introduced': '0'}), aliases=['CVE-2026-1']), kev=['CVE-2026-1'])
        m = AdvisoryMatch.objects.get()
        self.assertEqual((m.priority, m.known_exploited), ('p1', True))

    def test_update_closes_and_reviewed_stays(self):
        r = record('GHSA-a', entry('foo', {'introduced': '0'}, {'fixed': '1.5'}))
        self.go(r)
        self.assertIn('0 matches written', self.go(r)[-1])
        report(self.d, {VENV: {'foo': '1.5', 'bar': '1.0'}})
        self.go(r)
        self.assertEqual(AdvisoryMatch.objects.get().status, 'fixed')
        report(self.d, {VENV: {'foo': '1.0', 'bar': '1.0'}})
        AdvisoryMatch.objects.update(status=MatchStatusChoices.NOT_AFFECTED, reviewed=True)
        self.go(r)
        self.assertEqual(AdvisoryMatch.objects.get().status, 'not_affected')

    def test_the_other_judge_keeps_off(self):
        self.go(record('GHSA-a', entry('foo', {'introduced': '0'}, {'fixed': '1.5'})))
        sw = Software.objects.get(slug='pypi-foo')
        sw.advisory_match = 'foo'
        sw.save()
        rematch()
        self.assertEqual(AdvisoryMatch.objects.get().status, 'affected')

    def test_unreachable_changes_nothing(self):
        r = record('GHSA-a', entry('foo', {'introduced': '0'}))
        self.go(r)
        self.assertTrue(any('not read' in line for line in self.go(broken=True)))
        self.assertEqual(AdvisoryMatch.objects.get().status, 'affected')

    def test_one_todo_per_package(self):
        report(make_device('h2'), {'/srv/b': {'foo': '1.0'}})
        self.go(record('GHSA-a', entry('foo', {'introduced': '0'}, {'fixed': '1.5'}), severity='LOW'),
                record('GHSA-b', entry('foo', {'introduced': '0'}, {'fixed': '3.0'}), severity='CRITICAL'),
                record('GHSA-c', entry('foo', {'introduced': '0'})))
        sync_advisories()
        t = Todo.objects.get()
        self.assertEqual((t.priority, t.host, t.status), ('p2', '2 hosts', TodoStatusChoices.OPEN))
        self.assertIn('Update foo (Python) 1.0 to 3.0 or later', t.action)
        self.assertIn('1 without a fix yet', t.action)
        self.assertIn('3 advisories', t.title)


    def test_no_fix_is_no_todo_unless_exploited(self):
        r = record('GHSA-a', entry('foo', {'introduced': '0'}), aliases=['CVE-2026-1'], severity='CRITICAL')
        self.go(r)
        sync_advisories()
        self.assertFalse(Todo.objects.exists())
        self.go(dict(r, modified='2026-11-05T00:00:00Z'), kev=['CVE-2026-1'])
        sync_advisories()
        self.assertEqual(Todo.objects.get().priority, 'p1')


class PackagesAPITest(APITestCase):
    url = reverse('plugins-api:netbox_patchmap-api:packages')

    def post(self, data):
        return self.client.post(self.url, data, format='json', **self.header)

    def test_report(self):
        d = make_device()
        data = {'device': d.pk, 'environments': {VENV: {'foo': '1.0'}}}
        self.assertEqual(self.post(data).status_code, 403)
        self.add_permissions('netbox_patchmap.add_software', 'netbox_patchmap.add_installation',
                             'netbox_patchmap.change_installation')
        self.assertEqual(self.post(data).status_code, 404)  # the host must be visible too
        self.add_permissions('dcim.view_device')
        self.assertEqual(self.post(data).json(), {'added': 1, 'changed': 0, 'removed': 0, 'same': 0})
        for bad in ({'environments': {}}, {'device': d.pk}, {'device': d.pk, 'virtual_machine': 1, 'environments': {}},
                    {'device': d.pk, 'environments': {VENV: {'a b<': '1'}}},
                    {'device': d.pk, 'environments': {'/' + 'x' * 200: {}}}):
            self.assertEqual(self.post(bad).status_code, 400, bad)


class PagesTest(ViewTestCase):
    def setUp(self):
        super().setUp()
        self.d = make_device()
        report(self.d, {VENV: {'foo': '1.0', 'quietone': '1.0'}})
        a = Advisory.objects.create(identifier='GHSA-a', title='t', source='osv')
        AdvisoryMatch.objects.create(advisory=a, installation=Installation.objects.get(software__slug='pypi-foo'),
                                     status='affected', priority='p2')
        self.add_permissions('netbox_patchmap.view_installation', 'netbox_patchmap.view_software', 'dcim.view_device')

    def page(self, url, **params):
        r = self.client.get(url, params)
        self.assertEqual(r.status_code, 200)
        return r

    def test_packages_page(self):
        r = self.page(reverse('plugins:netbox_patchmap:packages'))
        self.assertEqual([p['installation'].software.slug for p in r.context['packages']], ['pypi-foo'])
        self.assertEqual([i.software.slug for i in r.context['quiet'][0][2]], ['pypi-quietone'])
        self.assertNotContains(r, '<details class="border-top px-3 py-2" open>')
        r = self.page(reverse('plugins:netbox_patchmap:packages'), q='quiet h1')
        self.assertFalse(r.context['packages'])
        self.assertContains(r, '<details class="border-top px-3 py-2" open>')

    def test_host_tab_overview_and_lists(self):
        r = self.page(reverse('dcim:device_patchmap', args=[self.d.pk]))
        self.assertEqual((r.context['rows'], len(r.context['packages'])), ([], 1))
        r = self.page(reverse('plugins:netbox_patchmap:overview'))
        self.assertEqual((r.context['rows'], r.context['package_count'], r.context['package_open']), ([], 2, 1))
        for model in ('software', 'installation'):
            url = reverse(f'plugins:netbox_patchmap:{model}_list')
            self.assertEqual(len(self.page(url, is_package='false').context['table'].rows), 0)
            self.assertEqual(len(self.page(url).context['table'].rows), 2)

    def test_permission(self):
        self.remove_permissions('netbox_patchmap.view_installation')
        self.assertEqual(self.client.get(reverse('plugins:netbox_patchmap:packages')).status_code, 403)
