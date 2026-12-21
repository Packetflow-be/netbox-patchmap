import datetime
import importlib
from unittest import mock

from django.test import override_settings
from django.urls import reverse

from utilities.testing import APITestCase, TestCase, create_test_device, create_test_virtualmachine

from netbox_patchmap import advisories as adv
from netbox_patchmap.english import ORIGINAL, english
from netbox_patchmap.importer import rematch, run
from netbox_patchmap.models import Advisory, AdvisoryMatch, Installation, Software


class EngineTest(TestCase):
    def test_judge(self):
        self.assertEqual(adv.judge('8.0.0', ['<7.0.29', '<8.0.1']), 'affected')
        self.assertEqual(adv.judge('8.0.1', ['<7.0.29', '<8.0.1']), 'fixed')
        self.assertEqual(adv.judge('8.0.0', ['<7.0.29', '<7.4.13']), 'fixed')
        self.assertEqual(adv.judge('6.0.5', ['<7.0.29']), 'affected')
        self.assertEqual(adv.judge('7.4.9', ['<=7.4.9']), 'affected')
        self.assertEqual(adv.judge('', ['<8.0.1']), 'check')
        self.assertEqual(adv.judge('8.0.0', []), 'check')

    def test_distro_build_never_affected(self):
        self.assertEqual(adv.judge('9.6', ['<9.7'], distro_build=True), 'check')
        self.assertEqual(adv.judge('9.8', ['<9.7'], distro_build=True), 'fixed')
        self.assertTrue(adv.DISTRO_BUILD.search('package openssh-server 1:9.6p1-3ubuntu13.14'))
        self.assertTrue(adv.DISTRO_BUILD.search('package nginx 1.26.3-3+deb13u1'))
        self.assertTrue(adv.DISTRO_BUILD.search('7.0.0-48-generic'))
        self.assertTrue(adv.DISTRO_BUILD.search('7.0.14-30-pve'))
        self.assertFalse(adv.DISTRO_BUILD.search('4.7.7'))
        self.assertFalse(adv.DISTRO_BUILD.search('1:8.0.0-1+ubuntu24.04'))
        self.assertTrue(adv.DISTRO_BUILD.search('1:9.6p1-3ubuntu13.15'))
        self.assertTrue(adv.DISTRO_BUILD.search('5.0.2-1build1'))

    def test_kev_only_for_the_named_product(self):
        kev = {'CVE-1': 'Fortinet FortiWeb', 'CVE-2': 'Fortinet FortiOS'}
        self.assertEqual(adv.kev_hits(['CVE-1', 'CVE-2'], kev, r'(?i)fortios'), ['CVE-2'])
        self.assertEqual(adv.priority([], 'critical', None, None), 'p2')
        self.assertEqual(adv.priority(['CVE-2'], 'low', None, None), 'p1')
        self.assertEqual(adv.priority([], 'medium', 5.0, 0.2), 'p2')
        self.assertEqual(adv.priority([], 'medium', 5.0, 0.01), 'p3')

    def test_feed_entries_streams_bytes(self):
        import json as _json
        raw = _json.dumps({'feed': {'id': 'x', 'entry': [{'id': 'A'}, {'id': 'B', 'n': [1, {'x': ']'}]}]}}).encode()
        self.assertEqual([e['id'] for e in adv.feed_entries(raw)], ['A', 'B'])
        self.assertEqual([e['id'] for e in adv.feed_entries({'feed': {'entry': [{'id': 'C'}]}})], ['C'])
        self.assertEqual(list(adv.feed_entries(b'{"feed": {"entry": []}}')), [])

    def test_csaf_products_and_github_repo(self):
        products = adv.csaf_products(DOC)
        self.assertIn({'name': 'Zabbix / Zabbix / <8.0.1', 'range': '<8.0.1', 'cves': ['CVE-2026-1']}, products)
        self.assertEqual(adv.github_repo('pkg:github/netbox-community/netbox@4.7.7'), 'netbox-community/netbox')
        self.assertEqual(adv.github_repo('pkg:deb/ubuntu/redis'), '')


DOC = {
    'document': {'title': 'Zabbix: Schwachstelle', 'aggregate_severity': {'text': 'hoch'}, 'lang': 'de-DE',
                 'tracking': {'initial_release_date': '2026-12-18T10:00:00Z',
                              'current_release_date': '2026-12-19T10:00:00Z'},
                 'notes': [{'category': 'summary', 'text': 'Ein Angreifer kann...'}]},
    'product_tree': {'branches': [{'category': 'vendor', 'name': 'Zabbix', 'branches': [
        {'category': 'product_name', 'name': 'Zabbix', 'branches': [
            {'category': 'product_version_range', 'name': '<8.0.1', 'product': {'product_id': 'T1'}},
            {'category': 'product_version', 'name': '8.0.1', 'product': {'product_id': 'T1-fixed'}}]}]}]},
    'vulnerabilities': [{'cve': 'CVE-2026-1', 'product_status': {'known_affected': ['T1']}}],
}
FEED = {'feed': {'entry': [
    {'id': 'WID-SEC-W-2026-0001', 'published': '2026-12-18T10:00:00Z', 'updated': '2026-12-19T10:00:00Z',
     'content': {'src': 'https://wid/doc1.json'},
     'category': [{'scheme': 'x?product_name', 'term': 'Zabbix'}]},
    {'id': 'WID-SEC-W-2026-0002', 'published': '2026-12-18T10:00:00Z', 'updated': '2026-12-19T10:00:00Z',
     'content': {'src': 'https://wid/doc2.json'},
     'category': [{'scheme': 'x?product_name', 'term': 'Something else'}]},
]}}
GHSA = [{'ghsa_id': 'GHSA-aaaa-bbbb-cccc', 'cve_id': 'CVE-2026-9', 'summary': 'NetBox XSS', 'severity': 'high',
         'html_url': 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', 'published_at': '2026-12-08T00:00:00Z',
         'updated_at': '2026-12-08T00:00:00Z', 'cvss': {'score': 7.1},
         'vulnerabilities': [{'vulnerable_version_range': '>= 4.7.0, < 4.7.8'}]}]


def fetcher(url, **kwargs):
    if 'bsi-wid' in url:
        return FEED
    if url == 'https://wid/doc1.json':
        return DOC
    if 'known_exploited' in url:
        return {'vulnerabilities': [{'cveID': 'CVE-2026-1', 'vendorProject': 'Zabbix', 'product': 'Zabbix'}]}
    if 'epss' in url:
        return {'data': [{'cve': 'CVE-2026-1', 'epss': '0.02'}]}
    if 'security-advisories' in url:
        return GHSA
    raise AssertionError(f'unexpected fetch {url}')


class ImportTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        vm = create_test_virtualmachine('zab01')
        pi = create_test_device('gw0001')
        zbx = Software.objects.create(name='Zabbix server', slug='zabbix-server', advisory_match=r'(?i)\bzabbix\b')
        nb = Software.objects.create(name='NetBox', slug='netbox', advisory_match=r'(?i)\bnetbox\b',
                                     purl='pkg:github/netbox-community/netbox')
        cls.zab = Installation.objects.create(software=zbx, version='8.0.0', virtual_machine=vm)
        cls.zpi = Installation.objects.create(software=zbx, version='8.0.1', device=pi)
        cls.nb = Installation.objects.create(software=nb, version='4.7.7', virtual_machine=vm)

    def test_run(self):
        result = run(fetcher=fetcher, log=lambda m: None, days=3650)
        self.assertEqual(result['advisories'], 2)  # the WID one naming Zabbix, the GitHub one; not doc2
        wid = Advisory.objects.get(identifier='WID-SEC-W-2026-0001')
        self.assertEqual((wid.severity, wid.cves, wid.kev), ('high', ['CVE-2026-1'], {'CVE-2026-1': 'Zabbix Zabbix'}))
        on_vm = AdvisoryMatch.objects.get(advisory=wid, installation=self.zab)
        self.assertEqual((on_vm.status, on_vm.priority, on_vm.known_exploited), ('affected', 'p1', True))
        self.assertEqual(AdvisoryMatch.objects.get(advisory=wid, installation=self.zpi).status, 'fixed')
        gh = AdvisoryMatch.objects.get(advisory__identifier='GHSA-aaaa-bbbb-cccc', installation=self.nb)
        self.assertEqual((gh.status, gh.priority), ('affected', 'p3'))
        # English first, the German original kept below
        self.assertEqual(wid.title, 'Zabbix: Vulnerability')
        self.assertTrue(wid.summary.startswith('An attacker can exploit a vulnerability in Zabbix.'))
        self.assertIn('CERT-Bund original (German): Zabbix: Schwachstelle\nEin Angreifer kann...', wid.summary)

    def test_original_language_when_asked(self):
        with override_settings(PLUGINS_CONFIG=_plugin_config(english_advisories=False)):
            run(fetcher=fetcher, log=lambda m: None, days=3650)
        wid = Advisory.objects.get(identifier='WID-SEC-W-2026-0001')
        self.assertEqual((wid.title, wid.summary), ('Zabbix: Schwachstelle', 'Ein Angreifer kann...'))

    def test_reviewed_status_kept_and_upgrade_fixes(self):
        run(fetcher=fetcher, log=lambda m: None, days=3650)
        match = AdvisoryMatch.objects.get(advisory__identifier='GHSA-aaaa-bbbb-cccc', installation=self.nb)
        match.status, match.reviewed = 'not_affected', True
        match.save()
        Installation.objects.filter(pk=self.zab.pk).update(version='8.0.1')
        rematch()
        match.refresh_from_db()
        self.assertEqual(match.status, 'not_affected')
        self.assertEqual(AdvisoryMatch.objects.get(advisory__identifier='WID-SEC-W-2026-0001',
                                                   installation=self.zab).status, 'fixed')

    def test_second_run_fetches_no_unchanged_documents(self):
        run(fetcher=fetcher, log=lambda m: None, days=3650)
        seen = []

        def counting(url, **kwargs):
            seen.append(url)
            return fetcher(url, **kwargs)
        run(fetcher=counting, log=lambda m: None)
        self.assertNotIn('https://wid/doc1.json', seen)


class AdvisoryPagesTest(TestCase):
    user_permissions = ('netbox_patchmap.view_advisory', 'netbox_patchmap.view_advisorymatch',
                        'netbox_patchmap.view_installation', 'netbox_patchmap.view_software',
                        'virtualization.view_virtualmachine')

    @classmethod
    def setUpTestData(cls):
        vm = create_test_virtualmachine('zab01')
        zbx = Software.objects.create(name='Zabbix server', slug='zabbix-server', advisory_match=r'(?i)\bzabbix\b')
        cls.inst = Installation.objects.create(software=zbx, version='8.0.0', virtual_machine=vm)
        cls.vm = vm
        cls.adv = Advisory.objects.create(identifier='WID-SEC-W-2026-0001', title='Zabbix: Schwachstelle',
                                          severity='critical', cves=['CVE-2026-1'], kev={'CVE-2026-1': 'Zabbix'},
                                          products=[{'name': 'Zabbix', 'range': '<8.0.1', 'cves': ['CVE-2026-1']}])
        AdvisoryMatch.objects.create(advisory=cls.adv, installation=cls.inst, status='affected', priority='p1',
                                     known_exploited=True, cves=['CVE-2026-1'])

    def test_pages(self):
        for url in (reverse('plugins:netbox_patchmap:advisory_list'), self.adv.get_absolute_url(),
                    reverse('plugins:netbox_patchmap:advisorymatch_list') + '?open=true',
                    self.inst.get_absolute_url(), reverse('plugins:netbox_patchmap:overview'),
                    reverse('virtualization:virtualmachine_patchmap', kwargs={'pk': self.vm.pk})):
            r = self.client.get(url)
            self.assertHttpStatus(r, 200)
            # the installation's advisories panel loads by htmx: its frame is there, the rows come later
            expected = ('mdi-shield-alert' if 'virtual-machines' in url else
                        'Open advisories' if 'installations' in url else 'WID-SEC-W-2026-0001')
            self.assertIn(expected, r.content.decode())

    def test_overview_counts(self):
        r = self.client.get(reverse('plugins:netbox_patchmap:overview'))
        self.assertEqual((r.context['p1_count'], r.context['open_count']), (1, 1))


class AdvisoryAPITest(APITestCase):
    def test_list_and_filter(self):
        self.add_permissions('netbox_patchmap.view_advisorymatch', 'netbox_patchmap.view_advisory')
        vm = create_test_virtualmachine('zab01')
        sw = Software.objects.create(name='Zabbix', slug='zabbix')
        inst = Installation.objects.create(software=sw, version='8.0.0', virtual_machine=vm)
        a = Advisory.objects.create(identifier='WID-1', title='t', cves=['CVE-2026-1'])
        AdvisoryMatch.objects.create(advisory=a, installation=inst, status='affected', priority='p2')
        AdvisoryMatch.objects.create(advisory=Advisory.objects.create(identifier='WID-2', title='t'),
                                     installation=inst, status='fixed')
        url = reverse('plugins-api:netbox_patchmap-api:advisorymatch-list')
        r = self.client.get(f'{url}?open=true&virtual_machine_id={vm.pk}', **self.header)
        self.assertEqual(r.data['count'], 1)
        r = self.client.get(reverse('plugins-api:netbox_patchmap-api:advisory-list') + '?cve=cve-2026-1', **self.header)
        self.assertEqual(r.data['count'], 1)


class DistroVerdictTest(TestCase):
    def test_dpkg_compare(self):
        c = adv.dpkg_compare
        self.assertEqual(c('1:9.6p1-3ubuntu13.14', '1:9.6p1-3ubuntu13.15'), -1)
        self.assertEqual(c('1:10.0p1-7', '1:10.0p1-7'), 0)
        self.assertEqual(c('2.0~rc1-1', '2.0-1'), -1)  # ~ sorts before everything
        self.assertEqual(c('1:1.0-1', '2.0-1'), 1)  # the epoch wins
        self.assertEqual(c('5.0.2-1build1', '5.0.2-1'), 1)
        self.assertEqual(c('3.5.5-1ubuntu2', '3.5.5-1ubuntu10'), -1)

    def _inst(self, distribution, release, version='1:9.6p1-3ubuntu13.14', source='openssh'):
        return Installation(software=Software(name='OpenSSH'), version='9.6p1', package='openssh-server',
                            package_version=version, source_package=source, origin='archive.ubuntu.com',
                            distribution=distribution, distribution_release=release)

    def test_ubuntu_verdict(self):
        data = {'packages': [{'name': 'openssh', 'statuses': [
            {'release_codename': 'noble', 'status': 'not-affected'},
            {'release_codename': 'resolute', 'status': 'needed'}]}]}
        f = lambda url, **k: data  # noqa: E731
        self.assertEqual(adv.distro_verdict(self._inst('ubuntu', 'noble'), ['CVE-1'], f), 'not_affected')
        self.assertEqual(adv.distro_verdict(self._inst('ubuntu', 'resolute'), ['CVE-1'], f), 'affected')
        self.assertEqual(adv.distro_verdict(self._inst('ubuntu', 'jammy'), ['CVE-1'], f), 'check')

    def test_debian_verdict_compares_versions(self):
        data = {'affected': [{'package': {'ecosystem': 'Debian:13', 'name': 'openssh'},
                              'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'},
                                                                          {'fixed': '1:10.0p1-7+deb13u1'}]}]}]}
        f = lambda url, **k: data  # noqa: E731
        old = self._inst('debian', 'trixie', '1:10.0p1-7')
        new = self._inst('debian', 'trixie', '1:10.0p1-7+deb13u1')
        self.assertEqual(adv.distro_verdict(old, ['CVE-1'], f), 'affected')
        self.assertEqual(adv.distro_verdict(new, ['CVE-1'], f), 'fixed')

    def test_debian_unimportant_without_fix_is_check(self):
        data = {'affected': [{'package': {'ecosystem': 'Debian:13', 'name': 'openssh'},
                              'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}]}],
                              'ecosystem_specific': {'urgency': 'unimportant'}}]}
        f = lambda url, **k: data  # noqa: E731
        self.assertEqual(adv.distro_verdict(self._inst('debian', 'trixie', '1:10.0p1-7+deb13u4'), ['CVE-1'], f),
                         'check')

    def test_local_origin_decides_by_version(self):
        outdated = self._inst('ubuntu', 'noble')
        outdated.origin = 'local'
        self.assertTrue(outdated.is_distribution_build)
        vendor = Installation(version='7.4.9', package_version='1:7.4.9-1+ubuntu24.04', origin='local',
                              distribution='ubuntu', distribution_release='noble')
        self.assertFalse(vendor.is_distribution_build)  # a vendor's +ubuntu24.04 is not Ubuntu's own revision

    def test_unknown_to_the_distribution_stays_check(self):
        def f(url, **k):
            raise OSError('404')
        self.assertEqual(adv.distro_verdict(self._inst('ubuntu', 'noble'), ['CVE-1'], f), 'check')

    def test_build_detection(self):
        ubuntu = self._inst('ubuntu', 'noble')
        self.assertTrue(ubuntu.is_distribution_build)
        zabbix = Installation(version='8.0.0', origin='repo.zabbix.com', description='package zabbix-agent2 '
                              '1:8.0.0-1+ubuntu24.04', distribution='ubuntu', distribution_release='noble')
        self.assertFalse(zabbix.is_distribution_build)  # a vendor repository: upstream versions apply
        kernel = Installation(version='7.0.0-48-generic')
        self.assertTrue(kernel.is_distribution_build)


class DistroRematchTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        vm = create_test_virtualmachine('ns001')
        ssh = Software.objects.create(name='OpenSSH', slug='openssh', advisory_match=r'(?i)openssh')
        dns = Software.objects.create(name='PowerDNS', slug='pdns', advisory_match=r'(?i)powerdns')
        cls.ssh = Installation.objects.create(software=ssh, version='9.6p1', virtual_machine=vm,
                                              package='openssh-server', package_version='1:9.6p1-3ubuntu13.14',
                                              source_package='openssh', origin='archive.ubuntu.com',
                                              distribution='ubuntu', distribution_release='noble')
        cls.dns = Installation.objects.create(software=dns, version='5.0.2', virtual_machine=vm,
                                              package='pdns-server', package_version='5.0.2-1build1',
                                              source_package='pdns', origin='archive.ubuntu.com',
                                              distribution='ubuntu', distribution_release='noble')
        Advisory.objects.create(identifier='WID-SSH', title='OpenSSH', severity='high', cves=['CVE-9'],
                                kev={'CVE-9': 'OpenBSD OpenSSH'},
                                products=[{'name': 'OpenSSH', 'range': '<10.3', 'cves': ['CVE-9']}])
        Advisory.objects.create(identifier='WID-DNS', title='PowerDNS', severity='high', cves=['CVE-8'],
                                products=[{'name': 'PowerDNS', 'range': '<5.0.3', 'cves': ['CVE-8']}])

    def test_p1_asks_ubuntu_others_are_distribution(self):
        def ubuntu(url, **k):
            return {'packages': [{'name': 'openssh', 'statuses': [
                {'release_codename': 'noble', 'status': 'not-affected'}]}]}
        rematch(fetcher=ubuntu)
        ssh = AdvisoryMatch.objects.get(installation=self.ssh)
        self.assertEqual((ssh.priority, ssh.status), ('p1', 'not_affected'))
        self.assertEqual(AdvisoryMatch.objects.get(installation=self.dns).status, 'distribution')


class FeedEngineTest(TestCase):
    def test_judge_intervals(self):
        fortios = ['FortiOS/>=7.4.0|<=7.4.8', 'FortiOS/>=7.6.0|<=7.6.3']
        self.assertEqual(adv.judge('7.4.9', fortios), 'fixed')
        self.assertEqual(adv.judge('7.4.5', fortios), 'affected')
        self.assertEqual(adv.judge('7.6.3', fortios), 'affected')
        self.assertEqual(adv.judge('7.2.12', fortios), 'fixed')
        self.assertEqual(adv.judge('7.4.5', fortios, distro_build=True), 'check')
        self.assertEqual(adv.judge('2.1', ['vers:generic/>=1.0|<2.0']), 'fixed')
        self.assertEqual(adv.judge('7.2.1', ['=7.2.1']), 'affected')
        self.assertEqual(adv.judge('7.2.12', ['FortiWeb/7.2.12']), 'check')  # a bare version is no range
        # GitHub's '>= 4.7.0, < 4.7.8' arrives split: a lone lower bound says nothing
        self.assertEqual(adv.judge('4.7.9', ['>= 4.7.0', '< 4.7.8']), 'fixed')
        self.assertEqual(adv.judge('4.7.7', ['>= 4.7.0', '< 4.7.8']), 'affected')
        # Fortinet: a whole release line
        self.assertEqual(adv.judge('7.4.9', ['FortiOS/ 7.4 all versions', 'FortiOS/>=7.6.0|<=7.6.3']), 'affected')
        self.assertEqual(adv.judge('7.6.4', ['FortiOS/7.4 all versions', 'FortiOS/>=7.6.0|<=7.6.3']), 'fixed')
        self.assertEqual(adv.judge('25.1.2', ['FortiX/25.1.a all versions']), 'affected')
        # never 'fixed' when a range could not be read
        self.assertEqual(adv.judge('7.4.9', ['FortiOS/7.4 most versions', 'FortiOS/>=7.6.0|<=7.6.3']), 'check')

    def test_rss_and_atom(self):
        items = adv.rss_items(FORTI_RSS)
        self.assertEqual([i['id'] for i in items], ['https://psirt.test/FG-IR-26-900', 'https://psirt.test/FG-IR-26-901',
                                                    'https://psirt.test/FG-IR-26-902'])
        first = items[0]
        self.assertEqual(first['csaf'], 'https://psirt.test/csaf_fg-ir-26-900.json')
        self.assertEqual(first['text'], 'CVSSv3 Score: 9.8 A path traversal in FortiOS & FortiProxy.')
        self.assertEqual(first['published'].isoformat(), '2026-12-09T00:00:00-07:00')
        self.assertEqual(adv.advisory_id(first), 'FG-IR-26-900')
        atom = adv.rss_items(NETBOX_ATOM)
        self.assertEqual(atom[0]['title'], 'NetBox: stored XSS in custom links')
        self.assertEqual(atom[0]['link'], 'https://news.test/netbox-xss')
        self.assertEqual(atom[0]['updated'].isoformat(), '2026-12-15T08:00:00+00:00')
        self.assertEqual(atom[0]['csaf'], '')

    def test_text_facts_and_names(self):
        facts = adv.text_facts('Severity: Moderate. CVE-2026-7701 and CVE-2026-7702 (CVSS v3.1 base score 8.1)')
        self.assertEqual(facts, {'cves': ['CVE-2026-7701', 'CVE-2026-7702'], 'cvss': 8.1, 'severity': 'medium'})
        self.assertTrue(adv.name_pattern('Proxmox VE').search('Proxmox VE 9.3 released'))
        self.assertFalse(adv.name_pattern('NetBox').search('the netbox-topology-views plugin'))


FORTI_RSS = b'''<?xml version="1.0"?>
<rss version="2.0" xmlns:csaf="https://psirt.test/rss/ns/csaf"><channel><title>PSIRT</title>
<item><title>Path traversal in GUI</title><link>https://psirt.test/FG-IR-26-900</link>
<description>&lt;p&gt;&lt;strong&gt;CVSSv3 Score:&lt;/strong&gt; 9.8&lt;/p&gt;
&lt;p&gt;A path traversal in FortiOS &amp;amp; FortiProxy.&lt;/p&gt;</description>
<guid>https://psirt.test/FG-IR-26-900</guid><pubDate>Wed, 09 Dec 2026 00:00:00 -0700</pubDate>
<csaf:link>https://psirt.test/csaf_fg-ir-26-900.json</csaf:link></item>
<item><title>Heap overflow in sslvpnd</title><link>https://psirt.test/FG-IR-26-901</link>
<description>FortiOS SSL-VPN</description><guid>https://psirt.test/FG-IR-26-901</guid>
<pubDate>Thu, 10 Dec 2026 00:00:00 -0700</pubDate><csaf:link>https://psirt.test/csaf_fg-ir-26-901.json</csaf:link></item>
<item><title>XSS in FortiWeb, and our NetBox is fine</title><link>https://psirt.test/FG-IR-26-902</link>
<description>FortiWeb only</description><guid>https://psirt.test/FG-IR-26-902</guid>
<pubDate>Thu, 10 Dec 2026 00:00:00 -0700</pubDate><csaf:link>https://psirt.test/csaf_fg-ir-26-902.json</csaf:link></item>
</channel></rss>'''
NETBOX_ATOM = b'''<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>News</title>
<entry><id>tag:news.test,2026:1</id><title>NetBox: stored XSS in custom links</title>
<link rel="alternate" href="https://news.test/netbox-xss"/><updated>2026-12-15T08:00:00Z</updated>
<summary>&lt;p&gt;CVE-2026-7701, CVSS 8.1. Upgrade NetBox.&lt;/p&gt;</summary></entry>
<entry><id>tag:news.test,2026:2</id><title>Unrelated news</title><link href="https://news.test/other"/>
<updated>2026-12-15T09:00:00Z</updated><summary>Nothing for us</summary></entry>
<entry><id>tag:news.test,2026:3</id><title>NetBox 3.0 end of life</title><link href="https://news.test/old"/>
<updated>2020-01-01T00:00:00Z</updated><summary>long ago</summary></entry>
</feed>'''


def _csaf(ident, product, ranges, cve):
    leaves = [{'category': 'product_version_range', 'name': f'{product}/{r}', 'product': {'product_id': f'P{n}'}}
              for n, r in enumerate(ranges)]
    return {'document': {'title': f'{ident} bulletin', 'tracking': {'id': ident, 'initial_release_date':
                                                                    '2026-12-09T00:00:00', 'current_release_date':
                                                                    '2026-12-18T00:00:00'}},
            'product_tree': {'branches': [{'category': 'vendor', 'name': 'Fortinet PSIRT', 'branches': [
                {'category': 'product_name', 'name': product, 'branches': leaves}]}]},
            'vulnerabilities': [{'cve': cve,
                                 'product_status': {'known_affected': [f'P{n}' for n in range(len(ranges))]}}]}


CSAF = {
    'https://psirt.test/csaf_fg-ir-26-900.json': _csaf('FG-IR-26-900', 'FortiOS',
                                                         ['>=7.4.0|<=7.4.8', '>=7.6.0|<=7.6.3'], 'CVE-2026-900'),
    'https://psirt.test/csaf_fg-ir-26-901.json': _csaf('FG-IR-26-901', 'FortiOS', ['>=7.4.0|<=7.4.9'], 'CVE-2026-901'),
    'https://psirt.test/csaf_fg-ir-26-902.json': _csaf('FG-IR-26-902', 'FortiWeb', ['>=7.4.0|<=7.4.9'], 'CVE-2026-902'),
}


def feed_fetcher(url, **kwargs):
    if url == 'https://psirt.test/rss.xml':
        return FORTI_RSS
    if url == 'https://news.test/atom.xml':
        return NETBOX_ATOM
    if url == 'https://broken.test/rss.xml':
        raise OSError('timed out')
    if url in CSAF:
        return CSAF[url]
    if 'bsi-wid' in url:
        return {'feed': {'entry': []}}
    if 'known_exploited' in url:
        return {'vulnerabilities': [{'cveID': 'CVE-2026-901', 'vendorProject': 'Fortinet', 'product': 'FortiOS'}]}
    if 'epss' in url:
        return {'data': []}
    raise AssertionError(f'unexpected fetch {url}')


def _plugin_config(**extra):
    from django.conf import settings
    return {**settings.PLUGINS_CONFIG, 'netbox_patchmap': {**settings.PLUGINS_CONFIG['netbox_patchmap'],
                                                            'github_advisories': False, **extra}}


class FeedImportTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        fw = create_test_device('fw001')
        vm = create_test_virtualmachine('nbx01')
        fortios = Software.objects.create(name='FortiOS', slug='fortios', advisory_match=r'(?i)\bfortios\b')
        netbox = Software.objects.create(name='NetBox', slug='netbox', advisory_match=r'(?i)^netbox( |$)')
        cls.fw = Installation.objects.create(software=fortios, version='7.4.9', device=fw)
        cls.nb = Installation.objects.create(software=netbox, version='4.7.7', virtual_machine=vm)

    def run_feeds(self, feeds, fetch=feed_fetcher):
        logs = []
        with override_settings(PLUGINS_CONFIG=_plugin_config(feeds=feeds)):
            result = run(fetcher=fetch, log=logs.append, days=30)
        return result, logs

    def test_csaf_items_are_judged_text_items_are_checked(self):
        _, logs = self.run_feeds([
            {'name': 'Fortinet PSIRT', 'url': 'https://psirt.test/rss.xml', 'software': ['fortios']},
            {'name': 'News', 'url': 'https://news.test/atom.xml'},
            {'name': 'Broken', 'url': 'https://broken.test/rss.xml'},
        ])
        self.assertIn('Broken: not read (OSError: timed out)', logs)
        ids = set(Advisory.objects.values_list('identifier', flat=True))
        # FG-IR-26-902 names FortiWeb only (the CSAF document decides, not the text); the old and the unrelated
        # news are not imported
        self.assertIn('fortinet-psirt:FG-IR-26-900', ids)
        self.assertIn('fortinet-psirt:FG-IR-26-901', ids)
        self.assertNotIn('fortinet-psirt:FG-IR-26-902', ids)
        self.assertEqual(len(ids), 3)
        fixed = AdvisoryMatch.objects.get(advisory__identifier='fortinet-psirt:FG-IR-26-900', installation=self.fw)
        self.assertEqual(fixed.status, 'fixed')
        hit = AdvisoryMatch.objects.get(advisory__identifier='fortinet-psirt:FG-IR-26-901', installation=self.fw)
        self.assertEqual((hit.status, hit.priority, hit.known_exploited), ('affected', 'p1', True))
        news = Advisory.objects.get(source='feed', title='NetBox: stored XSS in custom links')
        self.assertEqual((news.cves, float(news.cvss)), (['CVE-2026-7701'], 8.1))
        self.assertTrue(news.summary.startswith('News: CVE-2026-7701'))
        m = AdvisoryMatch.objects.get(advisory=news, installation=self.nb)
        self.assertEqual((m.status, m.priority), ('check', 'p3'))
        self.assertFalse(AdvisoryMatch.objects.filter(advisory=news, installation=self.fw).exists())
        a900 = Advisory.objects.get(identifier='fortinet-psirt:FG-IR-26-900')
        self.assertEqual((a900.source, float(a900.cvss), a900.document_url),
                         ('feed', 9.8, 'https://psirt.test/FG-IR-26-900'))

    def test_software_limits_a_feed(self):
        self.run_feeds([{'name': 'News', 'url': 'https://news.test/atom.xml', 'software': ['fortios']}])
        self.assertFalse(Advisory.objects.exists())

    def test_second_run_reads_no_old_csaf_again(self):
        feeds = [{'name': 'Fortinet PSIRT', 'url': 'https://psirt.test/rss.xml'}]
        self.run_feeds(feeds)
        Advisory.objects.update(last_updated='2027-01-30T00:00:00Z')
        seen = []

        def counting(url, **kwargs):
            seen.append(url)
            return feed_fetcher(url, **kwargs)
        with mock.patch('django.utils.timezone.now', return_value=datetime.datetime(2027, 1, 1, tzinfo=datetime.UTC)):
            self.run_feeds(feeds, counting)
        self.assertNotIn('https://psirt.test/csaf_fg-ir-26-900.json', seen)


class BackfillTest(TestCase):
    """Software that comes into use after the first import still gets the advisories of the look-back window."""

    @classmethod
    def setUpTestData(cls):
        vm = create_test_virtualmachine('host1')
        old = Software.objects.create(name='Zabbix server', slug='zabbix-server', advisory_match=r'(?i)\bzabbix\b')
        new = Software.objects.create(name='RouterOS', slug='routeros', advisory_match=r'(?i)routeros')
        cls.old = Installation.objects.create(software=old, version='8.0.0', virtual_machine=vm)
        Installation.objects.filter(pk=cls.old.pk).update(created=datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC))
        cls.new = Installation.objects.create(software=new, version='', virtual_machine=vm)
        # an earlier import: the window now starts a day before this advisory's update
        Advisory.objects.create(identifier='WID-SEC-W-2026-0100', source='wid', title='earlier',
                                updated=datetime.datetime(2026, 12, 20, tzinfo=datetime.UTC))

    def test_new_software_gets_the_look_back(self):
        def entry(ident, product, published):
            return {'id': ident, 'published': published, 'updated': published, 'content': {'src': f'https://wid/{ident}'},
                    'category': [{'scheme': 'x?product_name', 'term': product}]}
        feed = {'feed': {'entry': [
            entry('WID-SEC-W-2026-0200', 'MikroTik RouterOS', '2026-11-15T10:00:00Z'),   # old, new software: in
            entry('WID-SEC-W-2026-0201', 'Zabbix', '2026-11-15T10:00:00Z'),              # old, old software: out
            entry('WID-SEC-W-2026-0202', 'Zabbix', '2026-12-20T12:00:00Z'),              # in the window: in
        ]}}
        doc = {'document': {'title': 'x', 'tracking': {}}, 'product_tree': {}, 'vulnerabilities': []}

        def fetch(url, **kwargs):
            if 'bsi-wid' in url:
                return feed
            if url.startswith('https://wid/'):
                return doc
            if 'known_exploited' in url:
                return {'vulnerabilities': []}
            return {'data': []}
        logs = []
        with override_settings(PLUGINS_CONFIG=_plugin_config()), \
                mock.patch('django.utils.timezone.now',
                           return_value=datetime.datetime(2026, 12, 21, 12, tzinfo=datetime.UTC)):
            run(fetcher=fetch, log=logs.append, days=90)
        ids = set(Advisory.objects.values_list('identifier', flat=True))
        self.assertIn('WID-SEC-W-2026-0200', ids)
        self.assertNotIn('WID-SEC-W-2026-0201', ids)
        self.assertIn('WID-SEC-W-2026-0202', ids)
        self.assertTrue(any('back to 2026-09-22 for RouterOS' in m for m in logs), logs)


class EnglishTest(TestCase):
    """WID's German wording (samples from the live feed, typos included) → English first."""

    def test_titles(self):
        cases = {
            'QEMU: Mehrere Schwachstellen': 'QEMU: Multiple vulnerabilities',
            'HAProxy: Mehrere Schwachstellen ermöglichen Denial of Service':
                'HAProxy: Multiple vulnerabilities allow denial of service',
            'Linux Kernel: Mehrere Schwachstellen ermöglichen nicht spezifizierten Angriff':
                'Linux Kernel: Multiple vulnerabilities allow unspecified attack',
            'sudo: Schwachstelle ermöglicht Manipulation von Daten und Denial of Service':
                'sudo: Vulnerability allows data tampering and denial of service',
            'Redis: Mehrere Schwachstellen ermöglichen Ausführen von beliebigem Programmcode mit Administratorrechten':
                'Redis: Multiple vulnerabilities allow code execution with administrator rights',
            'MikroTik RouterOS: Schwachstelle ermöglicht Umgehen von Sicherheitsvorkehrungen':
                'MikroTik RouterOS: Vulnerability allows security bypass',
            'X: Schwachstelle ermöglicht Erlangen von Administratorrechten':
                'X: Vulnerability allows privilege escalation',
            'X: Schwachstelle ermöglicht Manipulation und Offenlegung von Daten':
                'X: Vulnerability allows data tampering and information disclosure',
            'Fortinet Produkte: Mehrere Schwachstellen': 'Fortinet products: Multiple vulnerabilities',
        }
        for de, en in cases.items():
            self.assertEqual(english(de, '')[0], en)

    def test_summaries(self):
        title, summary = english('sudo: Schwachstellen ermöglicht Privilegieneskalation',
                                 'Ein lokaler Angreifer kann eine Schwachstelle in sudo ausnutzen, um seine '
                                 'Privilegien zu erweitern.')
        self.assertEqual(title, 'sudo: Vulnerability allows privilege escalation')  # one CVE: the summary counts
        self.assertEqual(summary.split('\n\n')[0],
                         'A local attacker can exploit a vulnerability in sudo. Impact: privilege escalation.')
        cases = {
            'Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in HAProxy ausnutzen, um einen Denial '
            'of Service Angriff durchzuführen.':
                'A remote, unauthenticated attacker can exploit multiple vulnerabilities in X. '
                'Impact: denial of service.',
            'Ein Angreifer aus einem angrenzenden Netzwerk kann eine Schwachstelle in CPython ausnutzen, um '
            'Sicherheitsvorkehrungen zu umgehen.':
                'An attacker on an adjacent network can exploit a vulnerability in X. Impact: security bypass.',
            'Ein entfernter, authentisierter Angreifer kann mehrere Schwachstellen in QEMU ausnutzen, um einen '
            'Denial of Service Angriff durchzuführen oder Informationen offenzulegen.':
                'A remote, authenticated attacker can exploit multiple vulnerabilities in X. '
                'Impact: denial of service, information disclosure.',
            'Eiin Angreifer kann mehrere Schwachstellen im Linux Kernel ausnutzen, um einen Denial-of-Service-'
            'Zustand zu erzeugen oder andere, nicht näher bezeichnete Angriffe durchzuführen.':
                'An attacker can exploit multiple vulnerabilities in X. Impact: denial of service, unspecified attack.',
            'Ein Angreifer kann mehrere Schwachstellen in PHP ausnutzen, um beliebigen Programmcode auszuführen, '
            'Informationen auszulesen, Daten zu manipulieren, Sicherheitsvorkehrungen zu umgehen oder einen '
            'Denial-of-Service-Angriff durchzuführen.':
                'An attacker can exploit multiple vulnerabilities in X. Impact: code execution, information '
                'disclosure, data tampering, security bypass, denial of service.',
            'Ein lokaler Angreifer kann mehrere Schwachstellen im Linux Kernel ausnutzen, um Code als root '
            'auszuführen und Dateien zu manipulieren.':
                'A local attacker can exploit multiple vulnerabilities in X. '
                'Impact: code execution with administrator rights, file tampering.',
        }
        for de, en in cases.items():
            title, summary = english('X: Mehrere Schwachstellen', de)
            self.assertEqual(summary.split('\n\n')[0], en)
            self.assertTrue(summary.endswith(f'{ORIGINAL} X: Mehrere Schwachstellen\n{de}'))

    def test_english_and_converted_text_unchanged(self):
        plain = ('NetBox XSS', 'Stored XSS in custom links')
        self.assertEqual(english(*plain), plain)
        once = english('QEMU: Mehrere Schwachstellen', 'Ein Angreifer kann mehrere Schwachstellen in QEMU ausnutzen.')
        self.assertEqual(english(*once), once)

    def test_only_german_documents(self):
        doc = {'document': {'title': 'X: Mehrere Schwachstellen', 'lang': 'en-US'}}
        self.assertEqual(adv.csaf_facts(doc)['title'], 'X: Mehrere Schwachstellen')
        self.assertEqual(adv.csaf_facts({'document': {**doc['document'], 'lang': 'de-DE'}})['title'],
                         'X: Multiple vulnerabilities')

    def test_migration_converts_stored_advisories(self):
        from django.apps import apps
        migration = importlib.import_module('netbox_patchmap.migrations.0006_advisories_in_english')
        old = Advisory.objects.create(identifier='WID-OLD', source='wid', title='QEMU: Mehrere Schwachstellen',
                                      summary='Ein lokaler Angreifer kann mehrere Schwachstellen in QEMU ausnutzen, '
                                              'um einen Denial of Service Angriff durchzuführen.')
        gh = Advisory.objects.create(identifier='GHSA-x', source='github', title='Schwachstelle', summary='')
        migration.forwards(apps, None)
        old.refresh_from_db()
        gh.refresh_from_db()
        self.assertEqual(old.title, 'QEMU: Multiple vulnerabilities')
        self.assertTrue(old.summary.startswith('A local attacker can exploit multiple vulnerabilities in QEMU.'))
        self.assertEqual(gh.title, 'Schwachstelle')  # only WID
