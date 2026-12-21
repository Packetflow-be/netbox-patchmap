from django.urls import reverse

from utilities.testing import APITestCase, TestCase, create_test_device, create_test_virtualmachine

from netbox_patchmap import advisories as adv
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
    'document': {'title': 'Zabbix: Schwachstelle', 'aggregate_severity': {'text': 'hoch'},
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
