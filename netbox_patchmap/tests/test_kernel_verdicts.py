"""Verdicts for Proxmox kernels (kernel.org's CVE record) and Debian's unimportant CVEs. The records in
cve_records.json are the published ones (cveawg.mitre.org, api.osv.dev, 2026-12-21) without their descriptions."""
import copy
import json
import pathlib
import urllib.error

from django.urls import reverse

from utilities.testing import APITestCase, TestCase, create_test_virtualmachine

from netbox_patchmap import advisories as adv
from netbox_patchmap.hub import Hub
from netbox_patchmap.importer import rematch
from netbox_patchmap.models import Advisory, AdvisoryMatch, Installation, Software, Todo
from netbox_patchmap.todos import sync_advisories

RECORDS = json.loads((pathlib.Path(__file__).parent / 'cve_records.json').read_text())
EBT, BPF = 'CVE-2026-53266', 'CVE-2026-52910'  # both fixed in 7.0.13
NO_70 = 'CVE-2026-53362'  # fixed in 7.1.3 and 7.2; its record doesn't name the 7.0 line
MAINLINE_70 = 'CVE-2026-31431'  # the original fix is in 7.0
DIRTY_PIPE = 'CVE-2022-0847'  # Red Hat's record, no version data
MUSL = 'CVE-2026-123158'  # openssh: only musl builds
KERNEL = '7.0.14-30-pve'


def fetcher(url, **kwargs):
    ident = url.rsplit('/', 1)[1]
    if ident not in RECORDS:
        raise urllib.error.HTTPError(url, 404, 'Not Found', {}, None)
    return RECORDS[ident]


def kernel(version=KERNEL, **software):
    software = software or {'name': 'Linux kernel', 'slug': 'linux-kernel'}
    return Installation(software=Software(**software), version=version, distribution='debian',
                        distribution_release='trixie')


class KernelVerdictTest(TestCase):
    def verdict(self, version, *cves):
        return adv.distro_verdict(kernel(version), list(cves), fetcher)

    def patched(self, change, version=KERNEL, cve=EBT):
        """The verdict on a changed copy of a real record."""
        record = copy.deepcopy(RECORDS[cve])
        change(record)
        return adv.distro_verdict(kernel(version), [cve], lambda url, **k: record)

    def test_at_or_past_the_fix_of_its_line_is_fixed(self):
        self.assertEqual(adv.distro_answer(kernel(), [EBT], fetcher), (
            'fixed', f'{EBT}: kernel.org: fixed in 7.0.13, this kernel is 7.0.14'))
        self.assertEqual(self.verdict('7.0.13-1-pve', EBT), 'fixed')
        self.assertEqual(self.verdict('6.6.143-2-pve', EBT), 'fixed')

    def test_older_than_the_fix_is_check_never_affected(self):
        for version in ('7.0.12-9-pve', '7.0.0-1-pve', '6.6.142-1-pve', '5.10.0-1-pve'):
            status, why = adv.distro_answer(kernel(version), [EBT], fetcher)
            self.assertEqual(status, 'check', version)
        self.assertIn('backported', why)

    def test_line_the_record_does_not_name(self):
        self.assertEqual(self.verdict('6.8.12-4-pve', EBT), 'check')
        self.assertEqual(self.verdict(KERNEL, NO_70), 'check')

    def test_mainline_fix_covers_later_lines(self):
        self.assertEqual(self.verdict(KERNEL, MAINLINE_70), 'fixed')  # 7.0 and later
        self.assertEqual(self.verdict('7.1.0-1-pve', EBT), 'fixed')
        self.assertEqual(self.verdict('7.3.2-1-pve', NO_70), 'fixed')
        # The record names the 7.1 line: that fix decides, not the mainline one
        self.assertEqual(self.verdict('7.1.2-1-pve', NO_70), 'check')
        self.assertEqual(self.verdict('7.1.3-1-pve', NO_70), 'fixed')

    def test_below_the_introduction_is_not_affected(self):
        self.assertEqual(self.verdict('5.4.72-1-pve', EBT), 'not_affected')
        self.assertEqual(self.verdict('5.15.30-1-pve', NO_70), 'not_affected')
        self.assertEqual(self.verdict('6.0.0-1-pve', NO_70), 'check')  # introduced here

    def test_bug_backported_to_an_older_line_is_check(self):
        # "introduced in 5.10", but 5.4.73 up to 5.5 got the bug too
        self.assertEqual(self.verdict('5.4.73-1-pve', EBT), 'check')
        self.assertEqual(self.verdict('5.4.203-1-pve', EBT), 'check')

    def test_all_cves_must_agree(self):
        self.assertEqual(self.verdict(KERNEL, EBT, BPF), 'fixed')
        self.assertEqual(self.verdict(KERNEL, EBT, NO_70), 'check')
        self.assertEqual(self.verdict(KERNEL, EBT, DIRTY_PIPE), 'check')
        self.assertEqual(self.verdict('5.4.72-1-pve', EBT, NO_70), 'not_affected')
        self.assertEqual(self.verdict(KERNEL), 'check')

    def test_only_kernel_org_answers(self):
        self.assertEqual(self.verdict(KERNEL, DIRTY_PIPE), 'check')
        self.assertEqual(self.patched(lambda r: r['cveMetadata'].update(assignerOrgId='x')), 'check')
        self.assertEqual(self.patched(lambda r: r['cveMetadata'].update(state='REJECTED')), 'check')
        self.assertEqual(self.patched(lambda r: r['cveMetadata'].update(cveId=BPF)), 'check')

    def test_no_release_data_is_check(self):
        def commits_only(record):
            for a in record['containers']['cna']['affected']:
                a['versions'] = [v for v in a['versions'] if v.get('versionType') == 'git']
        self.assertEqual(self.patched(commits_only), 'check')
        self.assertEqual(self.patched(lambda r: r['containers']['cna'].pop('affected')), 'check')

    def test_unreadable_affected_range_is_check(self):
        def odd(record):
            record['containers']['cna']['affected'][0]['versions'].append(
                {'version': '7.0-rc1', 'lessThan': '7.1', 'status': 'affected', 'versionType': 'semver'})
        self.assertEqual(self.patched(odd), 'check')

    def test_no_answer_is_check(self):
        def down(url, **k):
            raise OSError('timed out')
        self.assertEqual(self.verdict(KERNEL, 'CVE-1999-0001'), 'check')  # 404
        self.assertEqual(adv.distro_verdict(kernel(), [EBT], down), 'check')
        for junk in (None, [], {}, 'x', {'cveMetadata': None}):
            self.assertEqual(adv.distro_verdict(kernel(), [EBT], lambda url, junk=junk, **k: junk), 'check')

    def test_feedhub_that_refuses_the_host_is_check(self):
        """feedhub 0.2.0 answers 404 for a host it doesn't relay."""
        asked = []

        def opener(url, headers, timeout):
            asked.append(url)
            raise urllib.error.HTTPError(url, 404, 'Not Found', {}, None)
        relay = Hub('https://feed.example', 'tok', opener=opener).fetcher()
        self.assertEqual(adv.distro_verdict(kernel(), [EBT], relay), 'check')
        self.assertEqual(asked, [f'https://feed.example/v1/mirror/cveawg.mitre.org/api/cve/{EBT}'])

    def test_only_the_kernel_software(self):
        self.assertTrue(adv.is_proxmox_kernel(kernel(name='Kernel', slug='k',
                                                     cpe='cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*')))
        self.assertFalse(adv.is_proxmox_kernel(kernel('7.0.0-48-generic')))
        other = kernel(name='ZFS modules', slug='zfs-modules')
        self.assertFalse(adv.is_proxmox_kernel(other))

        def never(url, **k):
            self.assertNotIn('cveawg', url)
            return {}
        self.assertEqual(adv.distro_verdict(other, [EBT], never), 'check')
        self.assertEqual(adv.distro_verdict(kernel('7.0.14-pve'), [EBT], fetcher), 'check')  # not a release we know

    def test_kernel_from_any_origin_is_a_distribution_build(self):
        inst = kernel()
        inst.origin = 'download.proxmox.com'
        self.assertTrue(inst.is_distribution_build)


class DebianUnimportantTest(TestCase):
    def inst(self, release):
        return Installation(software=Software(name='OpenSSH', slug='openssh'), version='10.0p1',
                            package='openssh-server', package_version='1:10.0p1-7+deb13u4', source_package='openssh',
                            origin='deb.debian.org', distribution='debian', distribution_release=release)

    def test_unimportant_without_fix_is_the_distributions(self):
        self.assertEqual(adv.distro_answer(self.inst('trixie'), [MUSL], fetcher),
                         ('distribution', f'{MUSL}: Debian trixie: unimportant, no fix planned'))

    def test_unimportant_with_a_fix_is_compared(self):
        self.assertEqual(adv.distro_verdict(self.inst('forky'), [MUSL], fetcher), 'affected')  # fixed in 1:10.6p2-1

    def test_other_cves_of_the_match_still_count(self):
        def f(url, **k):
            if url.endswith('CVE-2'):  # not listed for openssh
                return {'affected': [{'package': {'ecosystem': 'Debian:13', 'name': 'other'}}]}
            if url.endswith('CVE-3'):
                return {'affected': [{'package': {'ecosystem': 'Debian:13', 'name': 'openssh'}, 'ranges': []}]}
            return fetcher(url)
        inst = self.inst('trixie')
        self.assertEqual(adv.distro_verdict(inst, [MUSL, 'CVE-2'], f), 'distribution')
        self.assertEqual(adv.distro_verdict(inst, [MUSL, 'CVE-3'], f), 'affected')
        self.assertEqual(adv.distro_verdict(inst, [MUSL, 'CVE-1999-0001'], f), 'check')


class KernelRematchTest(APITestCase):
    view_namespace = 'plugins-api:netbox_patchmap'
    user_permissions = ('netbox_patchmap.view_advisorymatch', 'netbox_patchmap.change_advisorymatch')

    @classmethod
    def setUpTestData(cls):
        sw = Software.objects.create(name='Linux kernel', slug='linux-kernel', advisory_match=r'(?i)linux kernel')
        cls.inst = Installation.objects.create(software=sw, version='7.0.12-1-pve',
                                               virtual_machine=create_test_virtualmachine('node1'),
                                               distribution='debian', distribution_release='trixie')
        cves = [BPF, EBT, 'CVE-2026-1']  # the last one is not in KEV: it has no say
        cls.advisory = Advisory.objects.create(
            identifier='WID-K', title='Linux Kernel', severity='high', cves=cves,
            kev={BPF: 'Linux Kernel', EBT: 'Linux Kernel'},
            products=[{'name': 'Open Source Linux Kernel', 'range': '<7.1', 'cves': cves}])

    def match(self):
        return AdvisoryMatch.objects.get(installation=self.inst)

    def test_open_until_the_kernel_has_the_fix(self):
        rematch(fetcher=fetcher)
        self.assertEqual((self.match().priority, self.match().status), ('p1', 'check'))
        sync_advisories()
        todo = Todo.objects.get(channel='advisories')
        self.assertEqual(todo.status, 'open')
        self.assertIn('kernel.org: fixed in 7.0.13, this kernel is 7.0.12', todo.summary)
        Installation.objects.filter(pk=self.inst.pk).update(version=KERNEL)
        rematch(fetcher=fetcher)
        self.assertEqual(self.match().status, 'fixed')
        self.assertEqual(self.match().reason.splitlines(), [
            f'{BPF}: kernel.org: fixed in 7.0.13, this kernel is 7.0.14',
            f'{EBT}: kernel.org: fixed in 7.0.13, this kernel is 7.0.14'])
        sync_advisories()
        todo.refresh_from_db()
        self.assertEqual(todo.status, 'done')
        self.assertEqual(rematch(fetcher=fetcher), 0)  # nothing changed, nothing written

    def test_reviewed_is_kept(self):
        rematch(fetcher=fetcher)
        m = self.match()
        self.assertTrue(m.reason)
        m.status, m.reviewed = 'affected', True
        m.save()
        Installation.objects.filter(pk=self.inst.pk).update(version=KERNEL)
        rematch(fetcher=fetcher)
        m = self.match()
        self.assertEqual((m.status, m.reviewed, m.reason), ('affected', True, ''))

    def test_api_shows_the_reason_read_only(self):
        rematch(fetcher=fetcher)
        url = reverse('plugins-api:netbox_patchmap-api:advisorymatch-detail', args=[self.match().pk])
        self.assertIn('kernel.org', self.client.get(url, **self.header).data['reason'])
        r = self.client.patch(url, {'reason': 'x'}, format='json', **self.header)
        self.assertEqual(r.status_code, 200)
        self.assertIn('kernel.org', self.match().reason)

    def test_page_shows_the_reason(self):
        rematch(fetcher=fetcher)
        self.client.force_login(self.user)
        self.assertContains(self.client.get(self.match().get_absolute_url()),
                            'kernel.org: fixed in 7.0.13, this kernel is 7.0.12')
