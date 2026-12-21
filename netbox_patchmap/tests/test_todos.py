import datetime
import io
import json
import urllib.error

from django.conf import settings
from django.test import override_settings
from django.utils import timezone

from dcim.models import Site
from utilities.testing import TestCase, create_test_device, create_test_virtualmachine

from netbox_patchmap import todos
from netbox_patchmap.hub import Hub, import_fetcher
from netbox_patchmap.models import Advisory, AdvisoryMatch, ExpectedRun, HubState, Installation, Software, Todo

NOW = datetime.datetime(2026, 12, 21, 10, 0, tzinfo=datetime.UTC)


def cfg(**extra):
    return {**settings.PLUGINS_CONFIG, 'netbox_patchmap': {**settings.PLUGINS_CONFIG['netbox_patchmap'], **extra}}


def ev(seq, kind, body, site='site-1', writer='patch', received='2026-12-21T10:00:00Z'):
    return {'seq': seq, 'kind': kind, 'site': site, 'writer': writer, 'received': received, 'body': body}


def open_keys(**filters):
    return sorted(Todo.objects.filter(status='open', **filters).values_list('key', flat=True))


class ItemsAndSyncTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.nbx = create_test_device('pack00bel-nbx01')
        cls.vm = create_test_virtualmachine('pack00bel-zab01')

    def test_items_open_update_close(self):
        item = {'key': 'pack00bel-nbx01/reboot', 'title': 'Reboot pending', 'priority': 'p3',
                'host': 'pack00bel-nbx01'}
        self.assertEqual(todos.apply_event(ev(1, 'items', {'channel': 'patching', 'items': [item]})), {'new': 1})
        t = Todo.objects.get()
        self.assertEqual((t.channel, t.site_slug, t.device, t.site.slug, t.kind, t.source),
                         ('patching', 'site-1', self.nbx, 'site-1', 'item', 'patch'))
        # the same again: one to-do, one more report, no change
        self.assertEqual(todos.apply_event(ev(2, 'items', {'channel': 'patching', 'items': [item]})),
                         {'unchanged': 1})
        t.refresh_from_db()
        self.assertEqual(t.occurrences, 2)
        # more urgent: announced again
        Todo.objects.update(announced=NOW)
        todos.apply_event(ev(3, 'items', {'channel': 'patching', 'items': [{**item, 'priority': 'p1'}]}))
        t.refresh_from_db()
        self.assertEqual((t.priority, t.announced), ('p1', None))
        todos.apply_event(ev(4, 'items', {'channel': 'patching', 'items': [{**item, 'status': 'done'}]}))
        t.refresh_from_db()
        self.assertEqual(t.status, 'done')
        self.assertIsNotNone(t.closed)
        # done stays done; a done for an unknown key is skipped
        self.assertEqual(todos.apply_event(ev(5, 'items', {'channel': 'patching', 'items': [
            {**item, 'status': 'done'}, {'key': 'never', 'title': 'x', 'status': 'done'}]})),
            {'unchanged': 1, 'skipped': 1})
        # it comes back: reopened, announcements reset
        todos.apply_event(ev(6, 'items', {'channel': 'patching', 'items': [item]}))
        t.refresh_from_db()
        self.assertEqual((t.status, t.closed, t.announced), ('open', None, None))

    def test_host_resolution(self):
        todos.apply_event(ev(1, 'items', {'channel': 'patching', 'items': [
            {'key': 'a', 'title': 'A', 'host': 'pack00bel-zab01.internal.example'},
            {'key': 'b', 'title': 'B', 'host': 'unknown-host'}]}, site=''))
        a, b = Todo.objects.order_by('key')
        self.assertEqual((a.virtual_machine, a.device), (self.vm, None))
        self.assertEqual((b.device, b.virtual_machine, b.host, b.site), (None, None, 'unknown-host', None))

    def test_a_site_cannot_put_todos_on_another_sites_hosts(self):
        Site.objects.create(name='VCD', slug='vcd00bel')
        for site in ('vcd00bel', 'not-in-netbox'):
            todos.apply_event(ev(1, 'items', {'channel': 'patching', 'items': [
                {'key': 'x', 'title': 'X', 'host': 'pack00bel-nbx01'}]}, site=site))
        self.assertFalse(Todo.objects.exclude(device=None).exists())
        todos.apply_event(ev(2, 'items', {'channel': 'patching', 'items': [
            {'key': 'x', 'title': 'X', 'host': 'pack00bel-nbx01'}]}, site='site-1'))
        self.assertEqual(Todo.objects.get(site_slug='site-1').device, self.nbx)

    def test_reports_cannot_touch_the_plugins_channels(self):
        for channel in ('advisories', 'patchmap', 'runs'):
            with self.assertRaises(ValueError):
                todos.apply_event(ev(1, 'sync', {'channel': channel, 'source': 'patchmap', 'items': []}))

    def test_long_keys_close(self):
        key = 'k' * 250
        todos.apply_event(ev(1, 'items', {'channel': 'c', 'items': [{'key': key, 'title': 'T'}]}))
        self.assertEqual(todos.close('c', 'site-1', [key]), 1)

    def test_sync_closes_what_the_source_no_longer_reports(self):
        items = [{'key': 'x/run', 'title': 'X'}, {'key': 'y/run', 'title': 'Y'}]
        todos.apply_event(ev(1, 'sync', {'channel': 'patching', 'source': 'patch', 'items': items}))
        todos.apply_event(ev(2, 'items', {'channel': 'patching', 'items': [{'key': 'z', 'title': 'Z'}]},
                             writer='other'))
        self.assertEqual(todos.apply_event(ev(3, 'sync', {'channel': 'patching', 'source': 'patch',
                                                          'items': items[:1]})), {'unchanged': 1, 'closed': 1})
        self.assertEqual(open_keys(), ['x/run', 'z'])  # another source's to-do is left alone

    def test_sites_keep_their_own_keys(self):
        item = {'key': 'k', 'title': 'T'}
        todos.apply_event(ev(1, 'items', {'channel': 'c', 'items': [item]}, site='a'))
        todos.apply_event(ev(2, 'items', {'channel': 'c', 'items': [item]}, site='b'))
        self.assertEqual(Todo.objects.count(), 2)

    def test_bad_links_are_dropped(self):
        todos.apply_event(ev(1, 'items', {'channel': 'c', 'items': [
            {'key': 'k', 'title': 'T', 'link': 'javascript:alert(1)', 'priority': 'p9'}]}))
        t = Todo.objects.get()
        self.assertEqual((t.link, t.priority), ('', 'p3'))


class RunsTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        hq = Site.objects.create(name='HQ', slug='pack00bel')
        cls.nbx = create_test_virtualmachine('nbx01')
        cls.nbx.site = hq
        cls.nbx.save()

    def run_ev(self, seq, **body):
        base = {'unit': 'patch-site-pack.service', 'host': 'aut01', 'result': 'exit-code', 'exit_status': '2',
                'finished': '2026-12-21T09:59:00Z', 'log_tail': 'boom', 'kind': 'systemd', 'every': 86400,
                'log_url': 'https://feed.example/v1/logs/abc'}
        return todos.apply_event(ev(seq, 'run', {**base, **body}, site='pack00bel'))

    def test_failure_opens_success_closes(self):
        self.run_ev(1)
        t = Todo.objects.get()
        self.assertEqual((t.key, t.channel, t.priority, t.kind, t.summary, t.log_url),
                         ('patch-site-pack.service', 'runs', 'p2', 'run', 'boom', 'https://feed.example/v1/logs/abc'))
        self.assertEqual(t.title, 'patch-site-pack.service failed (exit-code, exit 2)')
        self.assertEqual(t.action, 'journalctl -u patch-site-pack.service')
        er = ExpectedRun.objects.get()
        self.assertEqual((er.unit, er.every, er.learned, er.last_result, er.site.slug),
                         ('patch-site-pack.service', 1440, True, 'exit-code', 'pack00bel'))
        self.run_ev(2, result='success', exit_status='0', finished='2026-12-22T03:00:00Z')
        self.assertEqual(open_keys(), [])
        er.refresh_from_db()
        self.assertEqual(er.last_result, 'success')
        self.assertIsNotNone(er.last_success)

    def test_an_older_report_does_not_move_last_run_back(self):
        self.run_ev(1, result='success', finished='2026-12-21T09:00:00Z')
        self.run_ev(2, result='exit-code', finished='2026-12-20T09:00:00Z')
        self.assertEqual(ExpectedRun.objects.get().last_result, 'success')

    def test_ansible_one_todo_per_failed_host(self):
        body = {'unit': 'ansible/site.yml', 'kind': 'ansible', 'result': 'failed',
                'hosts': {'nbx01': {'ok': 3, 'failures': 1}, 'lb001': {'ok': 4}, 'gw001': {'unreachable': 1}},
                'failures': [{'host': 'nbx01', 'task': 'Restart netbox', 'msg': 'timeout'},
                             {'host': 'gw001', 'task': 'Gathering Facts', 'msg': 'unreachable: ssh'}]}
        self.run_ev(1, **body)
        self.assertEqual(open_keys(), ['ansible/site.yml/gw001', 'ansible/site.yml/nbx01'])
        nbx = Todo.objects.get(key='ansible/site.yml/nbx01')
        self.assertEqual((nbx.virtual_machine, nbx.summary), (self.nbx, 'Restart netbox: timeout'))
        self.assertIn('unreachable', Todo.objects.get(key='ansible/site.yml/gw001').title)
        # next run: nbx01 fixed, gw001 still down
        body['hosts'] = {'nbx01': {'ok': 4}, 'gw001': {'unreachable': 1}}
        body['failures'] = body['failures'][1:]
        self.run_ev(2, **body)
        self.assertEqual(open_keys(), ['ansible/site.yml/gw001'])
        self.run_ev(3, unit='ansible/site.yml', kind='ansible', result='success', hosts={'gw001': {'ok': 1}})
        self.assertEqual(open_keys(), [])

    def test_a_run_that_fails_without_host_failures_is_one_todo(self):
        self.run_ev(1, unit='ansible/site.yml', kind='ansible', result='failed', hosts={'nbx01': {'ok': 1}})
        self.assertEqual(open_keys(), ['ansible/site.yml'])

    def test_missed_runs(self):
        self.run_ev(1, result='success', every=900, finished='2026-12-21T09:00:00Z', unit='zabbix-status.service')
        self.assertEqual(todos.check_missed(NOW), 1)  # quiet 60 min, grace max(22.5, 15 + 15) = 30 min
        self.assertEqual(open_keys(), ['zabbix-status.service/missed'])
        t = Todo.objects.get()
        self.assertEqual((t.kind, t.host), ('missed', 'aut01'))
        self.run_ev(2, result='success', unit='zabbix-status.service', finished='2026-12-21T10:01:00Z')
        self.assertEqual(open_keys(), [])
        ExpectedRun.objects.update(enabled=False, last_run=NOW - datetime.timedelta(days=3))
        todos.check_missed(NOW)
        self.assertEqual(open_keys(), [])

    def test_missed_counts_new_ones(self):
        self.run_ev(1, result='success', every=900, finished='2026-12-21T08:00:00Z', unit='u.service')
        self.assertEqual(todos.check_missed(NOW), 1)
        self.assertEqual(todos.check_missed(NOW), 0)


class AdvisoryTodoTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        hq = Site.objects.create(name='HQ', slug='pack00bel')
        vcd = Site.objects.create(name='VCD', slug='vcd00bel')
        cls.fw = create_test_device('fw001', site=hq)
        cls.gw = create_test_device('gw0001', site=vcd)
        fortios = Software.objects.create(name='FortiOS', slug='fortios')
        cls.i1 = Installation.objects.create(software=fortios, version='7.4.9', device=cls.fw)
        cls.i2 = Installation.objects.create(software=fortios, version='7.4.9', device=cls.gw)
        cls.a = Advisory.objects.create(identifier='fortinet-psirt:FG-IR-26-280', title='Path confusion in GUI',
                                        document_url='https://fortiguard.fortinet.com/psirt/FG-IR-26-280',
                                        cvss=9.8, cves=['CVE-2026-1'],
                                        products=[{'name': 'FortiOS', 'range': '>=7.4.0|<=7.4.11', 'cves': []}])

    def test_one_todo_per_site_advisory_software_version(self):
        AdvisoryMatch.objects.create(advisory=self.a, installation=self.i1, status='affected', priority='p1',
                                     known_exploited=True, cves=['CVE-2026-1'])
        m2 = AdvisoryMatch.objects.create(advisory=self.a, installation=self.i2, status='check', priority='p2')
        todos.sync_advisories(NOW)
        hq = Todo.objects.get(site_slug='pack00bel')
        self.assertEqual((hq.channel, hq.kind, hq.priority, hq.device, hq.advisory, hq.key),
                         ('advisories', 'advisory', 'p1', self.fw, self.a, 'fortinet-psirt:FG-IR-26-280|FortiOS|7.4.9'))
        self.assertTrue(hq.action.startswith('Known exploited: act within 48 h. Upgrade FortiOS 7.4.9 on fw001'))
        self.assertIn('>=7.4.0|<=7.4.11', hq.action)
        vcd = Todo.objects.get(site_slug='vcd00bel')
        self.assertTrue(vcd.action.startswith('Check whether FortiOS 7.4.9 is affected'))
        # a person reviews the VCD match: not affected → that to-do closes
        m2.status = 'not_affected'
        m2.save()
        todos.sync_advisories(NOW)
        self.assertEqual(sorted(Todo.objects.filter(status='open').values_list('site_slug', flat=True)),
                         ['pack00bel'])
        todos.sync_advisories(NOW + datetime.timedelta(minutes=5))  # re-checking is not a report
        self.assertEqual(Todo.objects.get(site_slug='pack00bel').occurrences, 1)
        AdvisoryMatch.objects.all().delete()
        todos.sync_advisories(NOW)
        self.assertFalse(Todo.objects.filter(status='open').exists())


class FreshnessTest(TestCase):
    def test_stale_data_opens_and_closes(self):
        with override_settings(PLUGINS_CONFIG=cfg(feeds=[{'name': 'Fortinet PSIRT', 'url': 'https://f.example/r'}])):
            wid = settings.PLUGINS_CONFIG['netbox_patchmap']['wid_feed']
            todos.record_freshness({wid: '2026-12-21T08:00:00Z', 'https://f.example/r': '2026-12-15T08:00:00Z',
                                    'https://ubuntu.com/x.json': '2026-12-01T00:00:00Z'}, NOW)
            self.assertEqual(HubState.get('advisory-data')['sources'],
                             {'WID': '2026-12-21T08:00:00Z', 'Fortinet PSIRT': '2026-12-15T08:00:00Z'})
            self.assertTrue(todos.check_freshness(NOW))
            t = Todo.objects.get()
            self.assertEqual((t.key, t.channel, t.title), ('advisory-data/stale', 'patchmap',
                                                           'Advisory data is 6 days old'))
            todos.record_freshness({'https://f.example/r': '2026-12-21T07:00:00Z'}, NOW)
            self.assertFalse(todos.check_freshness(NOW))
            self.assertEqual(open_keys(), [])

    def test_no_import_yet_is_not_stale(self):
        self.assertIsNone(todos.check_freshness(NOW))


class FakeFeedhub:
    """feedhub's /v1/events and /v1/mirror for the Hub client."""

    def __init__(self, events=(), oldest=1, fail=False):
        self.events = list(events)
        self.oldest = oldest
        self.fail = fail
        self.calls = []

    def __call__(self, url, headers, timeout):
        self.calls.append((url, headers))
        if self.fail:
            raise urllib.error.URLError('connection refused')
        if '/v1/events' in url:
            after = int(url.split('after=')[1].split('&')[0])
            limit = int(url.split('limit=')[1])
            out = [e for e in self.events if e['seq'] > after][:limit]
            latest = max((e['seq'] for e in self.events), default=0)
            body = {'events': out, 'last': out[-1]['seq'] if out else after, 'latest': latest,
                    'oldest': self.oldest, 'gap': 0 < after < self.oldest - 1, 'more': len(out) == limit}
            return 200, {}, json.dumps(body).encode()
        if '/v1/mirror/' in url:
            if 'missing' in url:
                raise urllib.error.HTTPError(url, 404, 'Not Found', {}, io.BytesIO(b''))
            return 200, {'x-feedhub-fetched-at': '2026-12-21T09:30:00Z'}, b'{"ok": true}'
        raise AssertionError(url)


class HubTest(TestCase):
    def test_mirror_url_and_fetcher(self):
        fake = FakeFeedhub()
        hub = Hub('https://feed.example/', 'tok', opener=fake)
        self.assertEqual(hub.mirror_url('https://api.github.com/repos/a/b/security-advisories?per_page=100'),
                         'https://feed.example/v1/mirror/api.github.com/repos/a/b/security-advisories?per_page=100')
        fresh = {}
        fetch = hub.fetcher(fresh)
        self.assertEqual(fetch('https://ubuntu.com/security/cves/CVE-1.json',
                               headers={'Accept': 'application/vnd.github+json'}), {'ok': True})
        url, headers = fake.calls[0]
        self.assertEqual((headers['Authorization'], headers['Accept']), ('Bearer tok', 'application/vnd.github+json'))
        self.assertEqual(fresh, {'https://ubuntu.com/security/cves/CVE-1.json': '2026-12-21T09:30:00Z'})
        with self.assertRaises(urllib.error.HTTPError):  # a 404 is an exception, as without feedhub
            fetch('https://ubuntu.com/missing.json')
        with self.assertRaises(ValueError):
            hub.mirror_url('http://plain.example/x')

    def test_import_fetcher_uses_the_mirror_only_when_configured(self):
        with override_settings(PLUGINS_CONFIG=cfg(feedhub_url='https://feed.example', feedhub_token='t')):
            f = import_fetcher({})
            self.assertEqual(f.__qualname__, 'Hub.fetcher.<locals>.fetch')
        with override_settings(PLUGINS_CONFIG=cfg(feedhub_url='https://feed.example', feedhub_mirror=False)):
            self.assertEqual(import_fetcher({}).__qualname__, 'import_fetcher.<locals>.fetch')
        self.assertEqual(import_fetcher({}).__qualname__, 'import_fetcher.<locals>.fetch')


class PullEventsTest(TestCase):
    def events(self, n):
        return [ev(i, 'items', {'channel': 'c', 'items': [{'key': f'k{i}', 'title': f'T{i}'}]}) for i in
                range(1, n + 1)]

    def test_pages_and_cursor(self):
        fake = FakeFeedhub(self.events(1200))
        self.assertEqual(todos.pull_events(Hub('https://f', 't', opener=fake), NOW), 1200)
        self.assertEqual(HubState.get('events')['cursor'], 1200)
        self.assertEqual(len(fake.calls), 3)  # 500 + 500 + 200
        self.assertEqual(todos.pull_events(Hub('https://f', 't', opener=fake), NOW), 0)

    def test_a_bad_event_is_skipped_not_fatal(self):
        events = self.events(3)
        events[1] = ev(2, 'nonsense', {})
        self.assertEqual(todos.pull_events(Hub('https://f', 't', opener=FakeFeedhub(events)), NOW), 2)
        self.assertEqual(HubState.get('events')['cursor'], 3)

    def test_gap_and_reset(self):
        HubState.put('events', {'cursor': 2})
        todos.pull_events(Hub('https://f', 't', opener=FakeFeedhub(self.events(10)[5:], oldest=6)), NOW)
        self.assertEqual(open_keys(channel='patchmap'), ['feedhub/events-lost'])
        HubState.put('events', {'cursor': 500})  # feedhub's database was replaced: numbers start again
        self.assertEqual(todos.pull_events(Hub('https://f', 't', opener=FakeFeedhub(self.events(3))), NOW), 3)

    def test_a_new_feedhub_database_starts_over(self):
        class Db(FakeFeedhub):
            def __init__(self, events, db):
                super().__init__(events)
                self.db = db

            def __call__(self, url, headers, timeout):
                status, h, data = super().__call__(url, headers, timeout)
                body = json.loads(data)
                body['db'] = self.db
                return status, h, json.dumps(body).encode()
        todos.pull_events(Hub('https://f', 't', opener=Db(self.events(5), 'one')), NOW)
        self.assertEqual(HubState.get('events')['cursor'], 5)
        # a new database that already went past the old cursor: still read from the start
        self.assertEqual(todos.pull_events(Hub('https://f', 't', opener=Db(self.events(8), 'two')), NOW), 8)

    def test_unreachable_opens_after_30_minutes(self):
        hub = Hub('https://f', 't', opener=FakeFeedhub(fail=True))
        HubState.put('events', {'cursor': 0, 'last_ok': '2026-12-21T09:50:00Z'})
        todos.pull_events(hub, NOW)
        self.assertEqual(open_keys(), [])
        todos.pull_events(hub, NOW + datetime.timedelta(minutes=30))
        self.assertEqual(open_keys(), ['feedhub/unreachable'])
        todos.pull_events(Hub('https://f', 't', opener=FakeFeedhub()), NOW + datetime.timedelta(minutes=35))
        self.assertEqual(open_keys(), [])

    def test_run_all(self):
        with override_settings(PLUGINS_CONFIG=cfg(feedhub_url='https://f', feedhub_token='t')):
            out = todos.run_all(log_fn=lambda m: None, now=NOW, hub_opener=FakeFeedhub(self.events(2)))
        self.assertEqual(out['events'], 2)
        self.assertEqual(set(out), {'events', 'advisories', 'missed', 'stale_data', 'notifications', 'purged'})
        out = todos.run_all(log_fn=lambda m: None, now=NOW)
        self.assertNotIn('events', out)


class NotifyTest(TestCase):
    def setUp(self):
        self.sent = []

    def poster(self, url, payload):
        self.sent.append((url, payload['attachments'][0]['content']['body'][0]['text'],
                          [f['title'] for f in payload['attachments'][0]['content']['body'][1]['facts']]))

    def make(self, key, priority, channel='runs'):
        return Todo.objects.create(channel=channel, key=key, title=key, priority=priority, host='nbx01')

    def test_immediate_digest_resolved(self):
        rule = {'webhook_url': 'https://hook', 'channels': ['runs'], 'immediate': 'p2', 'digest': 'p3',
                'digest_at': '07:00', 'resolved': True, 'title': 'Runs'}
        self.make('a', 'p1')
        self.make('b', 'p3')
        self.make('c', 'p1', channel='patching')  # not this rule's channel
        with override_settings(PLUGINS_CONFIG=cfg(notifications=[rule]), TIME_ZONE='UTC'):
            early = datetime.datetime(2026, 12, 21, 6, 0, tzinfo=datetime.UTC)
            self.assertEqual(todos.notify(early, self.poster), 1)
            self.assertEqual(self.sent[-1][1:], ('Runs: 1 new', ['P1 nbx01']))
            self.assertEqual(todos.notify(early, self.poster), 0)  # announced once
            late = datetime.datetime(2026, 12, 21, 7, 5, tzinfo=datetime.UTC)
            self.assertEqual(todos.notify(late, self.poster), 1)
            self.assertEqual(self.sent[-1][1], 'Runs: 1 new since the last digest')
            self.assertEqual(todos.notify(late, self.poster), 0)  # one digest a day
            Todo.objects.filter(key='a').update(status='done', closed=late)
            self.assertEqual(todos.notify(late, self.poster), 1)
            self.assertEqual(self.sent[-1][1], 'Runs: 1 resolved')
            self.assertEqual(todos.notify(late, self.poster), 0)

    def test_one_rule_per_channel(self):
        rules = [{'webhook_url': 'https://a', 'channels': ['runs'], 'immediate': 'p3'},
                 {'webhook_url': 'https://b', 'channels': ['runs', 'patching'], 'immediate': 'p3'},
                 {'webhook_url': 'https://c', 'channels': ['patching'], 'immediate': 'p3'}]
        self.make('a', 'p1')
        self.make('b', 'p1', channel='patching')
        with override_settings(PLUGINS_CONFIG=cfg(notifications=rules)):
            self.assertEqual(todos.notify(NOW, self.poster), 2)
        self.assertEqual(sorted(u for u, *_ in self.sent), ['https://a', 'https://c'])

    def test_titles_cannot_make_links(self):
        from netbox_patchmap import teams
        t = self.make('[click](https://evil.example)', 'p1')
        fact = teams.card('x', [t], lambda todo: '')['attachments'][0]['content']['body'][1]['facts'][0]
        self.assertNotIn('](https://evil', fact['value'])

    def test_purge(self):
        t = self.make('old', 'p3')
        Todo.objects.filter(pk=t.pk).update(status='done', closed=timezone.now() - datetime.timedelta(days=400))
        self.make('new', 'p3')
        self.assertEqual(todos.purge(), 1)
        self.assertEqual(list(Todo.objects.values_list('key', flat=True)), ['new'])
