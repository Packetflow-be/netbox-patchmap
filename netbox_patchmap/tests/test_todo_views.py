import datetime

from django.utils import timezone

from dcim.models import Site
from utilities.testing import APITestCase, APIViewTestCases, ViewTestCases, create_tags, create_test_device

from netbox_patchmap.models import ExpectedRun, Todo


class PluginURLMixin:
    def _get_base_url(self):
        return f'plugins:netbox_patchmap:{self.model._meta.model_name}_{{}}'


class TodoViewTest(
    PluginURLMixin,
    ViewTestCases.GetObjectViewTestCase,
    ViewTestCases.CreateObjectViewTestCase,
    ViewTestCases.EditObjectViewTestCase,
    ViewTestCases.DeleteObjectViewTestCase,
    ViewTestCases.ListObjectsViewTestCase,
    ViewTestCases.BulkEditObjectsViewTestCase,
    ViewTestCases.BulkDeleteObjectsViewTestCase,
):
    model = Todo

    @classmethod
    def setUpTestData(cls):
        site = Site.objects.create(name='HQ', slug='pack00bel')
        dev = create_test_device('nbx01', site=site)
        Todo.objects.bulk_create([
            Todo(channel='runs', key='a.service', site_slug='pack00bel', site=site, title='a.service failed',
                 priority='p2', device=dev, summary='boom', action='journalctl -u a.service',
                 log_url='https://feed.example/v1/logs/x'),
            Todo(channel='patching', key='nbx01/reboot', site_slug='pack00bel', site=site, title='Reboot pending'),
            Todo(channel='advisories', key='X|FortiOS|7.4.9', title='FortiOS 7.4.9: X', priority='p1'),
        ])
        tags = create_tags('Alpha', 'Bravo', 'Charlie')
        cls.form_data = {'title': 'Replace the UPS battery', 'status': 'open', 'priority': 'p3',
                         'channel': 'manual', 'site': site.pk, 'tags': [t.pk for t in tags]}
        cls.bulk_edit_data = {'status': 'done', 'priority': 'p4'}

    def test_manual_todo_gets_a_key_and_kind(self):
        self.add_permissions('netbox_patchmap.add_todo')
        self.client.post(self._get_url('add'), {'title': 'Label the rack', 'status': 'open', 'priority': 'p3',
                                                'channel': 'manual'})
        t = Todo.objects.get(title='Label the rack')
        self.assertTrue(t.key.startswith('label-the-rack-'))
        self.assertEqual((t.kind, t.source), ('manual', 'manual'))

    def test_device_page_shows_open_todos(self):
        self.add_permissions('netbox_patchmap.view_todo', 'dcim.view_device')
        dev = Todo.objects.get(key='a.service').device
        r = self.client.get(dev.get_absolute_url())
        self.assertContains(r, 'Open to-dos')
        self.assertContains(r, 'a.service failed')

    def test_detail_shows_action_and_log(self):
        self.add_permissions('netbox_patchmap.view_todo')
        r = self.client.get(Todo.objects.get(key='a.service').get_absolute_url())
        self.assertContains(r, 'journalctl -u a.service')
        self.assertContains(r, 'Whole log (feedhub)')


class ExpectedRunViewTest(PluginURLMixin, ViewTestCases.PrimaryObjectViewTestCase):
    model = ExpectedRun

    @classmethod
    def setUpTestData(cls):
        site = Site.objects.create(name='HQ', slug='pack00bel')
        ExpectedRun.objects.bulk_create([
            ExpectedRun(site_slug='pack00bel', site=site, unit='patch-site-pack.service', every=1440,
                        last_run=timezone.now() - datetime.timedelta(days=3), last_result='success'),
            ExpectedRun(site_slug='pack00bel', site=site, unit='zabbix-status.service', every=15),
            ExpectedRun(site_slug='vcd00bel', unit='ansible/site.yml', every=1440, learned=True),
        ])
        tags = create_tags('Alpha', 'Bravo', 'Charlie')
        cls.form_data = {'unit': 'advisories-site-pack.service', 'site': site.pk, 'every': 720, 'enabled': True,
                         'tags': [t.pk for t in tags]}
        cls.csv_data = (
            'unit,site,every',
            'a.service,pack00bel,15',
            'b.service,pack00bel,60',
            'c.service,,1440',
        )
        cls.csv_update_data = (
            'id,every',
            *(f'{e.pk},30' for e in ExpectedRun.objects.all()),
        )
        cls.bulk_edit_data = {'every': 120, 'enabled': False}

    def test_site_slug_follows_the_site(self):
        self.assertEqual(ExpectedRun.objects.filter(unit='patch-site-pack.service').first().site_slug, 'pack00bel')

    def test_overdue_filter(self):
        self.add_permissions('netbox_patchmap.view_expectedrun')
        r = self.client.get(self._get_url('list') + '?overdue=true')
        self.assertContains(r, 'patch-site-pack.service')
        self.assertNotContains(r, 'zabbix-status.service')


class TodoAPITest(
    APIViewTestCases.GetObjectViewTestCase,
    APIViewTestCases.ListObjectsViewTestCase,
    APIViewTestCases.CreateObjectViewTestCase,
    APIViewTestCases.UpdateObjectViewTestCase,
    APIViewTestCases.DeleteObjectViewTestCase,
):
    model = Todo
    view_namespace = 'plugins-api:netbox_patchmap'
    brief_fields = ['description', 'display', 'id', 'priority', 'status', 'title', 'url']
    bulk_update_data = {'status': 'done'}

    @classmethod
    def setUpTestData(cls):
        Todo.objects.bulk_create([
            Todo(channel='runs', key='a', title='A'),
            Todo(channel='runs', key='b', title='B'),
            Todo(channel='patching', key='c', title='C'),
        ])
        cls.create_data = [
            {'channel': 'manual', 'key': 'm1', 'title': 'M1', 'priority': 'p2'},
            {'channel': 'manual', 'key': 'm2', 'title': 'M2'},
            {'channel': 'manual', 'key': 'm3', 'title': 'M3', 'status': 'done'},
        ]


class ExpectedRunAPITest(
    APIViewTestCases.GetObjectViewTestCase,
    APIViewTestCases.ListObjectsViewTestCase,
    APIViewTestCases.CreateObjectViewTestCase,
    APIViewTestCases.UpdateObjectViewTestCase,
    APIViewTestCases.DeleteObjectViewTestCase,
):
    model = ExpectedRun
    view_namespace = 'plugins-api:netbox_patchmap'
    brief_fields = ['description', 'display', 'every', 'id', 'site_slug', 'unit', 'url']
    bulk_update_data = {'every': 60}

    @classmethod
    def setUpTestData(cls):
        ExpectedRun.objects.bulk_create([
            ExpectedRun(site_slug='s', unit='a', every=15),
            ExpectedRun(site_slug='s', unit='b', every=15),
            ExpectedRun(site_slug='s', unit='c', every=15),
        ])
        cls.create_data = [
            {'site_slug': 's', 'unit': 'd', 'every': 60},
            {'site_slug': 's', 'unit': 'e', 'every': 1440},
            {'site_slug': 't', 'unit': 'a', 'every': 5},
        ]


class TodoFilterTest(APITestCase):
    def test_open_filter_and_channel(self):
        Todo.objects.create(channel='runs', key='a', title='A')
        Todo.objects.create(channel='runs', key='b', title='B', status='done')
        Todo.objects.create(channel='patching', key='c', title='C')
        from netbox_patchmap.filtersets import TodoFilterSet
        qs = Todo.objects.all()
        self.assertEqual(TodoFilterSet({'open': True}, qs).qs.count(), 2)
        self.assertEqual(TodoFilterSet({'channel': ['runs']}, qs).qs.count(), 2)
        self.assertEqual(TodoFilterSet({'q': 'C'}, qs).qs.count(), 1)
