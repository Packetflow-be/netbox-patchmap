from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.test import TestCase

from utilities.testing import create_test_device, create_test_virtualmachine

from netbox_patchmap.models import Installation, Software
from netbox_patchmap.stack import dependency_rows, host_rows
from netbox_patchmap.versions import version_key


class VersionKeyTest(TestCase):
    def test_numeric_order(self):
        versions = ['4.7.10', '4.7.9', '4.10.0', '4.7.9-1ubuntu1', '2:8.0.0-1+ubuntu24.04', '']
        self.assertEqual(sorted(versions, key=version_key),
                         ['', '4.7.9', '4.7.9-1ubuntu1', '4.7.10', '4.10.0', '2:8.0.0-1+ubuntu24.04'])

    def test_epoch_and_revision_ignored(self):
        self.assertEqual(version_key('2:8.0.0-1+ubuntu24.04'), version_key('8.0.0'))


class InstallationTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.vm = create_test_virtualmachine('nbx01')
        cls.vm2 = create_test_virtualmachine('db01')
        cls.pi = create_test_device('gw0001')
        cls.netbox = Software.objects.create(name='NetBox', slug='netbox', kind='application')
        cls.pg = Software.objects.create(name='PostgreSQL', slug='postgresql', kind='database')
        cls.py = Software.objects.create(name='Python', slug='python', kind='runtime')

    def test_one_host(self):
        inst = Installation(software=self.pg, version='18.7')
        with self.assertRaises(ValidationError):
            inst.full_clean()
        both = Installation(software=self.pg, version='18.7', device=self.pi, virtual_machine=self.vm)
        with self.assertRaises(ValidationError):
            both.full_clean()
        with self.assertRaises(IntegrityError), transaction.atomic():
            Installation.objects.create(software=self.pg)

    def test_unique_per_host_and_instance(self):
        Installation.objects.create(software=self.pg, version='18.7', virtual_machine=self.vm)
        Installation.objects.create(software=self.pg, version='16.16', virtual_machine=self.vm, instance='16/main')
        with self.assertRaises(IntegrityError), transaction.atomic():
            Installation.objects.create(software=self.pg, version='18.8', virtual_machine=self.vm)
        # The same software on another host is fine
        Installation.objects.create(software=self.pg, version='18.7', device=self.pi)

    def test_str_and_host(self):
        inst = Installation.objects.create(software=self.pg, version='18.7', device=self.pi, instance='main')
        self.assertEqual(inst.host, self.pi)
        self.assertEqual(str(inst), 'PostgreSQL 18.7 (main) on gw0001')

    def test_dependency_cycle(self):
        nb = Installation.objects.create(software=self.netbox, version='4.7.7', virtual_machine=self.vm)
        pg = Installation.objects.create(software=self.pg, version='18.7', virtual_machine=self.vm)
        py = Installation.objects.create(software=self.py, version='3.14.4', virtual_machine=self.vm)
        nb.depends_on.set([pg, py])
        self.assertEqual(pg.dependency_cycle([nb]), nb)  # pg -> nb -> pg
        self.assertEqual(nb.dependency_cycle([nb]), nb)  # itself
        self.assertIsNone(py.dependency_cycle([pg]))

    def test_is_stale(self):
        import datetime

        from django.utils import timezone
        manual = Installation.objects.create(software=self.pg, version='18.7', device=self.pi)
        fresh = Installation.objects.create(software=self.pg, version='18.7', virtual_machine=self.vm,
                                            source='ansible', last_seen=timezone.now())
        old = Installation.objects.create(software=self.pg, version='18.7', virtual_machine=self.vm2,
                                          source='ansible', last_seen=timezone.now() - datetime.timedelta(days=3))
        self.assertEqual([manual.is_stale, fresh.is_stale, old.is_stale], [False, False, True])

    def test_versions_in_use(self):
        for i, version in enumerate(['18.7', '18.7', '16.16']):
            Installation.objects.create(software=self.pg, version=version, instance=str(i), virtual_machine=self.vm)
        Installation.objects.create(software=self.pg, version='15.1', virtual_machine=self.vm2, status='removed')
        self.assertEqual(self.pg.versions_in_use(), [('18.7', 2), ('16.16', 1)])


class StackTreeTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.vm = create_test_virtualmachine('nbx01')
        cls.db = create_test_virtualmachine('db01')
        netbox = Software.objects.create(name='NetBox', slug='netbox')
        pg = Software.objects.create(name='PostgreSQL', slug='postgresql')
        py = Software.objects.create(name='Python', slug='python')
        redis = Software.objects.create(name='Redis', slug='redis')
        cls.nb = Installation.objects.create(software=netbox, version='4.7.7', virtual_machine=cls.vm)
        cls.py = Installation.objects.create(software=py, version='3.14.4', virtual_machine=cls.vm)
        cls.redis = Installation.objects.create(software=redis, version='8.0.5', virtual_machine=cls.vm)
        cls.pg = Installation.objects.create(software=pg, version='18.7', virtual_machine=cls.db)
        cls.nb.depends_on.set([cls.py, cls.redis, cls.pg])

    def test_host_rows(self):
        rows = [(r['installation'].software.name, r['depth'], r['remote']) for r in host_rows(self.vm)]
        # NetBox is the only root on nbx01; Python and Redis are needed by it; PostgreSQL runs elsewhere
        self.assertEqual(rows, [('NetBox', 0, False), ('PostgreSQL', 1, True), ('Python', 1, False),
                                ('Redis', 1, False)])

    def test_required_by(self):
        rows = dependency_rows(self.pg, 'required_by')
        self.assertEqual([(r['installation'], r['remote']) for r in rows], [(self.nb, True)])

    def test_cycle_is_marked_not_followed(self):
        self.py.depends_on.add(self.nb)  # bypasses the form check on purpose
        rows = dependency_rows(self.nb)
        self.assertTrue(any(r['cycle'] for r in rows))
        self.assertLess(len(rows), 20)
