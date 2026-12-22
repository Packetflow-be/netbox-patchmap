import datetime

from django.contrib.postgres.fields import ArrayField
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from netbox.models import PrimaryModel
from netbox.plugins import get_plugin_config

from .choices import (
    AdvisorySourceChoices,
    DistributionChoices,
    EcosystemChoices,
    InstallationSourceChoices,
    InstallationStatusChoices,
    MatchStatusChoices,
    PriorityChoices,
    SeverityChoices,
    SoftwareKindChoices,
    TodoKindChoices,
    TodoPriorityChoices,
    TodoStatusChoices,
)
from .versions import version_key

__all__ = ('Advisory', 'AdvisoryMatch', 'ExpectedRun', 'HubState', 'Installation', 'Software', 'Todo')


class Software(PrimaryModel):
    """A software product: PostgreSQL, NetBox, FortiOS. Its versions live on the installations."""
    name = models.CharField(verbose_name=_('name'), max_length=100, unique=True, db_collation='natural_sort')
    slug = models.SlugField(verbose_name=_('slug'), max_length=100, unique=True)
    manufacturer = models.ForeignKey(
        to='dcim.Manufacturer',
        on_delete=models.PROTECT,
        related_name='patchmap_software',
        verbose_name=_('vendor'),
        blank=True,
        null=True,
    )
    kind = models.CharField(
        verbose_name=_('kind'), max_length=30, choices=SoftwareKindChoices, default=SoftwareKindChoices.SERVICE,
    )
    purl = models.CharField(
        verbose_name=_('package URL'), max_length=200, blank=True,
        help_text=_('purl, e.g. pkg:deb/ubuntu/postgresql-18 or pkg:github/netbox-community/netbox'),
    )
    cpe = models.CharField(verbose_name=_('CPE'), max_length=200, blank=True, help_text=_('e.g. cpe:/a:zabbix:zabbix'))
    eol_product = models.CharField(
        verbose_name=_('endoflife.date product'), max_length=100, blank=True,
        help_text=_('Product id on endoflife.date, e.g. postgresql'),
    )
    advisory_match = models.CharField(
        verbose_name=_('advisory match'), max_length=200, blank=True,
        help_text=_('Regular expression on product names in security advisories, e.g. (?i)\\bzabbix\\b'),
    )
    homepage = models.URLField(verbose_name=_('homepage'), blank=True)
    platform = models.ForeignKey(
        to='dcim.Platform',
        on_delete=models.SET_NULL,
        related_name='patchmap_software',
        verbose_name=_('platform family'),
        blank=True,
        null=True,
        help_text=_('Devices and VMs on this platform or below it run this software: an installation per host, '
                    'its version from the exact-version platform (e.g. FortiOS > FortiOS 7.4 > FortiOS 7.4.9)'),
    )

    clone_fields = ('manufacturer', 'kind')

    class Meta:
        ordering = ('name',)
        verbose_name = _('software')
        verbose_name_plural = _('software')

    def __str__(self):
        return self.name

    def get_kind_color(self):
        return SoftwareKindChoices.colors.get(self.kind)

    def versions_in_use(self):
        """[(version, count)] of active installations, newest first."""
        counts = {}
        for v in self.installations.filter(status=InstallationStatusChoices.ACTIVE).values_list('version', flat=True):
            counts[v] = counts.get(v, 0) + 1
        return sorted(counts.items(), key=lambda kv: version_key(kv[0]), reverse=True)


class Installation(PrimaryModel):
    """
    One software running on one host (a device, e.g. a Raspberry Pi or a firewall, or a virtual machine), at a
    version, with what it depends on (possibly on another host).
    """
    software = models.ForeignKey(
        to=Software, on_delete=models.PROTECT, related_name='installations', verbose_name=_('software'),
    )
    version = models.CharField(verbose_name=_('version'), max_length=100, blank=True)
    instance = models.CharField(
        verbose_name=_('instance'), max_length=200, blank=True,
        help_text=_('To tell two of the same software apart on one host, e.g. 18/main'),
    )
    device = models.ForeignKey(
        to='dcim.Device', on_delete=models.CASCADE, related_name='patchmap_installations', verbose_name=_('device'),
        blank=True, null=True,
    )
    virtual_machine = models.ForeignKey(
        to='virtualization.VirtualMachine', on_delete=models.CASCADE, related_name='patchmap_installations',
        verbose_name=_('virtual machine'), blank=True, null=True,
    )
    status = models.CharField(
        verbose_name=_('status'), max_length=30, choices=InstallationStatusChoices,
        default=InstallationStatusChoices.ACTIVE,
    )
    depends_on = models.ManyToManyField(
        to='self', symmetrical=False, related_name='required_by', verbose_name=_('depends on'), blank=True,
        help_text=_('Installations this one needs to run, on this host or another'),
    )
    services = models.ManyToManyField(
        to='ipam.Service', related_name='patchmap_installations', verbose_name=_('services'), blank=True,
        help_text=_('Ports it listens on'),
    )
    source = models.CharField(
        verbose_name=_('source'), max_length=30, choices=InstallationSourceChoices,
        default=InstallationSourceChoices.MANUAL,
        help_text=_('Who keeps this record: a person, or automation that reports it'),
    )
    last_seen = models.DateTimeField(
        verbose_name=_('last seen'), blank=True, null=True,
        help_text=_('When automation last found it on the host'),
    )
    package = models.CharField(verbose_name=_('package'), max_length=100, blank=True,
                               help_text=_('The installed package, e.g. openssh-server'))
    package_version = models.CharField(verbose_name=_('package version'), max_length=100, blank=True,
                                       help_text=_('Its full version, e.g. 1:9.6p1-3ubuntu13.14'))
    source_package = models.CharField(verbose_name=_('source package'), max_length=100, blank=True,
                                      help_text=_("The distribution's source package, e.g. openssh"))
    origin = models.CharField(verbose_name=_('origin'), max_length=200, blank=True,
                              help_text=_('Repository host it was installed from, e.g. archive.ubuntu.com'))
    distribution = models.CharField(verbose_name=_('distribution'), max_length=30,
                                    choices=DistributionChoices, blank=True)
    distribution_release = models.CharField(verbose_name=_('distribution release'), max_length=30, blank=True,
                                            help_text=_('Codename, e.g. noble or trixie'))
    ecosystem = models.CharField(
        verbose_name=_('ecosystem'), max_length=30, choices=EcosystemChoices, blank=True,
        help_text=_('Set for a package in a language environment; the instance is then the environment (its path)'),
    )

    clone_fields = ('software', 'version', 'device', 'virtual_machine', 'status', 'source')

    class Meta:
        ordering = ('software', 'device', 'virtual_machine', 'instance')
        verbose_name = _('installation')
        verbose_name_plural = _('installations')
        constraints = (
            models.CheckConstraint(
                condition=Q(device__isnull=False, virtual_machine__isnull=True)
                | Q(device__isnull=True, virtual_machine__isnull=False),
                name='netbox_patchmap_installation_one_host',
                violation_error_message=_('An installation runs on a device or a virtual machine (one of them).'),
            ),
            models.UniqueConstraint(
                fields=('software', 'device', 'instance'), condition=Q(device__isnull=False),
                name='netbox_patchmap_installation_unique_device',
                violation_error_message=_('This software (and instance) is already recorded on this device.'),
            ),
            models.UniqueConstraint(
                fields=('software', 'virtual_machine', 'instance'), condition=Q(virtual_machine__isnull=False),
                name='netbox_patchmap_installation_unique_vm',
                violation_error_message=_('This software (and instance) is already recorded on this virtual machine.'),
            ),
        )

    def __str__(self):
        label = f'{self.software} {self.version}'.strip()
        if self.instance:
            label += f' ({self.instance})'
        return f'{label} on {self.host}' if self.host else label

    @property
    def host(self):
        return self.device or self.virtual_machine

    @property
    def is_stale(self):
        """Reported by automation but not seen for stale_days (the same rule as the stale filter)."""
        if self.source == InstallationSourceChoices.MANUAL:
            return False
        days = get_plugin_config('netbox_patchmap', 'stale_days')
        return self.last_seen is None or self.last_seen < timezone.now() - datetime.timedelta(days=days)

    @property
    def is_distribution_build(self):
        """Built by Ubuntu or Debian: fixes come as backports, so upstream version ranges can't judge it."""
        from .advisories import DISTRO_BUILD, DISTRO_ORIGIN, is_proxmox_kernel
        if self.distribution and DISTRO_ORIGIN.search(self.origin or ''):
            return True
        if is_proxmox_kernel(self):  # Proxmox backports too, whatever repository it came from
            return True
        # A known origin that isn't the distribution's archive (a vendor repository): upstream versions apply.
        # "local" = only dpkg knows the installed version (an outdated package): decide by its version string.
        if self.origin and self.origin != 'local':
            return False
        return bool(DISTRO_BUILD.search(self.package_version or '') or DISTRO_BUILD.search(self.description or '')
                    or DISTRO_BUILD.search(self.version or ''))

    def get_ecosystem_color(self):
        return EcosystemChoices.colors.get(self.ecosystem)

    def get_status_color(self):
        return InstallationStatusChoices.colors.get(self.status)

    def get_source_color(self):
        return InstallationSourceChoices.colors.get(self.source)

    def clean(self):
        super().clean()
        if bool(self.device_id) == bool(self.virtual_machine_id):
            raise ValidationError(_('Give a device or a virtual machine (one of them).'))

    def dependency_cycle(self, depends_on):
        """The installation in `depends_on` that already (indirectly) depends on this one, or None."""
        if not self.pk:
            return None
        for dep in depends_on:
            if dep.pk == self.pk:
                return dep
            seen, todo = set(), [dep]
            while todo:
                cur = todo.pop()
                if cur.pk in seen:
                    continue
                seen.add(cur.pk)
                for nxt in cur.depends_on.all():
                    if nxt.pk == self.pk:
                        return dep
                    todo.append(nxt)
        return None


class Advisory(PrimaryModel):
    """A security advisory (CSAF document, GitHub advisory or one entered by hand)."""
    identifier = models.CharField(verbose_name=_('identifier'), max_length=100, unique=True,
                                  help_text=_('e.g. WID-SEC-W-2026-5183 or GHSA-xxxx-xxxx-xxxx'))
    source = models.CharField(verbose_name=_('source'), max_length=30, choices=AdvisorySourceChoices,
                              default=AdvisorySourceChoices.MANUAL)
    title = models.CharField(verbose_name=_('title'), max_length=300)
    document_url = models.URLField(verbose_name=_('document'), max_length=500, blank=True)
    severity = models.CharField(verbose_name=_('severity'), max_length=30, choices=SeverityChoices, blank=True)
    cvss = models.DecimalField(verbose_name=_('CVSS'), max_digits=3, decimal_places=1, blank=True, null=True)
    epss = models.FloatField(verbose_name=_('EPSS'), blank=True, null=True,
                             help_text=_('Highest exploit probability of its CVEs (FIRST EPSS)'))
    cves = ArrayField(base_field=models.CharField(max_length=30), verbose_name=_('CVEs'), blank=True, default=list)
    kev = models.JSONField(verbose_name=_('known exploited'), blank=True, default=dict,
                           help_text=_('CVEs CISA KEV lists, with the vendor and product it names'))
    products = models.JSONField(verbose_name=_('products'), blank=True, default=list,
                                help_text=_('Affected products: name, version range, CVEs'))
    summary = models.TextField(verbose_name=_('summary'), blank=True)
    published = models.DateTimeField(verbose_name=_('published'), blank=True, null=True)
    updated = models.DateTimeField(verbose_name=_('updated'), blank=True, null=True)

    class Meta:
        ordering = ('-published', 'identifier')
        verbose_name = _('advisory')
        verbose_name_plural = _('advisories')

    def __str__(self):
        return self.identifier

    def get_severity_color(self):
        return SeverityChoices.colors.get(self.severity)

    def get_source_color(self):
        return AdvisorySourceChoices.colors.get(self.source)


class AdvisoryMatch(PrimaryModel):
    """An advisory judged against one installation: is this one affected?"""
    advisory = models.ForeignKey(to=Advisory, on_delete=models.CASCADE, related_name='matches',
                                 verbose_name=_('advisory'))
    installation = models.ForeignKey(to=Installation, on_delete=models.CASCADE, related_name='advisory_matches',
                                     verbose_name=_('installation'))
    status = models.CharField(verbose_name=_('status'), max_length=30, choices=MatchStatusChoices,
                              default=MatchStatusChoices.CHECK)
    priority = models.CharField(verbose_name=_('priority'), max_length=10, choices=PriorityChoices,
                                default=PriorityChoices.P3)
    cves = ArrayField(base_field=models.CharField(max_length=30), verbose_name=_('CVEs'), blank=True, default=list)
    known_exploited = models.BooleanField(verbose_name=_('known exploited'), default=False)
    reviewed = models.BooleanField(
        verbose_name=_('reviewed'), default=False,
        help_text=_('A person set the status: the import keeps it (priority and CVEs still update)'),
    )
    reason = models.TextField(
        verbose_name=_('reason'), blank=True, editable=False,
        help_text=_('Why the import gave this status: what the distribution or kernel.org says per CVE'),
    )

    class Meta:
        ordering = ('priority', '-advisory__published', 'installation')
        verbose_name = _('advisory match')
        verbose_name_plural = _('advisory matches')
        constraints = (
            models.UniqueConstraint(fields=('advisory', 'installation'),
                                    name='netbox_patchmap_advisorymatch_unique'),
        )

    def __str__(self):
        return f'{self.advisory} / {self.installation}'

    def save(self, *args, **kwargs):
        if self.reviewed:
            self.reason = ''  # it explained the import's status, not the one a person set
        super().save(*args, **kwargs)

    @property
    def is_open(self):
        return self.status in MatchStatusChoices.OPEN

    def get_status_color(self):
        return MatchStatusChoices.colors.get(self.status)

    def get_priority_color(self):
        return PriorityChoices.colors.get(self.priority)


class Todo(PrimaryModel):
    """
    Something a person has to do: a failed run, a missed run, a reported problem (reboot pending, unreachable host),
    an open advisory. One per problem (channel + site + key): reports of the same problem update it, the next good
    report closes it.
    """
    channel = models.CharField(verbose_name=_('channel'), max_length=40,
                               help_text=_('What it is about: runs, patching, advisories, …'))
    key = models.CharField(verbose_name=_('key'), max_length=200,
                           help_text=_('The problem, as its source names it (e.g. pack00bel-nbx01/reboot)'))
    site_slug = models.CharField(verbose_name=_('site (as reported)'), max_length=100, blank=True)
    site = models.ForeignKey(to='dcim.Site', on_delete=models.SET_NULL, related_name='patchmap_todos',
                             verbose_name=_('site'), blank=True, null=True)
    kind = models.CharField(verbose_name=_('kind'), max_length=30, choices=TodoKindChoices,
                            default=TodoKindChoices.ITEM)
    source = models.CharField(verbose_name=_('source'), max_length=100, blank=True,
                              help_text=_('Who reported it (feedhub token or sync source)'))
    title = models.CharField(verbose_name=_('title'), max_length=300)
    summary = models.TextField(verbose_name=_('summary'), blank=True)
    priority = models.CharField(verbose_name=_('priority'), max_length=10, choices=TodoPriorityChoices,
                                default=TodoPriorityChoices.P3)
    status = models.CharField(verbose_name=_('status'), max_length=10, choices=TodoStatusChoices,
                              default=TodoStatusChoices.OPEN)
    host = models.CharField(verbose_name=_('host (as reported)'), max_length=100, blank=True)
    device = models.ForeignKey(to='dcim.Device', on_delete=models.SET_NULL, related_name='patchmap_todos',
                               verbose_name=_('device'), blank=True, null=True)
    virtual_machine = models.ForeignKey(to='virtualization.VirtualMachine', on_delete=models.SET_NULL,
                                        related_name='patchmap_todos', verbose_name=_('virtual machine'),
                                        blank=True, null=True)
    advisory = models.ForeignKey(to=Advisory, on_delete=models.SET_NULL, related_name='todos',
                                 verbose_name=_('advisory'), blank=True, null=True)
    link = models.URLField(verbose_name=_('link'), max_length=1000, blank=True)
    action = models.TextField(verbose_name=_('to do'), blank=True, help_text=_('What to do, e.g. a command'))
    log_url = models.URLField(verbose_name=_('log'), max_length=500, blank=True,
                              help_text=_('The whole output, kept by feedhub'))
    first_seen = models.DateTimeField(verbose_name=_('first seen'), default=timezone.now)
    last_seen = models.DateTimeField(verbose_name=_('last seen'), default=timezone.now)
    closed = models.DateTimeField(verbose_name=_('closed'), blank=True, null=True)
    occurrences = models.PositiveIntegerField(verbose_name=_('reports'), default=1)
    announced = models.DateTimeField(verbose_name=_('announced'), blank=True, null=True,
                                     help_text=_('When a notification said it opened'))
    announced_closed = models.DateTimeField(verbose_name=_('announced closed'), blank=True, null=True)

    clone_fields = ('channel', 'site', 'priority')

    class Meta:
        ordering = ('status', 'priority', '-last_seen')
        verbose_name = _('to-do')
        verbose_name_plural = _('to-dos')
        constraints = (
            models.UniqueConstraint(fields=('channel', 'site_slug', 'key'), name='netbox_patchmap_todo_unique',
                                    violation_error_message=_('This channel already has this key for the site.')),
        )
        indexes = (models.Index(fields=('status', 'priority'), name='netbox_patchmap_todo_open'),)

    def __str__(self):
        return self.title

    def save(self, *args, **kwargs):
        # Closed when done (by a person or a source), not closed when open
        if self.status == TodoStatusChoices.DONE and self.closed is None:
            self.closed = timezone.now()
        elif self.status == TodoStatusChoices.OPEN:
            self.closed = None
        super().save(*args, **kwargs)

    @property
    def target(self):
        return self.device or self.virtual_machine

    @property
    def is_open(self):
        return self.status == TodoStatusChoices.OPEN

    def get_status_color(self):
        return TodoStatusChoices.colors.get(self.status)

    def get_priority_color(self):
        return TodoPriorityChoices.colors.get(self.priority)

    def get_kind_color(self):
        return TodoKindChoices.colors.get(self.kind)


class ExpectedRun(PrimaryModel):
    """A unit (timer, cron job, playbook) that reports every so often: a to-do opens when it goes quiet."""
    site_slug = models.CharField(verbose_name=_('site (as reported)'), max_length=100, blank=True)
    site = models.ForeignKey(to='dcim.Site', on_delete=models.SET_NULL, related_name='patchmap_expected_runs',
                             verbose_name=_('site'), blank=True, null=True)
    unit = models.CharField(verbose_name=_('unit'), max_length=200,
                            help_text=_('As it reports itself, e.g. patch-site-pack.service or ansible/site.yml'))
    every = models.PositiveIntegerField(verbose_name=_('every (minutes)'),
                                        help_text=_('Missed after 1.5 times this (at least 15 minutes more)'))
    enabled = models.BooleanField(verbose_name=_('enabled'), default=True)
    learned = models.BooleanField(verbose_name=_('learned'), default=False,
                                  help_text=_('Created because a run said how often it runs'))
    host = models.CharField(verbose_name=_('host'), max_length=100, blank=True)
    last_run = models.DateTimeField(verbose_name=_('last run'), blank=True, null=True)
    last_result = models.CharField(verbose_name=_('last result'), max_length=40, blank=True)
    last_success = models.DateTimeField(verbose_name=_('last success'), blank=True, null=True)

    class Meta:
        ordering = ('site_slug', 'unit')
        verbose_name = _('expected run')
        verbose_name_plural = _('expected runs')
        constraints = (
            models.UniqueConstraint(fields=('site_slug', 'unit'), name='netbox_patchmap_expectedrun_unique',
                                    violation_error_message=_('This unit is already expected at this site.')),
        )

    def __str__(self):
        return f'{self.unit} ({self.site_slug})' if self.site_slug else self.unit

    @property
    def grace(self):
        """Seconds without a report before it counts as missed."""
        return max(self.every * 60 * 1.5, self.every * 60 + 900)

    @property
    def is_overdue(self):
        return bool(self.enabled and self.last_run
                    and (timezone.now() - self.last_run).total_seconds() > self.grace)

    def get_result_color(self):
        if not self.last_result:
            return 'gray'
        return 'green' if self.last_result == 'success' else 'red'


class HubState(models.Model):
    """Small state of the to-do job: the events cursor, when advisory data was read, the digest day."""
    name = models.CharField(max_length=100, unique=True)
    value = models.JSONField(default=dict, blank=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _('hub state')

    def __str__(self):
        return self.name

    @classmethod
    def get(cls, name):
        obj = cls.objects.filter(name=name).first()
        return dict(obj.value) if obj else {}

    @classmethod
    def put(cls, name, value):
        cls.objects.update_or_create(name=name, defaults={'value': value})
