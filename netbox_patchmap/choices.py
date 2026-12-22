from django.utils.translation import gettext_lazy as _

from utilities.choices import ChoiceSet


class SoftwareKindChoices(ChoiceSet):
    APPLICATION = 'application'
    SERVICE = 'service'
    DATABASE = 'database'
    RUNTIME = 'runtime'
    LIBRARY = 'library'
    AGENT = 'agent'
    OS = 'os'
    FIRMWARE = 'firmware'

    CHOICES = (
        (APPLICATION, _('Application'), 'blue'),
        (SERVICE, _('Service'), 'indigo'),
        (DATABASE, _('Database'), 'purple'),
        (RUNTIME, _('Runtime'), 'cyan'),
        (LIBRARY, _('Library'), 'gray'),
        (AGENT, _('Agent'), 'teal'),
        (OS, _('Operating system'), 'orange'),
        (FIRMWARE, _('Firmware'), 'yellow'),
    )


class InstallationStatusChoices(ChoiceSet):
    PLANNED = 'planned'
    ACTIVE = 'active'
    DECOMMISSIONING = 'decommissioning'
    REMOVED = 'removed'

    CHOICES = (
        (PLANNED, _('Planned'), 'cyan'),
        (ACTIVE, _('Active'), 'green'),
        (DECOMMISSIONING, _('Decommissioning'), 'yellow'),
        (REMOVED, _('Removed'), 'red'),
    )


class InstallationSourceChoices(ChoiceSet):
    MANUAL = 'manual'
    ANSIBLE = 'ansible'
    API = 'api'
    PLATFORM = 'platform'

    CHOICES = (
        (MANUAL, _('Manual'), 'gray'),
        (ANSIBLE, _('Ansible'), 'blue'),
        (API, _('API'), 'purple'),
        (PLATFORM, _('Platform'), 'orange'),
    )


class EcosystemChoices(ChoiceSet):
    PYPI = 'pypi'

    CHOICES = (
        (PYPI, _('Python'), 'yellow'),
    )


class AdvisorySourceChoices(ChoiceSet):
    WID = 'wid'
    GITHUB = 'github'
    FEED = 'feed'
    OSV = 'osv'
    MANUAL = 'manual'

    CHOICES = (
        (WID, _('CERT-Bund WID'), 'blue'),
        (GITHUB, _('GitHub'), 'gray'),
        (FEED, _('Feed'), 'orange'),
        (OSV, _('OSV'), 'green'),
        (MANUAL, _('Manual'), 'purple'),
    )


class SeverityChoices(ChoiceSet):
    LOW = 'low'
    MEDIUM = 'medium'
    HIGH = 'high'
    CRITICAL = 'critical'

    CHOICES = (
        (LOW, _('Low'), 'gray'),
        (MEDIUM, _('Medium'), 'yellow'),
        (HIGH, _('High'), 'orange'),
        (CRITICAL, _('Critical'), 'red'),
    )


class MatchStatusChoices(ChoiceSet):
    AFFECTED = 'affected'
    CHECK = 'check'
    DISTRIBUTION = 'distribution'
    FIXED = 'fixed'
    NOT_AFFECTED = 'not_affected'

    OPEN = (AFFECTED, CHECK)

    CHOICES = (
        (AFFECTED, _('Affected'), 'red'),
        (CHECK, _('Check'), 'orange'),
        (DISTRIBUTION, _('Distribution package'), 'blue'),
        (FIXED, _('Fixed'), 'green'),
        (NOT_AFFECTED, _('Not affected'), 'gray'),
    )


class PriorityChoices(ChoiceSet):
    P1 = 'p1'
    P2 = 'p2'
    P3 = 'p3'

    CHOICES = (
        (P1, _('P1 known exploited'), 'red'),
        (P2, _('P2 critical'), 'orange'),
        (P3, _('P3'), 'gray'),
    )


class DistributionChoices(ChoiceSet):
    UBUNTU = 'ubuntu'
    DEBIAN = 'debian'

    CHOICES = (
        (UBUNTU, _('Ubuntu'), 'orange'),
        (DEBIAN, _('Debian'), 'red'),
    )


class TodoStatusChoices(ChoiceSet):
    OPEN = 'open'
    DONE = 'done'

    CHOICES = (
        (OPEN, _('Open'), 'red'),
        (DONE, _('Done'), 'green'),
    )


class TodoPriorityChoices(ChoiceSet):
    P1 = 'p1'
    P2 = 'p2'
    P3 = 'p3'
    P4 = 'p4'

    CHOICES = (
        (P1, _('P1'), 'red'),
        (P2, _('P2'), 'orange'),
        (P3, _('P3'), 'yellow'),
        (P4, _('P4'), 'gray'),
    )


class TodoKindChoices(ChoiceSet):
    ITEM = 'item'
    RUN = 'run'
    MISSED = 'missed'
    ADVISORY = 'advisory'
    SYSTEM = 'system'
    MANUAL = 'manual'

    CHOICES = (
        (ITEM, _('Reported item'), 'blue'),
        (RUN, _('Failed run'), 'red'),
        (MISSED, _('Missed run'), 'orange'),
        (ADVISORY, _('Advisory'), 'purple'),
        (SYSTEM, _('Patch map'), 'gray'),
        (MANUAL, _('Manual'), 'cyan'),
    )
