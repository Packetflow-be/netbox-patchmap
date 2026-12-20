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

    CHOICES = (
        (MANUAL, _('Manual'), 'gray'),
        (ANSIBLE, _('Ansible'), 'blue'),
        (API, _('API'), 'purple'),
    )
