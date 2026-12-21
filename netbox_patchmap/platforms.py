"""Installations from NetBox platforms.

A Software linked to a platform family (``Software.platform``) runs on every device and virtual machine whose
platform is that family or below it. Platforms nest family > release line > exact version (FortiOS > FortiOS 7.4 >
FortiOS 7.4.9): a host on an exact-version platform (a leaf below the family) gets that version, a host on the
family or a line gets no version, so its advisories are *check*.

These installations have source ``platform``. An installation of the same software on the same host from anything
else (the collector, the API, a person) knows better and is left alone; then no platform installation is made.
A platform installation whose host left the family (or whose software lost its platform) becomes *removed*.
"""
import re

from django.db import transaction
from django.utils import timezone

from dcim.models import Device
from virtualization.models import VirtualMachine

from .choices import InstallationSourceChoices, InstallationStatusChoices
from .models import Installation, Software

__all__ = ('platform_version', 'rematch_touched', 'sync', 'sync_host')

PLATFORM = InstallationSourceChoices.PLATFORM
ACTIVE = InstallationStatusChoices.ACTIVE
REMOVED = InstallationStatusChoices.REMOVED


def platform_version(platform, family):
    """'7.4.9' for an exact-version platform (a leaf below the family: 'FortiOS 7.4.9'), else ''."""
    if platform.pk == family.pk or platform.get_children().exists():
        return ''
    name = platform.name.strip()
    if name.lower().startswith(family.name.lower()):
        version = name[len(family.name):].strip()
    else:
        m = re.search(r'(\d+(?:\.\d+)*\S*)\s*$', name)
        version = m.group(1) if m else ''
    return version if re.match(r'^\d', version) else ''


def _hosts(platform_ids, hosts=None):
    """Devices and VMs on these platforms (only `hosts` when given)."""
    if hosts is None:
        return list(Device.objects.filter(platform_id__in=platform_ids)) + list(
            VirtualMachine.objects.filter(platform_id__in=platform_ids))
    return [h for h in hosts if h.platform_id in platform_ids]


def _key(host):
    return ('device', host.pk) if isinstance(host, Device) else ('virtual_machine', host.pk)


@transaction.atomic
def sync(software=None, hosts=None, now=None):
    """Bring platform installations in line with the platforms. `software`: only these; `hosts`: only these
    devices/VMs (a host whose platform just changed). Returns (counts, installations created or changed)."""
    now = now or timezone.now()
    counts = {'created': 0, 'updated': 0, 'removed': 0}
    touched = []
    software = list(software) if software is not None else list(Software.objects.all())
    host_keys = {_key(h) for h in hosts} if hosts is not None else None
    for sw in software:
        seen = set()
        if sw.platform_id:
            family = sw.platform
            platforms = {p.pk: p for p in family.get_descendants(include_self=True)}
            for host in _hosts(platforms, hosts):
                field = _key(host)[0]
                existing = list(Installation.objects.filter(software=sw, instance='', **{field: host}))
                platform_inst = next((i for i in existing if i.source == PLATFORM), None)
                if any(i.source != PLATFORM for i in existing):
                    continue  # the collector or a person records it: they know the exact version
                plat = platforms[host.platform_id]
                version = platform_version(plat, family)
                description = f'From platform {plat.name}'
                if platform_inst is None:
                    inst = Installation(software=sw, version=version, instance='', status=ACTIVE, source=PLATFORM,
                                        last_seen=now, description=description, **{field: host})
                    inst.full_clean()
                    inst.save()
                    counts['created'] += 1
                    touched.append(inst)
                else:
                    changed = (platform_inst.version, platform_inst.status, platform_inst.description) != (
                        version, ACTIVE, description)
                    platform_inst.version, platform_inst.status = version, ACTIVE
                    platform_inst.description, platform_inst.last_seen = description, now
                    platform_inst.save()
                    if changed:
                        counts['updated'] += 1
                        touched.append(platform_inst)
                    inst = platform_inst
                seen.add(inst.pk)
        # Platform installations of this software not (any more) on the family: removed
        stale = Installation.objects.filter(software=sw, source=PLATFORM, status=ACTIVE).exclude(pk__in=seen)
        for inst in stale:
            if host_keys is not None and _key(inst.host) not in host_keys:
                continue  # only the given hosts were looked at
            inst.status = REMOVED
            inst.save()
            counts['removed'] += 1
    return counts, touched


def sync_host(host):
    """After a device or VM changed: its platform installations, and the matches of what changed."""
    _, touched = sync(hosts=[host])
    rematch_touched(touched)
    return touched


def rematch_touched(touched):
    """Judge the advisories again for these installations only (their software only)."""
    if not touched:
        return
    from .importer import rematch
    software = []
    for sw in {i.software for i in touched}:
        if not sw.advisory_match:
            continue
        try:
            software.append((sw, re.compile(sw.advisory_match)))
        except re.error:
            continue
    if software:
        rematch(software=software, installations=touched)
