"""What automation reports about packages in language environments (Python virtual environments): the complete set
of one host in one call. Kept as installations, one per package and environment; the environment is the instance."""
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from .choices import (
    EcosystemChoices,
    InstallationSourceChoices,
    InstallationStatusChoices,
    MatchStatusChoices,
    SoftwareKindChoices,
)
from .models import AdvisoryMatch, Installation, Software
from .osv import fix_for, normalize

__all__ = ('package_groups', 'report')


def report(host, environments):
    """environments: {path: {package name: version}}, everything on this host. Returns counts.

    What is no longer there becomes *removed*. Only real changes go through save(): seeing the same package again
    each night leaves no change record.
    """
    field = 'device' if host._meta.model_name == 'device' else 'virtual_machine'
    now = timezone.now()
    wanted = {}
    for path, packages in environments.items():
        for name, version in packages.items():
            wanted[(normalize(name), path)] = (name, version)
    counts = {'added': 0, 'changed': 0, 'removed': 0, 'same': 0}
    with transaction.atomic():
        names = {n for n, _ in wanted}
        software = {s.slug: s for s in Software.objects.filter(slug__in=[f'pypi-{n}' for n in names])}
        for n in sorted(names):
            if f'pypi-{n}' not in software:
                software[f'pypi-{n}'], _ = Software.objects.get_or_create(slug=f'pypi-{n}', defaults={
                    'name': f'{n} (Python)', 'kind': SoftwareKindChoices.LIBRARY, 'purl': f'pkg:pypi/{n}'})
        have = {(i.software.slug.removeprefix('pypi-'), i.instance): i for i in Installation.objects.filter(
            ecosystem=EcosystemChoices.PYPI, **{field: host}).select_related('software')}
        seen = []
        for key, (_, version) in sorted(wanted.items()):
            inst = have.get(key)
            if inst is None:
                Installation.objects.create(software=software[f'pypi-{key[0]}'], instance=key[1], version=version,
                                            ecosystem=EcosystemChoices.PYPI, source=InstallationSourceChoices.ANSIBLE,
                                            last_seen=now, **{field: host})
                counts['added'] += 1
            elif inst.version != version or inst.status != InstallationStatusChoices.ACTIVE:
                inst.version, inst.status, inst.last_seen = version, InstallationStatusChoices.ACTIVE, now
                inst.save()
                counts['changed'] += 1
            else:
                seen.append(inst.pk)
        counts['same'] = Installation.objects.filter(pk__in=seen).update(last_seen=now)
        for key, inst in have.items():
            if key not in wanted and inst.status != InstallationStatusChoices.REMOVED:
                inst.status = InstallationStatusChoices.REMOVED
                inst.save()
                counts['removed'] += 1
    return counts


def package_groups(queryset, query=''):
    """(open, quiet) for a page. open: [{installation, count, priority, fix, unfixed}], the most urgent first;
    quiet: [(host, environment, [installation])], everything without an open advisory."""
    installations = queryset.filter(status=InstallationStatusChoices.ACTIVE).exclude(ecosystem='').select_related(
        'software', 'device', 'virtual_machine').order_by('software__name')
    for word in query.split():
        installations = installations.filter(
            Q(software__name__icontains=word) | Q(version__icontains=word) | Q(instance__icontains=word)
            | Q(device__name__icontains=word) | Q(virtual_machine__name__icontains=word))
    installations = list(installations)
    matches = {}
    for m in AdvisoryMatch.objects.filter(status__in=MatchStatusChoices.OPEN, installation__in=installations) \
            .select_related('advisory'):
        matches.setdefault(m.installation_id, []).append(m)
    rows, quiet = [], {}
    for i in installations:
        mine = matches.get(i.pk)
        if not mine:
            quiet.setdefault((str(i.host), i.instance), (i.host, i.instance, []))[2].append(i)
            continue
        fix, unfixed = fix_for(i, [m.advisory for m in mine])
        rows.append({'installation': i, 'count': len(mine), 'priority': min(m.priority for m in mine),
                     'fix': fix, 'unfixed': unfixed})
    rows.sort(key=lambda r: (r['priority'], -r['count'], r['installation'].software.name))
    return rows, [quiet[k] for k in sorted(quiet)]
