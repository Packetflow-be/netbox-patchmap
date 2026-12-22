"""Python packages against OSV (osv.dev): the whole PyPI database as one zip, matched here, so no list of what a
site runs leaves it. OSV says exactly which versions are affected; there is nothing to guess.

One problem often has several records (GHSA from GitHub's reviewed database, PYSEC, others) that name each other as
aliases: the GHSA one decides, else PYSEC, else whatever there is.
"""
import io
import json
import re
import zipfile

from django.db import transaction
from django.utils.dateparse import parse_datetime
from packaging.version import InvalidVersion, Version

from netbox.plugins import get_plugin_config

from . import advisories as adv
from .choices import (
    AdvisorySourceChoices,
    EcosystemChoices,
    InstallationStatusChoices,
    MatchStatusChoices,
)
from .models import Advisory, AdvisoryMatch, Installation

__all__ = ('affected', 'fix_for', 'fixed_in', 'import_osv', 'normalize')

SEVERITY = {'LOW': 'low', 'MODERATE': 'medium', 'MEDIUM': 'medium', 'HIGH': 'high', 'CRITICAL': 'critical'}
MAX_RECORD = 20 * 1024 * 1024


def normalize(name):
    """A package's name as PyPI compares it (PEP 503)."""
    return re.sub(r'[-_.]+', '-', name.strip()).lower()


def _version(text):
    try:
        return Version(text)
    except (InvalidVersion, TypeError):
        return None


def _bound(text):
    """The end of a range: some records write what isn't a Python version ('4.1.0-NA'); its numbers count then."""
    m = re.match(r'\d+(?:\.\d+)*', str(text or ''))
    return _version(text) or (_version(m.group(0)) if m else None)


def _events(entry):
    for r in entry.get('ranges') or []:
        if r.get('type') == 'ECOSYSTEM':
            yield r.get('events') or []


def affected(version, entry):
    """Is this version in an OSV `affected` entry? Listed, or inside one of its ranges."""
    if version in (entry.get('versions') or []):
        return True
    ours = _version(version)
    if ours is None:
        return False
    for events in _events(entry):
        inside = False
        for e in events:  # in order: introduced, then fixed or last_affected
            if 'introduced' in e:
                start = _bound(e['introduced'])
                inside = inside or e['introduced'] == '0' or (start is not None and ours >= start)
            elif 'fixed' in e:
                end = _bound(e['fixed'])
                inside = inside and (end is None or ours < end)
            elif 'last_affected' in e:
                end = _bound(e['last_affected'])
                inside = inside and (end is None or ours <= end)
        if inside:
            return True
    return False


def fixed_versions(entry):
    return [e['fixed'] for events in _events(entry) for e in events if _version(e.get('fixed'))]


def fixed_in(version, fixes):
    """The first fixed version above ours, or ''."""
    ours = _version(version)
    later = sorted({v for v in map(_version, fixes) if v and (ours is None or v > ours)})
    return str(later[0]) if later else ''


def fix_for(installation, advisories):
    """(version that fixes these advisories or '', how many have no fixed version yet)."""
    fixes = [fixed_in(installation.version, [v for p in a.products if p.get('software_id') == installation.software_id
                                             for v in p.get('fixed') or []]) for a in advisories]
    known = [f for f in fixes if f]
    return (str(max(map(Version, known))) if known else ''), len(fixes) - len(known)


def _range(entry):
    parts = []
    for events in _events(entry):
        for e in events:
            for k, op in (('introduced', '>='), ('fixed', '<'), ('last_affected', '<=')):
                if k in e and e[k] != '0':
                    parts.append(f'{op}{e[k]}')
    return ', '.join(parts)[:200]


def _rank(record):
    return (not record['id'].startswith('GHSA-'), not record['id'].startswith('PYSEC-'), record['id'])


def _records(data, names):
    """[(record, {package: affected entry list})] of the records that name one of these packages."""
    out = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            if not info.filename.endswith('.json') or info.file_size > MAX_RECORD:
                continue
            record = json.loads(z.read(info))
            if record.get('withdrawn'):
                continue
            mine = {}
            for entry in record.get('affected') or []:
                pkg = entry.get('package') or {}
                name = normalize(pkg.get('name') or '')
                if pkg.get('ecosystem') == 'PyPI' and name in names:
                    mine.setdefault(name, []).append(entry)
            if mine:
                out.append((record, mine))
    return out


def _leading(records):
    """One record per problem and package: aliases of a better one are left out."""
    seen, out = {}, []
    for record, mine in sorted(records, key=lambda rm: _rank(rm[0])):
        ids = {record['id'], *(record.get('aliases') or [])}
        left = {n: e for n, e in mine.items() if not ids & seen.get(n, set())}
        for n in mine:
            seen.setdefault(n, set()).update(ids)
        if left:
            out.append((record, left))
    return out


def _dt(text):
    return parse_datetime(text) if text else None


def import_osv(fetcher, enrich, log):
    """Judge every active Python package; (advisories new or updated, matches written)."""
    url = get_plugin_config('netbox_patchmap', 'osv_pypi')
    packages = {}
    for inst in Installation.objects.filter(ecosystem=EcosystemChoices.PYPI, status=InstallationStatusChoices.ACTIVE) \
            .select_related('software'):
        packages.setdefault(inst.software.purl.removeprefix('pkg:pypi/'), []).append(inst)
    if not url or not packages:
        return [], 0
    records = _leading(_records(fetcher(url, timeout=300, raw=True), packages))
    hits = []  # (record, {package: entries}, [installations])
    for record, mine in records:
        insts = [i for n, entries in mine.items() for i in packages[n] if any(affected(i.version, e) for e in entries)]
        if insts:
            hits.append((record, mine, insts))
    changed, written, current = [], 0, set()
    with transaction.atomic():
        found = []
        known = {a.identifier: a for a in Advisory.objects.filter(identifier__in=[h[0]['id'][:100] for h in hits])}
        for record, mine, insts in hits:
            ident = record['id'][:100]
            ids = [record['id'], *(record.get('aliases') or [])]
            cves = sorted({i for i in ids if i.startswith('CVE-')})
            malware = record['id'].startswith('MAL-')
            severity = 'critical' if malware else SEVERITY.get(
                str((record.get('database_specific') or {}).get('severity') or '').upper(), '')
            software = {normalize(i.software.purl.removeprefix('pkg:pypi/')): i.software for i in insts}
            values = {
                'source': AdvisorySourceChoices.OSV,
                'title': (record.get('summary') or record['id'])[:300],
                'document_url': f"https://osv.dev/vulnerability/{record['id']}",
                'severity': severity,
                'cves': cves,
                'products': [{'name': n, 'software_id': software[n].pk, 'range': _range(e), 'cves': cves,
                              'fixed': fixed_versions(e)} for n, entries in mine.items() if n in software
                             for e in entries],
                'summary': (record.get('details') or '')[:5000],
                'published': _dt(record.get('published')),
                'updated': _dt(record.get('modified')),
            }
            a = known.get(ident)
            if a is None or any(getattr(a, k) != v for k, v in values.items()):
                a, _ = Advisory.objects.update_or_create(identifier=ident, defaults=values)
                changed.append(a)
            found.append((a, insts))
        enrich(changed, fetcher, log)
        have = {(m.advisory_id, m.installation_id): m for m in AdvisoryMatch.objects.filter(
            advisory__source=AdvisorySourceChoices.OSV)}
        for a, insts in found:
            kev = [c for c in a.cves if c in (a.kev or {})]  # the package is exact: no product name to compare
            prio = adv.priority(kev, a.severity, None, a.epss)
            for inst in insts:
                current.add((a.pk, inst.pk))
                fields = {'priority': prio, 'cves': a.cves, 'known_exploited': bool(kev)}
                m = have.get((a.pk, inst.pk))
                if m is None:
                    AdvisoryMatch.objects.create(advisory=a, installation=inst, status=MatchStatusChoices.AFFECTED,
                                                 **fields)
                    written += 1
                    continue
                if not m.reviewed:
                    fields['status'] = MatchStatusChoices.AFFECTED
                if any(getattr(m, k) != v for k, v in fields.items()):
                    for k, v in fields.items():
                        setattr(m, k, v)
                    m.save()
                    written += 1
        for key, m in have.items():  # updated since, or OSV changed its mind
            if key not in current and not m.reviewed and m.status in MatchStatusChoices.OPEN:
                m.status = MatchStatusChoices.FIXED
                m.save()
                written += 1
    log(f'OSV: {sum(map(len, packages.values()))} Python packages, {len(hits)} advisories apply, '
        f'{written} matches written')
    return changed, written
