"""Import advisories for the software in use and judge them against its installations."""
import datetime
import hashlib
import re

from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from netbox.plugins import get_plugin_config

from . import advisories as adv
from .choices import AdvisorySourceChoices, InstallationStatusChoices
from .models import Advisory, AdvisoryMatch, Software

__all__ = ('rematch', 'run')

EPSS = 'https://api.first.org/data/v1/epss?cve='


def _setting(name):
    return get_plugin_config('netbox_patchmap', name)


def _software_in_use():
    """[(software, compiled advisory_match)] for software with an active installation and a regex."""
    out = []
    for sw in Software.objects.exclude(advisory_match='').filter(
            installations__status=InstallationStatusChoices.ACTIVE).distinct():
        try:
            out.append((sw, re.compile(sw.advisory_match)))
        except re.error:
            continue
    return out


def _dt(value):
    return parse_datetime(value) if value else None


def _since(days):
    last = Advisory.objects.filter(source=AdvisorySourceChoices.WID).order_by('-updated').first()
    if last and last.updated:
        return last.updated - datetime.timedelta(days=1), False
    return timezone.now() - datetime.timedelta(days=days), True


def _new_in_use(software, days):
    """Software whose first active installation is younger than `days`: it missed the earlier imports, so it gets
    the first import's look-back (a platform just linked, a device just added, a new catalog entry)."""
    cutoff = timezone.now() - datetime.timedelta(days=days)
    out = []
    for sw, rx in software:
        first = sw.installations.filter(status=InstallationStatusChoices.ACTIVE).order_by('created') \
            .values_list('created', flat=True).first()
        if first and first >= cutoff:
            out.append((sw, rx))
    return out


def import_wid(software, fetcher, log, days):
    """Advisories from the WID feed that name software in use; returns the ones created or updated."""
    since, first = _since(days)
    back = timezone.now() - datetime.timedelta(days=days)
    new = [] if first else _new_in_use(software, days)
    changed = []
    for entry in adv.feed_entries(fetcher(_setting('wid_feed'), timeout=300, raw=True)):
        when = _dt(entry.get('published') if first else entry.get('updated'))
        published = _dt(entry.get('published'))
        if when is not None and when >= since:
            pool = software
        elif new and published is not None and published >= back:
            pool = new  # older than this window, but new to software that just came into use
        else:
            continue
        names = adv.entry_product_names(entry)
        if not any(rx.search(n) for _, rx in pool for n in names):
            continue
        existing = Advisory.objects.filter(identifier=entry['id']).first()
        if existing and existing.updated and existing.updated >= (_dt(entry.get('updated')) or existing.updated):
            continue
        doc = fetcher(entry['content']['src'])
        facts = adv.csaf_facts(doc, _setting('english_advisories'))
        products = adv.csaf_products(doc)
        obj, _ = Advisory.objects.update_or_create(identifier=entry['id'], defaults={
            'source': AdvisorySourceChoices.WID,
            'title': facts['title'][:300],
            'document_url': entry['content']['src'],
            'severity': facts['severity'],
            'cvss': facts['cvss'],
            'cves': sorted({c for p in products for c in p['cves']}),
            'products': [{k: p[k] for k in ('name', 'range', 'cves')} for p in products],
            'summary': facts['summary'],
            'published': _dt(facts['published']) or _dt(entry.get('published')),
            'updated': _dt(facts['updated']) or _dt(entry.get('updated')),
        })
        changed.append(obj)
    extra = f'; back to {back:%Y-%m-%d} for {", ".join(sw.name for sw, _ in new)}' if new else ''
    log(f'WID: {len(changed)} advisories new or updated since {since:%Y-%m-%d}{extra}')
    return changed


def import_github(software, fetcher, log):
    changed = []
    for sw, _ in software:
        repo = adv.github_repo(sw.purl)
        if not repo:
            continue
        for a in fetcher(f'https://api.github.com/repos/{repo}/security-advisories?per_page=100',
                         headers={'Accept': 'application/vnd.github+json'}):
            updated = _dt(a.get('updated_at'))
            existing = Advisory.objects.filter(identifier=a['ghsa_id']).first()
            if existing and existing.updated and updated and existing.updated >= updated:
                continue
            cves = [a['cve_id']] if a.get('cve_id') else []
            ranges = [r.strip() for v in a.get('vulnerabilities', [])
                      for r in (v.get('vulnerable_version_range') or '').split(',') if r.strip()]
            obj, _ = Advisory.objects.update_or_create(identifier=a['ghsa_id'], defaults={
                'source': AdvisorySourceChoices.GITHUB,
                'title': (a.get('summary') or a['ghsa_id'])[:300],
                'document_url': a.get('html_url', ''),
                'severity': (a.get('severity') or '').lower() if (a.get('severity') or '').lower() in
                ('low', 'medium', 'high', 'critical') else '',
                'cvss': (a.get('cvss') or {}).get('score'),
                'cves': cves,
                'products': [{'name': sw.name, 'software_id': sw.pk, 'range': r, 'cves': cves} for r in ranges]
                or [{'name': sw.name, 'software_id': sw.pk, 'range': '', 'cves': cves}],
                'summary': (a.get('description') or '')[:5000],
                'published': _dt(a.get('published_at')),
                'updated': updated,
            })
            changed.append(obj)
    log(f'GitHub: {len(changed)} advisories new or updated')
    return changed


def _feed_slug(name):
    return re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')[:30] or 'feed'


def import_feeds(software, fetcher, log, days):
    """Vendor bulletins from the RSS/Atom feeds in the settings that name software in use."""
    changed = []
    recent = timezone.now() - datetime.timedelta(days=7)
    since = timezone.now() - datetime.timedelta(days=days)
    for feed in _setting('feeds') or []:
        name, slug = feed['name'], _feed_slug(feed['name'])
        only = set(feed.get('software') or [])
        mine = [(sw, rx, adv.name_pattern(sw.name)) for sw, rx in software if not only or sw.slug in only]
        try:
            items = adv.rss_items(fetcher(feed['url'], timeout=60, raw=True))
        except Exception as e:  # one broken feed never stops the others
            log(f'{name}: not read ({type(e).__name__}: {e})')
            continue
        n = 0
        for item in items:
            when = item['updated'] or item['published']
            if when is not None and when < since:
                continue
            text = f"{item['title']} {item['text']}"
            hits = [sw for sw, rx, nm in mine if rx.search(text) or nm.search(text)]
            if not hits and not item['csaf']:
                continue
            ident = f"{slug}:{adv.advisory_id(item) or hashlib.sha1(item['id'].encode()).hexdigest()[:12]}"[:100]
            existing = Advisory.objects.filter(identifier=ident).first()
            if existing and when is not None and when < recent and when <= existing.last_updated:
                continue  # read before and older than a week: CSAF revisions of old bulletins are rare
            facts = adv.text_facts(text)
            doc = None
            if item['csaf']:
                try:
                    doc = fetcher(item['csaf'])
                except Exception as e:
                    log(f'{name}: CSAF {item["csaf"]} not read ({type(e).__name__})')
            if doc:
                products = adv.csaf_products(doc)
                ids = {}
                for p in products:
                    for sw, rx, nm in mine:
                        if rx.search(p['name']) or nm.search(p['name']):
                            ids[p['name']] = sw.pk
                            break
                if not ids:
                    continue  # the CSAF document says exactly what it covers: none of ours
                products = [{**{k: p[k] for k in ('name', 'range', 'cves')}, 'software_id': ids[p['name']]}
                            for p in products if p['name'] in ids]
                csaf = adv.csaf_facts(doc, _setting('english_advisories'))
                severity, cvss = csaf['severity'] or facts['severity'], csaf['cvss'] or facts['cvss']
                title = csaf['title'] or item['title']
                summary = csaf['summary'] or item['text']
                tracking = (doc.get('document', {}).get('tracking') or {}).get('id')
                if tracking:
                    ident = f'{slug}:{tracking}'[:100]
                published, updated = _dt(csaf['published']) or item['published'], _dt(csaf['updated']) or when
                cves = sorted({c for p in products for c in p['cves']}) or facts['cves']
            else:
                if not hits:
                    continue
                cves = facts['cves']
                products = [{'name': sw.name, 'software_id': sw.pk, 'range': '', 'cves': cves} for sw in hits]
                severity, cvss, title, summary = facts['severity'], facts['cvss'], item['title'], item['text']
                published, updated = item['published'], when
            obj, _ = Advisory.objects.update_or_create(identifier=ident, defaults={
                'source': AdvisorySourceChoices.FEED,
                'title': (title or ident)[:300],
                'document_url': (item['link'] or item['csaf'])[:500],
                'severity': severity if severity in ('low', 'medium', 'high', 'critical') else '',
                'cvss': cvss,
                'cves': cves,
                'products': products,
                'summary': f'{name}: {summary}'[:5000],
                'published': published,
                'updated': updated,
            })
            changed.append(obj)
            n += 1
        log(f'{name}: {n} advisories new or updated')
    return changed


def enrich(advisories, fetcher, log):
    """KEV entries and EPSS for the CVEs of these advisories."""
    cves = sorted({c for a in advisories for c in a.cves})
    if not cves:
        return
    kev = {v['cveID']: f"{v['vendorProject']} {v['product']}" for v in fetcher(_setting('kev_feed'))['vulnerabilities']}
    epss = {}
    for n in range(0, len(cves), 100):
        for row in fetcher(EPSS + ','.join(cves[n:n + 100])).get('data', []):
            epss[row['cve']] = float(row['epss'])
    for a in advisories:
        a.kev = {c: kev[c] for c in a.cves if c in kev}
        a.epss = max((epss.get(c, 0) for c in a.cves), default=None) or None
        a.save(update_fields=['kev', 'epss'])
    log(f'KEV/EPSS: {len(cves)} CVEs looked up')


def rematch(advisories=None, software=None, fetcher=adv.fetch, installations=None):
    """Judge advisories against the active installations of the software they name. Returns matches written.

    A distribution build (Ubuntu, Debian package) is not judged on upstream version ranges: its fixes come as
    backports with nightly patching, so it gets status `distribution`; a P1 (known exploited) one asks the
    distribution whether this exact version is affected (a Proxmox kernel: kernel.org's CVE record).
    """
    software = software if software is not None else _software_in_use()
    verdicts = {}
    advisories = advisories if advisories is not None \
        else Advisory.objects.exclude(source=AdvisorySourceChoices.OSV)  # osv.py judges its own
    written = 0
    for a in advisories:
        for sw, rx in software:
            mine = [p for p in a.products if p.get('software_id') == sw.pk or rx.search(p.get('name', ''))]
            if not mine:
                continue
            ranges = [p['range'] for p in mine if p.get('range')]
            cves = sorted({c for p in mine for c in p.get('cves', [])})
            kev = adv.kev_hits(cves, a.kev or {}, sw.advisory_match)
            prio = adv.priority(kev, a.severity, float(a.cvss) if a.cvss is not None else None, a.epss)
            active = sw.installations.filter(status=InstallationStatusChoices.ACTIVE)
            if installations is not None:
                active = active.filter(pk__in=[i.pk for i in installations])
            for inst in active:
                reason = ''
                if not inst.is_distribution_build:
                    status = adv.judge(inst.version, ranges)
                elif prio == 'p1':
                    status, reason = adv.distro_answer(inst, kev, fetcher, verdicts)
                else:
                    status = 'distribution'
                match = AdvisoryMatch.objects.filter(advisory=a, installation=inst).first()
                if match is None:
                    AdvisoryMatch.objects.create(advisory=a, installation=inst, status=status, priority=prio,
                                                 cves=cves, known_exploited=bool(kev), reason=reason)
                    written += 1
                    continue
                fields = {'priority': prio, 'cves': cves, 'known_exploited': bool(kev)}
                if not match.reviewed:
                    fields.update(status=status, reason=reason)
                if any(getattr(match, k) != v for k, v in fields.items()):
                    for k, v in fields.items():
                        setattr(match, k, v)
                    match.save()
                    written += 1
    return written


def run(fetcher=adv.fetch, log=print, days=None):
    """The whole import: platform installations, feeds, enrichment, matching. Returns a summary dict."""
    from .platforms import sync
    counts, _ = sync()
    if any(counts.values()):
        log(f'Platforms: {counts}')
    software = _software_in_use()
    changed, written = [], 0
    if software:
        changed, written = _import_named(software, fetcher, log, days)
    else:
        log('No software in use with an advisory match')
    try:
        from .osv import import_osv
        more, matches = import_osv(fetcher, enrich, log)
        changed, written = changed + more, written + matches
    except Exception as e:  # what was judged before stays as it is; its age opens a to-do
        log(f'OSV: not read ({type(e).__name__}: {e})')
    return {'advisories': len(changed), 'matches': written}


def _import_named(software, fetcher, log, days):
    """Advisories that name products (WID, GitHub, vendor feeds), judged on version ranges."""
    days = days or _setting('advisories_days')
    with transaction.atomic():
        changed = import_wid(software, fetcher, log, days)
        if _setting('github_advisories'):
            changed += import_github(software, fetcher, log)
        changed += import_feeds(software, fetcher, log, days)
        enrich(changed, fetcher, log)
    # Every advisory again: versions change every night (make patch) and installations come and go.
    written = rematch(software=software, fetcher=fetcher)
    log(f'{written} matches written')
    return changed, written
