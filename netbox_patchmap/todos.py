"""To-dos: what a person has to do, kept in NetBox next to the devices and VMs it is about.

Where they come from:
- **feedhub events** (pulled every few minutes): ``items`` (open, update, close one problem), ``sync`` (the complete
  open set of a source: the rest of its to-dos close), ``run`` (a failed run opens ``<unit>``, an Ansible run
  ``<unit>/<host>`` per failed host; the next good run closes them).
- **expected runs**: a unit that said how often it runs (``every``) and went quiet opens ``<unit>/missed``.
- **advisories**: open matches, one to-do per site, advisory, software and version (channel ``advisories``).
- **the plugin itself** (channel ``patchmap``): advisory data too old, feedhub unreachable, events lost.

One to-do per problem (channel + site + key): a problem reported every 15 minutes is one to-do, updated; it closes
when its source says so. A ``done`` for a key that never opened is skipped, and a closed to-do stays as it closed.
"""
import datetime
import logging

from django.db import transaction
from django.db.models import F, Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from dcim.models import Device, Site
from netbox.plugins import get_plugin_config
from virtualization.models import VirtualMachine

from . import teams
from .choices import InstallationStatusChoices, MatchStatusChoices, TodoKindChoices, TodoStatusChoices
from .models import AdvisoryMatch, ExpectedRun, HubState, Todo
from .osv import fix_for

__all__ = ('apply_event', 'check_freshness', 'check_missed', 'notify', 'pull_events', 'record_freshness',
           'run_all', 'sync_advisories')

log = logging.getLogger('netbox_patchmap')
CONTENT = ('title', 'summary', 'priority', 'host', 'link', 'action', 'log_url')
LIMITS = {'title': 300, 'summary': 20000, 'host': 100, 'link': 1000, 'action': 2000, 'log_url': 500}
RANK = {'p1': 0, 'p2': 1, 'p3': 2, 'p4': 3}
OWN = 'patchmap'  # channel and source of the plugin's own to-dos


def _setting(name):
    return get_plugin_config('netbox_patchmap', name)


def _iso(dt):
    return dt.astimezone(datetime.UTC).strftime('%Y-%m-%dT%H:%M:%SZ')


def _dt(text, default=None):
    if not text:
        return default
    d = parse_datetime(str(text))
    if d is None:
        return default
    return d if d.tzinfo else d.replace(tzinfo=datetime.UTC)


def _site(slug):
    return Site.objects.filter(slug=slug).first() if slug else None


def resolve_host(name, site=None):
    """(device, virtual machine) by name as a host reports it: exact, then without the domain; within the site when
    the report names one (a site's writer can't put to-dos on another site's hosts), else anywhere when unique."""
    if not name:
        return None, None
    names = [name] + ([name.split('.')[0]] if '.' in name else [])
    for n in names:
        for model in (Device, VirtualMachine):
            qs = model.objects.filter(name__iexact=n)
            if site is not None:
                # a VM is in a site by its own site or its cluster's
                qs = qs.filter(Q(site=site) | Q(site__isnull=True, cluster___site=site)) \
                    if model is VirtualMachine else qs.filter(site=site)
            if qs.count() == 1:
                return (qs.first(), None) if model is Device else (None, qs.first())
    return None, None


def _values(item):
    v = {k: str(item.get(k) or '')[:LIMITS.get(k, 10)] for k in CONTENT}
    v['priority'] = v['priority'] if v['priority'] in RANK else 'p3'
    if v['link'] and not v['link'].startswith(('https://', 'http://')):
        v['link'] = ''
    if v['log_url'] and not v['log_url'].startswith(('https://', 'http://')):
        v['log_url'] = ''
    return v


def _target(item, values, site, site_slug=''):
    if 'device' in item or 'virtual_machine' in item:
        return item.get('device'), item.get('virtual_machine')
    if site_slug and site is None:
        return None, None  # a site NetBox doesn't know: no host of another site
    return resolve_host(values['host'], site)


def upsert(channel, site_slug, source, item, now=None, kind=TodoKindChoices.ITEM, report=True):
    """Open, update or close one to-do; returns new / reopened / closed / changed / unchanged / skipped. report:
    this is a report (it counts in occurrences and last_seen), not the plugin re-checking its own state."""
    now = now or timezone.now()
    status = item.get('status', 'open')
    values = _values(item)
    todo = Todo.objects.filter(channel=channel, site_slug=site_slug, key=item['key'][:200]).first()
    if todo is None:
        if status == 'done':  # closing what never opened: nothing to show
            return 'skipped'
        site = _site(site_slug)
        device, vm = _target(item, values, site, site_slug)
        Todo.objects.create(channel=channel, site_slug=site_slug, key=item['key'][:200], site=site, kind=kind,
                            source=source[:100], device=device, virtual_machine=vm, advisory=item.get('advisory'),
                            first_seen=now, last_seen=now, **values)
        return 'new'
    if todo.status == TodoStatusChoices.DONE and status == 'done':  # still done: leave it as it was closed
        return 'unchanged'
    changed = any(getattr(todo, k) != values[k] for k in CONTENT)
    if todo.host != values['host'] or 'device' in item or 'virtual_machine' in item:
        todo.device, todo.virtual_machine = _target(item, values, todo.site or _site(site_slug), site_slug)
    if item.get('advisory') is not None:
        todo.advisory = item['advisory']
    if todo.status == TodoStatusChoices.DONE and status == 'open':
        for k, v in values.items():
            setattr(todo, k, v)
        todo.status, todo.closed, todo.announced, todo.announced_closed = TodoStatusChoices.OPEN, None, None, None
        todo.source, todo.kind, todo.last_seen = source[:100], kind, now
        todo.occurrences += 1
        todo.save()
        return 'reopened'
    if status == 'done':
        for k, v in values.items():
            setattr(todo, k, v)
        todo.status, todo.closed, todo.last_seen = TodoStatusChoices.DONE, now, now
        todo.save()
        return 'closed'
    if not changed:
        fields = {'device': todo.device, 'virtual_machine': todo.virtual_machine, 'advisory': todo.advisory}
        if report:
            fields.update(last_seen=now, occurrences=F('occurrences') + 1)
        Todo.objects.filter(pk=todo.pk).update(**fields)
        return 'unchanged'
    if RANK[values['priority']] < RANK[todo.priority]:  # more urgent than what was announced: announce again
        todo.announced = None
    for k, v in values.items():
        setattr(todo, k, v)
    todo.source, todo.last_seen = source[:100], now
    todo.occurrences += 1
    todo.save()
    return 'changed'


def close(channel, site_slug, keys, now=None):
    """Close these open to-dos as they are; returns how many closed."""
    now = now or timezone.now()
    return Todo.objects.filter(channel=channel, site_slug=site_slug, key__in=[k[:200] for k in keys],
                               status=TodoStatusChoices.OPEN).update(status=TodoStatusChoices.DONE, closed=now,
                                                                     last_seen=now)


def sync(channel, site_slug, source, items, now=None, kind=TodoKindChoices.ITEM, report=True):
    """items is the complete open set of `source` for this channel and site: its other open to-dos close."""
    now = now or timezone.now()
    counts = {}
    for item in items:
        r = upsert(channel, site_slug, source, {**item, 'status': 'open'}, now, kind, report)
        counts[r] = counts.get(r, 0) + 1
    keys = {i['key'][:200] for i in items}
    gone = Todo.objects.filter(channel=channel, site_slug=site_slug, source=source[:100],
                               status=TodoStatusChoices.OPEN).exclude(key__in=keys)
    n = gone.update(status=TodoStatusChoices.DONE, closed=now, last_seen=now)
    if n:
        counts['closed'] = counts.get('closed', 0) + n
    return counts


#
# feedhub events
#

def _minutes(seconds):
    return max(1, round(int(seconds) / 60))


def apply_run(site, writer, body, now):
    unit = body['unit']
    result = body.get('result', '')
    ok = result == 'success'
    finished = _dt(body.get('finished'), now)
    every = body.get('every')
    er = ExpectedRun.objects.filter(site_slug=site, unit=unit).first()
    if er is None and every:
        er = ExpectedRun(site_slug=site, site=_site(site), unit=unit[:200], every=_minutes(every), learned=True)
    if er is not None:
        if every and er.learned:
            er.every = _minutes(every)
        if er.last_run is None or finished >= er.last_run:
            er.last_run, er.last_result, er.host = finished, result[:40], str(body.get('host', ''))[:100]
            if ok:
                er.last_success = finished
        er.save()
    hosts = body.get('hosts') or {}
    bad = {h: s for h, s in hosts.items() if s.get('failures') or s.get('unreachable')}
    if ok:
        return {'closed': close('runs', site, [unit, f'{unit}/missed'] + [f'{unit}/{h}' for h in hosts], now)}
    counts = {'closed': close('runs', site, [f'{unit}/missed'] + [f'{unit}/{h}' for h in hosts if h not in bad],
                              now)}
    common = {'link': body.get('link', ''), 'log_url': body.get('log_url', ''), 'priority': body.get('priority')
              or 'p2'}
    if bad:  # one to-do per host that failed, on that host; the run as a whole is not a separate one
        close('runs', site, [unit], now)
        by_host = {}
        for f in body.get('failures') or []:
            by_host.setdefault(f.get('host', ''), []).append(f)
        for h, s in bad.items():
            what = 'unreachable' if s.get('unreachable') else f"{s.get('failures', 0)} task(s) failed"
            text = '\n\n'.join(f"{f.get('task', '')}: {f.get('msg', '')}" for f in by_host.get(h, []))
            r = upsert('runs', site, writer, {
                **common, 'key': f'{unit}/{h}', 'title': f'{unit}: {what} on {h}', 'host': h,
                'summary': text or body.get('log_tail', ''),
                'action': f'Read the log, fix, run again for this host (--limit {h})'}, now, TodoKindChoices.RUN)
            counts[r] = counts.get(r, 0) + 1
        return counts
    exit_status = body.get('exit_status')
    title = f"{unit} failed ({result}" + (f', exit {exit_status})' if exit_status not in ('', None) else ')')
    r = upsert('runs', site, writer, {
        **common, 'key': unit, 'title': title, 'host': body.get('host', ''), 'summary': body.get('log_tail', ''),
        'action': body.get('action') or (f'journalctl -u {unit}' if body.get('kind') == 'systemd' else '')},
        now, TodoKindChoices.RUN)
    counts[r] = counts.get(r, 0) + 1
    return counts


# Channels the plugin keeps itself: reports can't open or close to-dos there (runs only through run events)
RESERVED = ('advisories', OWN, 'runs')


def apply_event(event, now=None):
    """One feedhub event; returns counts."""
    now = now or _dt(event.get('received')) or timezone.now()
    site, writer, body = event.get('site', ''), event.get('writer', ''), event['body']
    kind = event['kind']
    if kind in ('items', 'sync') and body.get('channel') in RESERVED:
        raise ValueError(f"channel {body.get('channel')!r} is kept by the plugin")
    if kind == 'items':
        counts = {}
        for item in body.get('items', []):
            r = upsert(body['channel'], site, writer, item, now)
            counts[r] = counts.get(r, 0) + 1
        return counts
    if kind == 'sync':
        return sync(body['channel'], site, body.get('source') or writer, body.get('items', []), now)
    if kind == 'run':
        return apply_run(site, writer, body, now)
    raise ValueError(f'unknown event kind {kind!r}')


def _own(key, title, summary, action, priority='p2', now=None):
    return upsert(OWN, '', OWN, {'key': key, 'title': title, 'summary': summary, 'action': action,
                                 'priority': priority}, now, TodoKindChoices.SYSTEM)


def pull_events(hub, now=None, log_fn=None):
    """Every event after the cursor, page by page; one bad event is logged and skipped. Returns applied."""
    now = now or timezone.now()
    log_fn = log_fn or log.info
    state = HubState.get('events')
    cursor = int(state.get('cursor', 0))
    applied = 0
    try:
        while True:
            r = hub.events(after=cursor)
            if r.get('db') and state.get('db') and r['db'] != state['db'] and cursor:
                log_fn(f"feedhub's database changed ({state['db']} → {r['db']}): reading from the start")
                cursor = 0
                state['db'] = r['db']
                continue
            state['db'] = r.get('db') or state.get('db', '')
            if r.get('latest', 0) < cursor:  # feedhub's database was replaced: start over
                log_fn(f'feedhub is at event {r.get("latest")}, NetBox read up to {cursor}: reading from the start')
                cursor = 0
                continue
            if r.get('gap'):
                _own('feedhub/events-lost', 'feedhub events were lost before NetBox read them',
                     f"NetBox had read up to event {cursor}; feedhub now starts at {r.get('oldest')} (it keeps "
                     'events keep_days). Runs or items reported in between are missing here.',
                     'Check that the job "Patch map: to-dos" runs (Operations > Jobs) and that feedhub is reachable;'
                     ' then close this to-do.', 'p3', now)
            for ev in r.get('events', []):
                try:
                    with transaction.atomic():
                        apply_event(ev)
                    applied += 1
                except Exception as e:  # noqa: BLE001
                    log_fn(f"event {ev.get('seq')} ({ev.get('kind')}) skipped: {type(e).__name__}: {e}")
            cursor = max(cursor, int(r.get('last', cursor)))
            state.update(cursor=cursor, last_ok=_iso(now), error='')
            HubState.put('events', state)
            if not r.get('more'):
                break
    except Exception as e:  # noqa: BLE001
        state['error'] = f'{_iso(now)} {type(e).__name__}: {e}'[:500]
        HubState.put('events', state)
        last_ok = _dt(state.get('last_ok'))
        if last_ok is None or (now - last_ok).total_seconds() > 1800:
            _own('feedhub/unreachable', 'NetBox cannot read feedhub', state['error'],
                 'Check feedhub_url and feedhub_token in PLUGINS_CONFIG and that feedhub answers /healthz.',
                 'p2', now)
        log_fn(f'feedhub events: {state["error"]}')
        return applied
    close(OWN, '', ['feedhub/unreachable'], now)
    return applied


#
# Expected runs
#

def check_missed(now=None):
    """Enabled expected runs that went quiet open <unit>/missed; disabled ones close theirs."""
    now = now or timezone.now()
    opened = 0
    for er in ExpectedRun.objects.filter(last_run__isnull=False):
        key = f'{er.unit}/missed'
        if not er.enabled:
            close('runs', er.site_slug, [key], now)
            continue
        if (now - er.last_run).total_seconds() <= er.grace:
            continue
        r = upsert('runs', er.site_slug, OWN, {
            'key': key, 'title': f'{er.unit} did not run since {timezone.localtime(er.last_run):%Y-%m-%d %H:%M}',
            'priority': 'p2', 'host': er.host,
            'summary': f'Expected every {er.every} min; the last report came at {_iso(er.last_run)} '
                       f'({er.last_result or "?"}).',
            'action': f'systemctl list-timers; journalctl -u {er.unit}' if er.unit.endswith(('.service', '.timer'))
            else 'Check the scheduler that runs it (cron, AWX, timer)'}, now, TodoKindChoices.MISSED)
        opened += r in ('new', 'reopened')
    return opened


#
# Advisories
#

def _host_site(host):
    """A device's site; a VM's own site, else its cluster's when the cluster is scoped to a site."""
    site = getattr(host, 'site', None)
    cluster = getattr(host, 'cluster', None)
    if site is None and cluster is not None and isinstance(getattr(cluster, 'scope', None), Site):
        site = cluster.scope
    return site


def group_item(group):
    """One to-do per advisory, software and version: the hosts it is open on, the most urgent priority."""
    m0 = group[0]
    a, inst0 = m0.advisory, m0.installation
    sw, version = inst0.software.name, inst0.version or ''
    hosts = sorted({str(m.installation.host) for m in group if m.installation.host})
    status = 'affected' if any(m.status == MatchStatusChoices.AFFECTED for m in group) else 'check'
    priority = min((m.priority for m in group), key=lambda p: RANK.get(p, 2))
    kev = any(m.known_exploited for m in group)
    cves = sorted({c for m in group for c in m.cves}) or list(a.cves)
    facts = [f'Status: {status}']
    if a.severity:
        facts.append(f'severity {a.severity}')
    if a.cvss is not None:
        facts.append(f'CVSS {a.cvss}')
    if a.epss:
        facts.append(f'EPSS {a.epss:.2f}')
    if kev:
        facts.append('known exploited (CISA KEV)')
    summary = ', '.join(facts) + '.'
    summary += f'\nHosts ({len(hosts)}): ' + ', '.join(hosts)
    if cves:
        summary += '\nCVEs: ' + ' '.join(cves[:12]) + (' …' if len(cves) > 12 else '')
    reasons = sorted({m.reason for m in group if m.reason})
    if reasons:
        summary += '\n' + '\n'.join(reasons)
    if a.summary:
        summary += '\n\n' + a.summary[:1500]
    on = ', '.join(hosts[:6]) + (' …' if len(hosts) > 6 else '')
    ranges = sorted({p.get('range') for p in a.products if p.get('range')
                     and (p.get('software_id') == inst0.software_id
                          or sw.lower().split()[0] in p.get('name', '').lower())})
    if status == 'affected':
        action = f'Upgrade {sw} {version} on {on}' + (f" (affected: {', '.join(ranges[:4])})" if ranges else '')
    else:
        action = f'Check whether {sw} {version} is affected ({on}), then set the matches in NetBox'
    if kev:
        action = 'Known exploited: act within 48 h. ' + action
    host = inst0.host if len(hosts) == 1 else None
    item = {
        'key': f'{a.identifier}|{sw}|{version}',
        'title': f'{sw} {version}: {a.identifier} {a.title}'.strip(),
        'summary': summary,
        'priority': priority,
        'host': hosts[0] if len(hosts) == 1 else f'{len(hosts)} hosts',
        'link': a.document_url,
        'action': action,
        'advisory': a,
        'device': host if isinstance(host, Device) else None,
        'virtual_machine': host if isinstance(host, VirtualMachine) else None,
    }
    return item


def package_item(group):
    """One to-do per package and version: all its advisories, where it is, the version that fixes them. None when
    no version fixes any of them (nothing to do yet; the packages page shows it), unless one is known exploited."""
    group = sorted(group, key=lambda m: (RANK.get(m.priority, 2), m.advisory.identifier))
    m0 = group[0]
    inst0 = m0.installation
    name, version = inst0.software.name, inst0.version
    advisories = list({m.advisory_id: m.advisory for m in group}.values())
    places = sorted({f'{m.installation.host} {m.installation.instance}' for m in group})
    hosts = sorted({str(m.installation.host) for m in group})
    target, unfixed = fix_for(inst0, advisories)
    n = len(advisories)
    lines = [f'{a.identifier}{f" ({a.severity})" if a.severity else ""}: {a.title}'
             + (f' (fixed in {fix})' if (fix := fix_for(inst0, [a])[0]) else ' (no fix yet)') for a in advisories]
    action = f'Update {name} {version} to {target} or later in ' + '; '.join(places[:6]) if target \
        else f'No fixed version of {name} {version} yet'
    if target and unfixed:
        action += f' ({unfixed} without a fix yet)'
    exploited = any(m.known_exploited for m in group)
    if not target and not exploited:
        return None
    if exploited:
        action = 'Known exploited: act within 48 h. ' + action
    host = inst0.host if len(hosts) == 1 else None
    return {
        'key': f'{inst0.software.slug}|{version}',
        'title': f'{name} {version}: ' + (advisories[0].title if n == 1 else f'{n} advisories'),
        'summary': f'In: {"; ".join(places)}\n\n' + '\n'.join(lines[:40]) + ('\n…' if n > 40 else ''),
        'priority': m0.priority,
        'host': hosts[0] if len(hosts) == 1 else f'{len(hosts)} hosts',
        'link': m0.advisory.document_url,
        'action': action,
        'advisory': m0.advisory,
        'device': host if isinstance(host, Device) else None,
        'virtual_machine': host if isinstance(host, VirtualMachine) else None,
    }


def sync_advisories(now=None):
    """Open matches → one to-do per site, advisory, software and version; the rest of them close."""
    now = now or timezone.now()
    matches = AdvisoryMatch.objects.filter(
        status__in=MatchStatusChoices.OPEN, installation__status=InstallationStatusChoices.ACTIVE,
    ).select_related('advisory', 'installation__software', 'installation__device__site',
                     'installation__virtual_machine__site', 'installation__virtual_machine__cluster')
    groups = {}
    for m in matches:
        site = _host_site(m.installation.host)
        slug = site.slug if site else ''
        # A package in a language environment: one to-do for all its advisories, one update fixes them
        about = 'package' if m.installation.ecosystem else m.advisory_id
        key = (slug, about, m.installation.software_id, m.installation.version or '')
        groups.setdefault(key, []).append(m)
    by_site = {}
    for (slug, *_), group in groups.items():
        item = package_item(group) if group[0].installation.ecosystem else group_item(group)
        if item:
            by_site.setdefault(slug, []).append(item)
    counts = {}
    for slug, items in by_site.items():
        for k, v in sync('advisories', slug, OWN, items, now, TodoKindChoices.ADVISORY, report=False).items():
            counts[k] = counts.get(k, 0) + v
    gone = Todo.objects.filter(channel='advisories', source=OWN, status=TodoStatusChoices.OPEN) \
        .exclude(site_slug__in=list(by_site))
    n = gone.update(status=TodoStatusChoices.DONE, closed=now, last_seen=now)
    if n:
        counts['closed'] = counts.get('closed', 0) + n
    return counts


def _source_names():
    names = {_setting('wid_feed'): 'WID', _setting('kev_feed'): 'KEV', _setting('osv_pypi'): 'OSV PyPI'}
    for f in _setting('feeds') or []:
        names[f['url']] = f['name']
    return names


def record_freshness(freshness, now=None):
    """After an import: when each advisory source's data was read at the origin (feedhub says; else now)."""
    now = now or timezone.now()
    names = _source_names()
    state = HubState.get('advisory-data')
    sources = state.get('sources', {})
    for url, when in freshness.items():
        if url in names:
            sources[names[url]] = when
    state.update(sources=sources, imported=_iso(now))
    HubState.put('advisory-data', state)
    return state


def data_as_of():
    """(oldest read time of the advisory sources, {source: time}) or (None, {})."""
    sources = HubState.get('advisory-data').get('sources', {})
    times = [t for t in (_dt(v) for v in sources.values()) if t]
    return (min(times) if times else None), sources


def check_freshness(now=None):
    now = now or timezone.now()
    as_of, sources = data_as_of()
    if as_of is None:
        return None
    days = _setting('advisory_max_age_days')
    age = (now - as_of).total_seconds() / 86400
    if age <= days:
        close(OWN, '', ['advisory-data/stale'], now)
        return False
    old = ', '.join(f'{k} {v}' for k, v in sorted(sources.items()))
    _own('advisory-data/stale', f'Advisory data is {age:.0f} days old',
         f'The oldest source was read {_iso(as_of)} (allowed: {days} days). Read at the origin: {old}. Matches '
         'made on old data miss what was published since.',
         'Check the job "Patch map: advisory import" and, with feedhub, its /v1/sources page (a bundle older '
         'than this on an offline site: bring a new one).', 'p2', now)
    return True


#
# Notifications (Teams)
#

def _link(todo):
    base = (_setting('netbox_url') or '').rstrip('/')
    return f'{base}{todo.get_absolute_url()}' if base else (todo.link or '')


def notify(now=None, poster=None):
    """Per rule in `notifications`: a card at once for urgent new to-dos, a daily digest, resolved ones."""
    now = now or timezone.now()
    poster = poster or teams.post
    sent = 0
    taken = set()  # announcements are kept per to-do: one rule per channel, the first that names it
    for i, rule in enumerate(_setting('notifications') or []):
        url = rule.get('webhook_url')
        if not url:
            continue
        name = rule.get('name') or f'rule{i}'
        mine = set(rule.get('channels') or ['*'])
        if '*' in taken or ('*' in mine and taken) or mine & taken:
            log.warning('notifications rule %s: its channels are already in an earlier rule; skipped', name)
            continue
        taken |= mine
        qs = Todo.objects.all()
        if rule.get('channels'):
            qs = qs.filter(channel__in=rule['channels'])
        title = rule.get('title') or 'To-dos'
        immediate = rule.get('immediate', 'p1')
        if immediate:
            items = list(qs.filter(status=TodoStatusChoices.OPEN, announced__isnull=True,
                                   priority__in=[p for p, r in RANK.items() if r <= RANK[immediate]])
                         .order_by('priority', 'first_seen'))
            if items:
                poster(url, teams.card(f'{title}: {len(items)} new', items, _link))
                qs.filter(pk__in=[t.pk for t in items]).update(announced=now)
                sent += 1
        if rule.get('digest'):
            local = timezone.localtime(now)
            day = local.strftime('%Y-%m-%d')
            state = HubState.get('digest')
            if local.strftime('%H:%M') >= rule.get('digest_at', '07:00') and state.get(name) != day:
                items = list(qs.filter(status=TodoStatusChoices.OPEN, announced__isnull=True,
                                       priority__in=[p for p, r in RANK.items() if r <= RANK[rule['digest']]])
                             .order_by('priority', 'first_seen'))
                if items:
                    poster(url, teams.card(f'{title}: {len(items)} new since the last digest', items, _link))
                    qs.filter(pk__in=[t.pk for t in items]).update(announced=now)
                    sent += 1
                state[name] = day
                HubState.put('digest', state)
        done = list(qs.filter(status=TodoStatusChoices.DONE, announced__isnull=False,
                              announced_closed__isnull=True).order_by('closed'))
        if done and rule.get('resolved'):
            poster(url, teams.card(f'{title}: {len(done)} resolved', done, _link, resolved=True))
            sent += 1
        if done:
            qs.filter(pk__in=[t.pk for t in done]).update(announced_closed=now)
    return sent


def purge(now=None):
    now = now or timezone.now()
    cutoff = now - datetime.timedelta(days=_setting('todo_keep_days'))
    return Todo.objects.filter(status=TodoStatusChoices.DONE, closed__lt=cutoff).delete()[0]


def run_all(log_fn=None, now=None, hub_opener=None, poster=None):
    """The to-do job: every step on its own, one failing never stops the others. Returns a summary."""
    from .hub import hub
    log_fn = log_fn or log.info
    now = now or timezone.now()
    out = {}
    steps = []
    h = hub(hub_opener)
    if h is not None:
        steps.append(('events', lambda: pull_events(h, now, log_fn)))
    steps += [('advisories', lambda: sync_advisories(now)), ('missed', lambda: check_missed(now)),
              ('stale_data', lambda: check_freshness(now)), ('notifications', lambda: notify(now, poster)),
              ('purged', lambda: purge(now))]
    for name, step in steps:
        try:
            out[name] = step()
        except Exception as e:  # noqa: BLE001
            out[name] = f'failed: {type(e).__name__}: {e}'
            log_fn(f'{name}: {out[name]}')
    log_fn(f'To-dos: {out}')
    return out
