"""Security advisories: fetch, parse and judge them against installations.

Sources: the CERT-Bund WID CSAF feed (BSI, TLP WHITE), GitHub repository security advisories (software whose purl
is pkg:github/<owner>/<repo>), CISA KEV (known exploited) and FIRST EPSS (exploit likelihood). A known-exploited CVE
on a distribution build is looked up at Ubuntu, Debian (OSV) or, for a Proxmox kernel, in kernel.org's CVE record.

Pure functions here; the database side is in importer.py.
"""
import datetime
import email.utils
import gzip
import html
import json
import re
import urllib.request
import xml.etree.ElementTree as ET  # noqa: S405 (feeds we configured; expat refuses external entities)

from .english import english

__all__ = (
    'DISTRO_BUILD',
    'DISTRO_ORIGIN',
    'csaf_facts',
    'csaf_products',
    'distro_answer',
    'distro_verdict',
    'dpkg_compare',
    'entry_product_names',
    'fetch',
    'github_repo',
    'is_proxmox_kernel',
    'judge',
    'kev_hits',
    'priority',
    'vtuple',
)

UA = 'Mozilla/5.0 (compatible; netbox-patchmap)'  # CISA refuses library default user agents
SEVERITY = {'niedrig': 'low', 'mittel': 'medium', 'hoch': 'high', 'kritisch': 'critical'}
# A distribution's build (Ubuntu, Debian): it backports fixes without changing the upstream version, so upstream
# version ranges can't say it is affected; a person (or the distribution's own data) decides.
DISTRO_BUILD = re.compile(
    # The distributions' own revisions: 3ubuntu13.15, 1build1, +deb13u4, ~bpo; not a vendor's "+ubuntu24.04"
    r'\dubuntu\d|\dbuild\d|\+deb\d+u\d|deb\d+u\d|~bpo'
    r'|-(generic|virtual|lowlatency|kvm|aws|azure|gcp|oracle|raspi|pve|amd64|arm64|cloud-amd64|rpi\w*)$',  # kernels
    re.IGNORECASE,
)


# The distributions' own archives (mirrors included): a package from there is a distribution build.
DISTRO_ORIGIN = re.compile(r'(^|\.)(ubuntu\.com|debian\.org|canonical\.com)$', re.IGNORECASE)
UBUNTU_CVE = 'https://ubuntu.com/security/cves/{}.json'
OSV_VULN = 'https://api.osv.dev/v1/vulns/{}'
CVE_RECORD = 'https://cveawg.mitre.org/api/cve/{}'
KERNEL_ORG = '416baaa9-dc9f-4396-8d5f-8c081fb06d67'  # kernel.org's CNA id: the kernel's own word on its CVEs
# Proxmox's kernel release: the upstream stable version it is based on, then Proxmox's own build number
PVE_KERNEL = re.compile(r'^(\d+\.\d+\.\d+)-\d+(?:-bpo\d+)?-pve$')
DEBIAN_MAJOR = {'buster': '10', 'bullseye': '11', 'bookworm': '12', 'trixie': '13', 'forky': '14'}


def fetch(url, timeout=120, headers=None, raw=False):
    """JSON from url; raw=True returns the bytes (for feed_entries on big feeds)."""
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept-Encoding': 'gzip', **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (https URLs from settings)
        data = r.read()
        if r.headers.get('Content-Encoding') == 'gzip':
            data = gzip.decompress(data)
    return data if raw else json.loads(data)


def feed_entries(feed):
    """The entries of a ROLIE feed one at a time, without building the whole document (the WID feed is ~50 MB of
    JSON: parsed at once it takes hundreds of MB, too much next to NetBox). Accepts the parsed dict too (tests)."""
    if isinstance(feed, dict):
        yield from feed.get('feed', {}).get('entry', [])
        return
    text = feed.decode('utf-8') if isinstance(feed, (bytes, bytearray)) else feed
    del feed
    start = text.find('"entry"')
    if start < 0:
        return
    i = text.find('[', start) + 1
    decoder = json.JSONDecoder()
    n = len(text)
    while i < n:
        while i < n and text[i] in ' \t\r\n,':
            i += 1
        if i >= n or text[i] == ']':
            return
        entry, i = decoder.raw_decode(text, i)
        yield entry


#
# Versions
#

def vtuple(text):
    """(8, 0, 0) from '8.0.0', 'v8.0.0', 'recursor 4.5.10'; None without digits."""
    m = re.search(r'\d+(?:\.\d+)*', text or '')
    return tuple(int(x) for x in m.group(0).split('.')) if m else None


def _lt(a, b):
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) < b + (0,) * (n - len(b))


def _ok(ours, op, b):
    return {'<': lambda: _lt(ours, b), '<=': lambda: not _lt(b, ours), '>': lambda: _lt(b, ours),
            '>=': lambda: not _lt(ours, b), '=': lambda: not _lt(ours, b) and not _lt(b, ours)}[op]()


def parse_range(text):
    """[(op, version tuple)] of one range: '<7.4.10', '<= 8.0.5', 'FortiOS/>=7.4.0|<=7.4.8' (CSAF vers-like),
    'vers:generic/>=1.0|<2.0', 'FortiOS/7.4 all versions'; [] for a bare version or anything else."""
    text = (text or '').strip()
    if '/' in text:
        text = text.rsplit('/', 1)[1].strip()
    m = re.match(r'(?i)^(\d+(?:\.\d+)*)\S*\s+all\s+versions$', text)
    if m:  # Fortinet: '7.4 all versions' = the whole 7.4 line
        line = vtuple(m.group(1))
        return [('>=', line), ('<', line[:-1] + (line[-1] + 1,))]
    out = []
    for part in re.split(r'[|,]', text):
        m = re.match(r'\s*(>=|<=|>|<|=)\s*(\S.*?)\s*$', part)
        if not m or vtuple(m.group(2)) is None:
            return []
        out.append((m.group(1), vtuple(m.group(2))))
    return out


def judge(version, ranges, distro_build=False):
    """affected / fixed / check for an installed version against version ranges.

    A range with a lower and an upper bound (or an exact version) is an interval: affected when the version is
    inside. A single upper bound ('<X', '<=X'): ranges of the installed major line decide; without one, a range
    above us (an older line still in use) means affected, ranges all below us mean fixed. A lone lower bound says
    nothing and is ignored. No version or no usable range: check; not affected while some range could not be read:
    check. A distribution build is never 'affected' from upstream ranges (backports), only check or fixed.
    """
    ours = vtuple(version) if version else None
    parsed = [c for c in (parse_range(r) for r in ranges) if c]
    intervals = [c for c in parsed if (len(c) > 1 and any(op in ('>', '>=') for op, _ in c)
                                       and any(op in ('<', '<=') for op, _ in c)) or any(op == '=' for op, _ in c)]
    bounds = [c[0] for c in parsed if len(c) == 1 and c[0][0] in ('<', '<=')]
    if ours is None or not (intervals or bounds):
        return 'check'
    affected = any(all(_ok(ours, op, b) for op, b in c) for c in intervals)
    if bounds and not affected:
        same = [(op, b) for op, b in bounds if b[0] == ours[0]]
        affected = any(_ok(ours, op, b) for op, b in (same or bounds))
    if affected and distro_build:
        return 'check'
    if not affected and any(r and r.strip() and not parse_range(r) for r in ranges):
        return 'check'  # a range we could not read may be the one that names us: never 'fixed' on a guess
    return 'affected' if affected else 'fixed'


#
# RSS and Atom feeds (vendor bulletins)
#

ATOM = '{http://www.w3.org/2005/Atom}'
CVE_RE = re.compile(r'\bCVE-\d{4}-\d{4,}\b')
ADVISORY_ID = re.compile(r'\b(FG-IR-\d{2}-\d+|GHSA(?:-[0-9a-z]{4}){3}|USN-\d+-\d+|DSA-\d+-\d+|DLA-\d+-\d+'
                         r'|PSA-\d{4}-\d+|RHSA-\d{4}:\d+|CVE-\d{4}-\d{4,})\b', re.IGNORECASE)
CVSS_RE = re.compile(r'CVSS\s*(?:v?\d(?:\.\d)?)?\s*(?:base\s*)?(?:score)?\s*:?\s*(\d{1,2}\.\d)', re.IGNORECASE)
SEVERITY_RE = re.compile(r'\b(?:severity\s*:?\s*(critical|high|medium|moderate|low)'
                         r'|(critical|high|medium|moderate|low)[ -]severity)\b', re.IGNORECASE)
_TAG = re.compile(r'<[^>]+>')


def strip_html(text):
    return re.sub(r'\s+', ' ', html.unescape(_TAG.sub(' ', text or ''))).strip()


def _date(text):
    """An aware datetime from RFC 822 (RSS) or ISO 8601 (Atom); None if neither."""
    if not text:
        return None
    try:
        return email.utils.parsedate_to_datetime(text.strip())
    except (TypeError, ValueError):
        pass
    try:
        d = datetime.datetime.fromisoformat(text.strip().replace('Z', '+00:00'))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=datetime.UTC)


def _csaf_link(elem):
    """A CSAF document linked from an item: a namespaced <csaf:link>, or an Atom link of type application/csaf+json
    (or ending in .json with csaf in its name)."""
    for c in elem:
        if c.tag.startswith('{') and 'csaf' in c.tag.split('}')[0].lower() and c.tag.endswith('link') and c.text:
            return c.text.strip()
        href = c.get('href', '')
        if c.tag == f'{ATOM}link' and (c.get('type') == 'application/csaf+json'
                                       or (href.endswith('.json') and 'csaf' in href.lower())):
            return href
    return ''


def rss_items(data):
    """The items of an RSS 2.0 or Atom feed: [{id, title, link, text, published, updated, csaf}]."""
    root = ET.fromstring(data)
    items = []
    if root.tag == f'{ATOM}feed':
        for e in root.findall(f'{ATOM}entry'):
            links = e.findall(f'{ATOM}link')
            link = next((x.get('href', '') for x in links if x.get('rel', 'alternate') == 'alternate'), '')
            items.append({
                'id': (e.findtext(f'{ATOM}id') or link).strip(),
                'title': strip_html(e.findtext(f'{ATOM}title')),
                'link': link,
                'text': strip_html(e.findtext(f'{ATOM}summary') or e.findtext(f'{ATOM}content')),
                'published': _date(e.findtext(f'{ATOM}published') or e.findtext(f'{ATOM}updated')),
                'updated': _date(e.findtext(f'{ATOM}updated') or e.findtext(f'{ATOM}published')),
                'csaf': _csaf_link(e),
            })
        return items
    channel = root.find('channel')
    for it in (channel.findall('item') if channel is not None else []):
        link = (it.findtext('link') or '').strip()
        encoded = next((c.text for c in it if c.tag.endswith('}encoded')), '')
        when = _date(it.findtext('pubDate'))
        items.append({
            'id': (it.findtext('guid') or link or it.findtext('title') or '').strip(),
            'title': strip_html(it.findtext('title')),
            'link': link,
            'text': strip_html(it.findtext('description') or encoded),
            'published': when,
            'updated': when,
            'csaf': _csaf_link(it),
        })
    return items


def name_pattern(name):
    """The software's name as a whole word: 'Proxmox VE' in 'Proxmox VE 9.3', not 'NetBox' in 'netbox-plugin'."""
    return re.compile(r'(?<![\w.-])' + re.escape(name) + r'(?![\w-])', re.IGNORECASE)


def advisory_id(item):
    """A short id from the item's link, guid or title (FG-IR-26-280, USN-7000-1, GHSA-…), else ''."""
    for text in (item['link'], item['id'], item['title']):
        m = ADVISORY_ID.search(text or '')
        if m:
            return m.group(1).upper() if not m.group(1).lower().startswith('ghsa') else m.group(1)
    return ''


def text_facts(text):
    """CVEs, CVSS and severity written in a bulletin's text."""
    m = SEVERITY_RE.search(text)
    severity = (m.group(1) or m.group(2)).lower() if m else ''
    cvss = max((float(x) for x in CVSS_RE.findall(text) if float(x) <= 10), default=None)
    return {'cves': sorted(set(CVE_RE.findall(text))), 'cvss': cvss,
            'severity': 'medium' if severity == 'moderate' else severity}


#
# CSAF
#

def entry_product_names(entry):
    return [c['term'] for c in entry.get('category', []) if c.get('scheme', '').endswith('?product_name')]


def csaf_facts(doc, in_english=True):
    """Title, severity, CVSS, summary and dates of a CSAF document. in_english: a German document (WID) gets an
    English title and summary, the German original kept below it."""
    d = doc.get('document', {})
    severity = SEVERITY.get((d.get('aggregate_severity') or {}).get('text', '').lower(), '')
    cvss = 0.0
    for v in doc.get('vulnerabilities', []):
        for s in v.get('scores', []):
            cvss = max(cvss, float((s.get('cvss_v3') or {}).get('baseScore') or 0))
    summary = next((n.get('text', '') for n in d.get('notes', []) if n.get('category') == 'summary'), '')
    title = d.get('title', '')
    if in_english and (d.get('lang') or '').lower().startswith('de'):
        title, summary = english(title, summary)
    return {
        'title': title,
        'severity': severity,
        'cvss': cvss or None,
        'summary': summary,
        'published': (d.get('tracking') or {}).get('initial_release_date'),
        'updated': (d.get('tracking') or {}).get('current_release_date'),
    }


def csaf_products(doc):
    """[{name, range, cves}] per leaf of the product tree: name = the branch names joined (vendor, product,
    version), range = its product_version_range ('' if none), cves = the CVEs whose product status names it."""
    leaves = []

    def walk(branches, names):
        for b in branches:
            here = names + [b.get('name', '')]
            if 'branches' in b:
                walk(b['branches'], here)
                continue
            leaves.append({
                'id': (b.get('product') or {}).get('product_id'),
                'name': ' / '.join(n for n in here if n),
                'range': b['name'] if b.get('category') == 'product_version_range' else '',
            })
    walk(doc.get('product_tree', {}).get('branches', []), [])
    by_id = {}
    for v in doc.get('vulnerabilities', []):
        if not v.get('cve'):
            continue
        for ids in (v.get('product_status') or {}).values():
            for pid in ids:
                by_id.setdefault(pid, set()).add(v['cve'])
    every = sorted({v['cve'] for v in doc.get('vulnerabilities', []) if v.get('cve')})
    return [{'name': leaf['name'], 'range': leaf['range'],
             'cves': sorted(by_id.get(leaf['id'], ())) or every} for leaf in leaves]


#
# GitHub
#

def github_repo(purl):
    """owner/repo from pkg:github/owner/repo[@version]; '' otherwise."""
    m = re.match(r'pkg:github/([^/@]+)/([^/@?#]+)', purl or '')
    return f'{m.group(1)}/{m.group(2)}' if m else ''


#
# Priority
#

def kev_hits(cves, kev, regex):
    """CVEs that CISA KEV lists for this software (KEV names vendor and product; an advisory bundling several
    products of one vendor must not escalate the others)."""
    return [c for c in cves if c in kev and re.search(regex, kev[c])]


def priority(kev_cves, severity, cvss, epss):
    """P1 known exploited, P2 critical / CVSS >= 9 / EPSS >= 0.1, P3 the rest."""
    if kev_cves:
        return 'p1'
    if severity == 'critical' or (cvss or 0) >= 9 or (epss or 0) >= 0.1:
        return 'p2'
    return 'p3'


#
# Distribution verdicts (Ubuntu, Debian): is this exact package version affected?
#

def _dpkg_order(c):
    if c == '~':
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_part(a, b):
    while a or b:
        na = re.match(r'^[^\d]*', a).group(0)
        nb = re.match(r'^[^\d]*', b).group(0)
        for i in range(max(len(na), len(nb))):
            ca = _dpkg_order(na[i]) if i < len(na) else 0
            cb = _dpkg_order(nb[i]) if i < len(nb) else 0
            if ca != cb:
                return -1 if ca < cb else 1
        a, b = a[len(na):], b[len(nb):]
        da = re.match(r'^\d*', a).group(0)
        db = re.match(r'^\d*', b).group(0)
        if int(da or 0) != int(db or 0):
            return -1 if int(da or 0) < int(db or 0) else 1
        a, b = a[len(da):], b[len(db):]
    return 0


def dpkg_compare(a, b):
    """-1, 0 or 1, like dpkg --compare-versions (epoch, upstream, revision; ~ sorts first)."""
    def split(v):
        epoch, _, rest = v.rpartition(':') if ':' in v else ('0', '', v)
        upstream, _, revision = rest.rpartition('-') if '-' in rest else (rest, '', '0')
        return int(epoch or 0), upstream, revision
    ea, ua, ra = split(a)
    eb, ub, rb = split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


UBUNTU_DONE = {'not-affected': 'not_affected', 'released': 'fixed', 'DNE': 'not_affected'}

# Each *_status below returns (status, why): fixed / not_affected / affected / distribution, or None when the source
# gives no answer (the match is then `check`). `why` names the source and what it says, for the match's page.


def ubuntu_status(cve, source_package, codename, fetcher):
    """fixed / not_affected / affected (Ubuntu needed, pending, deferred) or None (Ubuntu doesn't know)."""
    try:
        data = fetcher(UBUNTU_CVE.format(cve))
    except Exception:  # 404 (unknown to Ubuntu), network: no verdict
        return None, 'no answer from Ubuntu'
    for pkg in data.get('packages', []):
        if pkg.get('name') != source_package:
            continue
        for st in pkg.get('statuses', []):
            if st.get('release_codename') == codename:
                said = ' '.join(x for x in (st.get('status'), st.get('description')) if x)
                return UBUNTU_DONE.get(st.get('status'), 'affected'), f'Ubuntu {codename}: {said}'
        return None, f'Ubuntu has no status for {codename}'
    if data.get('packages'):
        return 'not_affected', f'Ubuntu does not list {source_package}'
    return None, 'Ubuntu lists no packages'


def debian_status(cve, source_package, codename, version, fetcher):
    """fixed / not_affected / affected from OSV's Debian record, comparing the installed version; distribution when
    Debian calls it unimportant and has no fix; or None."""
    major = DEBIAN_MAJOR.get(codename)
    if not major or not version:
        return None, 'Debian release or package version not known'
    try:
        data = fetcher(OSV_VULN.format('DEBIAN-' + cve))
    except Exception:
        return None, 'no answer from OSV (Debian)'
    for aff in data.get('affected', []):
        pkg = aff.get('package', {})
        if pkg.get('ecosystem') != f'Debian:{major}' or pkg.get('name') != source_package:
            continue
        fixed = [ev['fixed'] for r in aff.get('ranges', []) for ev in r.get('events', []) if 'fixed' in ev]
        if not fixed:
            # No fix in this release. "unimportant": Debian doesn't treat it as a security issue for its build, so no
            # update will come and there is nothing to do here: the distribution's call, not an open match. Not
            # `not_affected`: OSV still lists the version as affected, the reason is only a note in Debian's tracker.
            if (aff.get('ecosystem_specific') or {}).get('urgency') == 'unimportant':
                return 'distribution', f'Debian {codename}: unimportant, no fix planned'
            return 'affected', f'Debian {codename}: no fix yet'
        status = 'fixed' if dpkg_compare(version, fixed[0]) >= 0 else 'affected'
        return status, f'Debian {codename}: fixed in {fixed[0]}'
    return 'not_affected', f'Debian {codename} does not list {source_package}'


#
# Proxmox kernels: kernel.org's own CVE record
#

def is_proxmox_kernel(installation):
    """The Linux kernel (not just any package whose version ends in -pve) as Proxmox builds it."""
    if not (installation.version or '').endswith('-pve'):
        return False
    sw = installation.software
    return (sw.slug == 'linux-kernel' or (sw.name or '').lower() == 'linux kernel'
            or ':linux:linux_kernel' in (sw.cpe or ''))


def _release(text):
    """(7, 0, 13) from '7.0.13'; None for anything else (a release candidate, a commit, '7.0.*')."""
    return tuple(int(x) for x in text.split('.')) if re.fullmatch(r'\d+(\.\d+)*', str(text or '')) else None


def _line(text):
    """(7, 0) from '7.0.*'; None for anything else."""
    m = re.fullmatch(r'(\d+)\.(\d+)\.\*', str(text or ''))
    return (int(m.group(1)), int(m.group(2))) if m else None


def _in_affected(ours, entry):
    """Is our version in an 'affected' entry of the record? An entry that can't be read counts as yes: it may be the
    one that names us."""
    start = _release(entry.get('version'))
    if start is None:
        return True
    if _lt(ours, start):
        return False
    if 'lessThan' in entry:
        end = _release(entry['lessThan'])
        return end is None or _lt(ours, end)
    if 'lessThanOrEqual' in entry:
        line, end = _line(entry['lessThanOrEqual']), _release(entry['lessThanOrEqual'])
        if line:
            return ours[:2] <= line
        return end is None or not _lt(end, ours)
    return ours[:2] == start[:2]  # no end given: the rest of that stable line


def kernel_status(cve, version, fetcher):
    """fixed / not_affected for a Proxmox kernel from kernel.org's CVE record, or None. Never affected: Proxmox
    backports fixes without changing the upstream version, so an older base says nothing.

    The record gives, per stable line, the release with the fix (7.0.13 up to 7.0.*), the mainline release with the
    original fix (7.1 up to *) and the releases before the bug came in (0 up to 5.10); plus the older stable lines
    that got the bug by a backport (affected 5.4.73 up to 5.5).
    """
    m = PVE_KERNEL.match(version or '')
    if not m:
        return None, 'kernel version not recognised'
    base, ours = m.group(1), _release(m.group(1))
    try:
        data = fetcher(CVE_RECORD.format(cve))
        meta, cna = data['cveMetadata'], data['containers']['cna']
        if meta['cveId'] != cve or meta['state'] != 'PUBLISHED' or meta['assignerOrgId'] != KERNEL_ORG:
            return None, 'no CVE record by kernel.org'
        entries = [v for a in cna['affected'] if a.get('product') == 'Linux' for v in a.get('versions') or []
                   if v.get('versionType') != 'git']
        lines, mainline, introduced = {}, [], []
        for v in entries:
            start, upto = _release(v.get('version')), v.get('lessThanOrEqual')
            if v.get('status') == 'affected':
                # Without a type it only marks the release that brought the bug in; 'unaffected' below it says the same
                if v.get('versionType') and _in_affected(ours, v):
                    return None, f'kernel.org: {base} is in an affected range'
            elif v.get('status') != 'unaffected' or start is None:
                continue
            elif start == (0,) and _release(v.get('lessThan')):
                introduced.append(_release(v['lessThan']))
            elif _line(upto) and _line(upto) == start[:2]:
                lines[start[:2]] = max(start, lines.get(start[:2], start))
            elif upto == '*' and len(start) == 2:  # a mainline release: every later line has the fix
                mainline.append(start)
    except Exception:  # not fetched (404, network, a feedhub that doesn't relay this host) or not a CVE record
        return None, 'no CVE record could be read'

    def text(release):
        return '.'.join(str(n) for n in release)

    fix = lines.get(ours[:2])  # our own stable line decides when the record names it
    if fix is None:
        if introduced and _lt(ours, min(introduced)):
            return 'not_affected', f'kernel.org: introduced in {text(min(introduced))}, this kernel is {base}'
        fix = max(mainline, default=None)
    if fix is None:
        return None, f'kernel.org names no fix for {base}'
    if _lt(ours, fix):
        return None, f'kernel.org: fixed in {text(fix)}, this kernel is {base}; Proxmox may have backported the fix'
    return 'fixed', f'kernel.org: fixed in {text(fix)}, this kernel is {base}'


def distro_answer(installation, cves, fetcher, cache=None):
    """(status, why) for these CVEs on this installation: affected if any is, check if any has no answer,
    distribution if the distribution leaves any as it is, else fixed / not_affected. `why` has a line per CVE."""
    cache = {} if cache is None else cache
    kernel = is_proxmox_kernel(installation)
    src = installation.source_package or installation.package
    if not cves or not (kernel or (src and installation.distribution_release)):
        return 'check', ''
    results, why = [], []
    for cve in cves:
        if kernel:
            key = ('kernel.org', cve, installation.version)
        else:
            key = (installation.distribution, cve, src, installation.distribution_release,
                   installation.package_version)
        if key not in cache:
            if kernel:
                cache[key] = kernel_status(cve, installation.version, fetcher)
            elif installation.distribution == 'ubuntu':
                cache[key] = ubuntu_status(cve, src, installation.distribution_release, fetcher)
            elif installation.distribution == 'debian':
                cache[key] = debian_status(cve, src, installation.distribution_release,
                                           installation.package_version, fetcher)
            else:
                cache[key] = None, 'distribution not known'
        status, said = cache[key]
        results.append(status)
        why.append(f'{cve}: {said}')
    for status in ('affected', None, 'distribution', 'fixed'):
        if status in results:
            return status or 'check', '\n'.join(why)
    return 'not_affected', '\n'.join(why)


def distro_verdict(installation, cves, fetcher, cache=None):
    """The status of distro_answer."""
    return distro_answer(installation, cves, fetcher, cache)[0]
