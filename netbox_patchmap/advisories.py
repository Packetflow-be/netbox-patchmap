"""Security advisories: fetch, parse and judge them against installations.

Sources: the CERT-Bund WID CSAF feed (BSI, TLP WHITE), GitHub repository security advisories (software whose purl
is pkg:github/<owner>/<repo>), CISA KEV (known exploited) and FIRST EPSS (exploit likelihood).

Pure functions here; the database side is in importer.py.
"""
import gzip
import json
import re
import urllib.request

__all__ = (
    'DISTRO_BUILD',
    'DISTRO_ORIGIN',
    'csaf_facts',
    'csaf_products',
    'distro_verdict',
    'dpkg_compare',
    'entry_product_names',
    'fetch',
    'github_repo',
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


def judge(version, ranges, distro_build=False):
    """affected / fixed / check for an installed version against '<X' / '<=X' ranges.

    Ranges of the installed major line decide; without one, a range above us (an older line still in use) means
    affected, ranges all below us mean fixed. No version or no usable range: check. A distribution build is never
    'affected' from upstream ranges (backports), only check or fixed.
    """
    ours = vtuple(version) if version else None
    bounds = []
    for r in ranges:
        m = re.match(r'\s*(<=?)\s*(.*)$', r or '')
        if m and vtuple(m.group(2)):
            bounds.append((m.group(1), vtuple(m.group(2))))
    if ours is None or not bounds:
        return 'check'

    def hit(op, b):
        return _lt(ours, b) or (op == '<=' and not _lt(b, ours))

    same = [(op, b) for op, b in bounds if b[0] == ours[0]]
    affected = any(hit(op, b) for op, b in (same or bounds))
    if affected and distro_build:
        return 'check'
    return 'affected' if affected else 'fixed'


#
# CSAF
#

def entry_product_names(entry):
    return [c['term'] for c in entry.get('category', []) if c.get('scheme', '').endswith('?product_name')]


def csaf_facts(doc):
    d = doc.get('document', {})
    severity = SEVERITY.get((d.get('aggregate_severity') or {}).get('text', '').lower(), '')
    cvss = 0.0
    for v in doc.get('vulnerabilities', []):
        for s in v.get('scores', []):
            cvss = max(cvss, float((s.get('cvss_v3') or {}).get('baseScore') or 0))
    summary = next((n.get('text', '') for n in d.get('notes', []) if n.get('category') == 'summary'), '')
    return {
        'title': d.get('title', ''),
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


def ubuntu_status(cve, source_package, codename, fetcher):
    """fixed / not_affected / affected (Ubuntu needed, pending, deferred) or None (Ubuntu doesn't know)."""
    try:
        data = fetcher(UBUNTU_CVE.format(cve))
    except Exception:  # 404 (unknown to Ubuntu), network: no verdict
        return None
    for pkg in data.get('packages', []):
        if pkg.get('name') != source_package:
            continue
        for st in pkg.get('statuses', []):
            if st.get('release_codename') == codename:
                return UBUNTU_DONE.get(st.get('status'), 'affected')
        return None
    return 'not_affected' if data.get('packages') else None


def debian_status(cve, source_package, codename, version, fetcher):
    """fixed / not_affected / affected from OSV's Debian record, comparing the installed version, or None."""
    major = DEBIAN_MAJOR.get(codename)
    if not major or not version:
        return None
    try:
        data = fetcher(OSV_VULN.format('DEBIAN-' + cve))
    except Exception:
        return None
    for aff in data.get('affected', []):
        pkg = aff.get('package', {})
        if pkg.get('ecosystem') != f'Debian:{major}' or pkg.get('name') != source_package:
            continue
        fixed = [ev['fixed'] for r in aff.get('ranges', []) for ev in r.get('events', []) if 'fixed' in ev]
        if not fixed:
            # No fix in this release. "unimportant": Debian doesn't consider it a security issue for its build
            # (no update will come); a person decides, so check rather than affected.
            if (aff.get('ecosystem_specific') or {}).get('urgency') == 'unimportant':
                return None
            return 'affected'
        return 'fixed' if dpkg_compare(version, fixed[0]) >= 0 else 'affected'
    return 'not_affected'


def distro_verdict(installation, cves, fetcher, cache=None):
    """The distribution's answer for these CVEs on this installation: affected if any is, fixed / not_affected if
    all are known to be, check otherwise."""
    cache = {} if cache is None else cache
    src = installation.source_package or installation.package
    if not cves or not src or not installation.distribution_release:
        return 'check'
    results = []
    for cve in cves:
        key = (installation.distribution, cve, src, installation.distribution_release, installation.package_version)
        if key not in cache:
            if installation.distribution == 'ubuntu':
                cache[key] = ubuntu_status(cve, src, installation.distribution_release, fetcher)
            elif installation.distribution == 'debian':
                cache[key] = debian_status(cve, src, installation.distribution_release,
                                           installation.package_version, fetcher)
            else:
                cache[key] = None
        results.append(cache[key])
    if 'affected' in results:
        return 'affected'
    if results and all(r in ('fixed', 'not_affected') for r in results):
        return 'fixed' if 'fixed' in results else 'not_affected'
    return 'check'
