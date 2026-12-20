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
    'DISTRO_BUILD', 'csaf_facts', 'csaf_products', 'entry_product_names', 'fetch', 'github_repo', 'judge',
    'kev_hits', 'priority', 'vtuple',
)

UA = 'Mozilla/5.0 (compatible; netbox-patchmap)'  # CISA refuses library default user agents
SEVERITY = {'niedrig': 'low', 'mittel': 'medium', 'hoch': 'high', 'kritisch': 'critical'}
# A distribution's build (Ubuntu, Debian): it backports fixes without changing the upstream version, so upstream
# version ranges can't say it is affected; a person (or the distribution's own data) decides.
DISTRO_BUILD = re.compile(
    r'ubuntu|\+deb\d|deb\d+u\d|~bpo'  # package versions (in the installation's description)
    r'|-(generic|virtual|lowlatency|kvm|aws|azure|gcp|oracle|raspi|pve|amd64|arm64|cloud-amd64|rpi\w*)$',  # kernels
    re.IGNORECASE,
)


def fetch(url, timeout=120, headers=None):
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept-Encoding': 'gzip', **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (https URLs from settings)
        data = r.read()
        if r.headers.get('Content-Encoding') == 'gzip':
            data = gzip.decompress(data)
    return json.loads(data)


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
