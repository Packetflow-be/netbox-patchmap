# netbox-patchmap

A patch map for NetBox: what runs where, the software on each device and virtual machine, its version, and what it depends on
(on the same host or another), with versions all the way down.

| Page | Shows |
|---|---|
| **Software** tab on every device and VM | the host's stack as a tree: NetBox 4.7.7 → Django 6.1.4 → Python 3.14.4, PostgreSQL 18.7 (18/main), Redis 8.0.5; a dependency on another host shows that host; *stale* when automation stopped reporting it |
| **Software → Overview** | per software the versions in use (newest green, older orange), on how many hosts, how many stale; recent changes |
| **Software** (list, detail) | products: vendor, kind, package URL, CPE, endoflife.date id, advisory regex; versions in use; where it runs |
| **Installations** (list, detail) | one software on one host: version, instance, status, depends on / required by (trees), services (ports), source, last seen |
| Dashboard widget **Software stack** | versions in use per software, spread and stale first; open advisories (P1/P2) |
| **Advisories** (list, detail) and **Open on installations** | security advisories for the software in use (CERT-Bund WID CSAF, GitHub advisories, vendor RSS/Atom feeds), judged per installation: *affected* / *check* / *fixed* / *not affected*, priority P1 (a CVE CISA lists as exploited for that product) / P2 (critical, CVSS ≥ 9, EPSS ≥ 0.1) / P3; a status a person sets is kept |

Installations are meant to be reported by automation (source `ansible` or `api`, `last_seen` set on every run);
manual ones never go stale. REST API under `/api/plugins/patchmap/` (`software/`, `installations/`), filterable by
`device`, `virtual_machine`, `software`, `version`, `status`, `source`, `stale`, `depends_on_id`, `required_by_id`.

## feedhub and to-dos

[feedhub](https://github.com/Packetflow-be/feedhub) is the intake: it keeps public advisory data as published (its
mirror lane) and what automation reports (its events lane). With `feedhub_url` and a feedhub token that reads
`events` and `mirror` for this site:

- **Every advisory fetch goes through feedhub's mirror**: NetBox needs no internet access; an air-gapped site's
  NetBox reads its own feedhub, fed by signed bundles. The overview and the widget show **advisory data as of**
  (when each source was read at the origin); older than `advisory_max_age_days` opens a to-do.
- **To-dos**: a system job (*Patch map: to-dos*, every 5 minutes) pulls feedhub's events and keeps one to-do per
  problem, on the device or VM it is about:

| Comes in | To-do | Closes when |
|---|---|---|
| a failed run (`feedhub-post run`, a systemd `ExecStopPost`) | `<unit>` in *runs*, with the last lines and a link to the whole log | the next good run |
| an Ansible run (feedhub's callback) | `<playbook>/<host>` per host that failed or was unreachable, on that host | that host's next clean run |
| a run that says `--every` | an *expected run*; `<unit>/missed` when it goes quiet (1.5 × the interval, ≥ 15 min more) | it reports again |
| an item (`/v1/items`, the patch run's reboot pending, unreachable, held packages) | as reported, channel *patching* | the source says done |
| a sync | its items | the source no longer reports them |
| an open advisory match | one per site, advisory, software and version, with the hosts | fixed, not affected or reviewed |

The *Open to-dos* panel shows on every device and VM that has some; the dashboard widget **To-dos** lists them by
priority (filter by channel). Teams cards per rule in `notifications`. Without feedhub, advisory to-dos, expected
runs (made by hand or over the API) and Teams still work.

## Installations from platforms

Devices without automation (firewalls, switches, a customer's gear) still get their advisories when their NetBox
platform says what they run. Give the software its **platform family** (e.g. FortiOS on platform *FortiOS*): every
device and VM on that family or below it gets an installation with source *Platform*. With nested platforms
(family > line > exact version, NetBox 4.4+) the exact-version platform gives the version (*FortiOS 7.4.9* →
7.4.9); a host on the family or a line has no version and its advisories are *check*. An installation reported by
automation or entered by hand on the same host wins. Saving a device, VM or software updates them at once; the
advisory import does all hosts. Infra's collector keeps device platforms in step ([netbox_platform]).

[netbox_platform]: https://github.com/Packetflow-be/infra/blob/main/ansible_collections/packetflow/base/plugins/modules/netbox_platform.py

## Advisories

A system job imports them twice a day (or `manage.py patchmap_advisories`), only for software that has an
`advisory_match` regex and an active installation, and judges each against those installations' versions.
Packages from the distribution's own archive (Ubuntu, Debian; the collector records each package's origin) are not
judged on upstream version ranges, because distributions backport fixes: they get *Distribution package* (patched
nightly, not counted as open). A known-exploited (P1) one asks the distribution whether this exact version is
affected (Ubuntu's CVE API, Debian via OSV); for a Proxmox kernel (`-pve`) it asks kernel.org's CVE record, which
says which stable release has the fix. The match shows the answer per CVE (*Reason*). Packages from vendor
repositories are judged on their versions. NetBox needs outbound HTTPS to wid.cert-bund.de, cisa.gov, api.first.org,
api.github.com, ubuntu.com, api.osv.dev and cveawg.mitre.org, and to the feeds below, or only to a
[feedhub](#feedhub-and-to-dos) (0.2.1 or newer for cveawg.mitre.org), which fetches all of them for it.

**English first:** WID publishes in German only. Its titles and summaries are stored in English ("sudo:
Vulnerability allows privilege escalation", "A local attacker can exploit a vulnerability in sudo. Impact: privilege
escalation."), read from BSI's fixed wording without a translation service, with the German original at the end of
the summary. `english_advisories: False` keeps the original text.

**Vendor feeds** (`feeds`): RSS or Atom bulletins. An item that links a CSAF document (Fortinet's PSIRT feed does) is
judged on that document's products and version ranges; any other item that names software in use (its
`advisory_match`, or its name as a whole word) is a match to *check*: a person reads the bulletin. `software`
(slugs) limits what a feed can match, which keeps a vendor feed to that vendor's products. A match is never
*fixed* when one of its version ranges could not be read.

## Python packages

Packages in virtual environments, reported per host as a complete set (`POST /api/plugins/patchmap/packages/`), are
judged on [OSV](https://osv.dev)'s PyPI database. It is downloaded whole (`osv_pypi`) and matched in NetBox, so what
you run is not sent anywhere. *Software → Python packages* shows the ones with open advisories and the version that
fixes them, the rest folded per environment; the search looks through all of them. With feedhub, make the file a
source there (`{name: osv-pypi, kind: file, every: 12h, url: <osv_pypi>}`).

## feedhub and to-dos

[feedhub](https://github.com/Packetflow-be/feedhub) is the intake: it keeps public advisory data as published (its
mirror lane) and what automation reports (its events lane). With `feedhub_url` and a feedhub token that reads
`events` and `mirror` for this site:

- **Every advisory fetch goes through feedhub's mirror**: NetBox needs no internet access; an air-gapped site's
  NetBox reads its own feedhub, fed by signed bundles. The overview and the widget show **advisory data as of**
  (when each source was read at the origin); older than `advisory_max_age_days` opens a to-do.
- **To-dos**: a system job (*Patch map: to-dos*, every 5 minutes) pulls feedhub's events and keeps one to-do per
  problem, on the device or VM it is about:

| Comes in | To-do | Closes when |
|---|---|---|
| a failed run (`feedhub-post run`, a systemd `ExecStopPost`) | `<unit>` in *runs*, with the last lines and a link to the whole log | the next good run |
| an Ansible run (feedhub's callback) | `<playbook>/<host>` per host that failed or was unreachable, on that host | that host's next clean run |
| a run that says `--every` | an *expected run*; `<unit>/missed` when it goes quiet (1.5 × the interval, ≥ 15 min more) | it reports again |
| an item (`/v1/items`, the patch run's reboot pending, unreachable, held packages) | as reported, channel *patching* | the source says done |
| a sync | its items | the source no longer reports them |
| an open advisory match | one per site, advisory, software and version, with the hosts | fixed, not affected or reviewed |

The *Open to-dos* panel shows on every device and VM that has some; the dashboard widget **To-dos** lists them by
priority (filter by channel). Teams cards per rule in `notifications`. Without feedhub, advisory to-dos, expected
runs (made by hand or over the API) and Teams still work.

## Install

```
pip install netbox-patchmap
```

```python
import os

PLUGINS = ['netbox_patchmap']
PLUGINS_CONFIG = {'netbox_patchmap': {
    'stale_days': 2,           # days without a report before an automated record is stale
    'vm_platforms': False,     # True: the collector may set a VM's platform to the OS it runs
    'osv_pypi': 'https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip',  # '' = no Python packages
    'advisories_days': 90,     # the first advisory import looks this far back
    'english_advisories': True,  # German advisories (WID) in English first, the original kept below
    'github_advisories': True,
    'feeds': [                 # RSS/Atom vendor bulletins (optional)
        {'name': 'Fortinet PSIRT', 'url': 'https://filestore.fortinet.com/fortiguard/rss/ir.xml',
         'software': ['fortios']},
    ],
    # feedhub (optional): advisory data through its mirror, to-dos from its events
    'feedhub_url': 'https://feed.internal.example.com',
    'feedhub_token': os.environ.get('PATCHMAP_FEEDHUB_TOKEN', ''),   # read: [events, mirror], this site
    'advisory_max_age_days': 3,
    'netbox_url': 'https://netbox.example.com',                       # links in Teams cards
    'notifications': [                                                # Teams Workflow webhooks
        {'webhook_url': os.environ.get('TEAMS_RUNS', ''), 'channels': ['runs', 'patching', 'patchmap'],
         'immediate': 'p2', 'resolved': True, 'title': 'Runs and patching'},
        {'webhook_url': os.environ.get('TEAMS_ADVISORIES', ''), 'channels': ['advisories'],
         'immediate': 'p1', 'digest': 'p2', 'digest_at': '07:00', 'title': 'Advisories'},
    ],
}}
```

Then `manage.py migrate`. NetBox 4.7 (4.8 untested).

## Development

Tests run against a NetBox checkout (CI: 4.7.0, the newest 4.7 and NetBox's development branch):
`manage.py test netbox_patchmap`, `makemigrations netbox_patchmap --check --dry-run` with `DEVELOPER=True`, `ruff check .`.
The design and what comes next: [DESIGN.md](DESIGN.md).
