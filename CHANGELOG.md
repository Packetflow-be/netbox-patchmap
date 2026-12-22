# Changelog

## 0.8.0 (2026-12-22)

**Python packages.** The distribution patches its own packages; what `pip` put in a virtual environment, nobody did.

- **Reported as a set:** `POST /api/plugins/patchmap/packages/` with `{device | virtual_machine: id, environments:
  {path: {package: version}}}` (infra v0.6.38 does it). Kept as installations with the new field `ecosystem`
  (`pypi`) and the environment as instance; what is no longer reported becomes *removed*. Needs add on software and
  add/change on installations. The instance field takes 200 characters now.
- **Judged on OSV:** the whole PyPI database (`osv_pypi`, ~40 MB, `''` = off) is downloaded, through feedhub when
  configured, and matched in NetBox: no package list leaves it. It names exact versions, so a match is *affected*,
  never *check*. Records that are aliases of each other count once (GHSA before PYSEC); withdrawn ones don't count.
  When it can't be read, the other sources still are and the matches stay as they were.
- **Page *Python packages*** and a card on each host's *Software* tab: the packages with open advisories, with the
  version that fixes them; all others folded per environment. The search looks through both.
- **One to-do per package and version**, not per advisory: update to the version that fixes them all. No to-do while
  there is no fixed version, unless it is known exploited (P1).
- The overview and the menu's lists leave packages out (filter `is_package`); the API lists have them.

## 0.7.0 (2026-12-22)

Setting `vm_platforms` (default `False`): may automation set a virtual machine's platform to the OS it finds there?
The collector reads it at `GET /api/plugins/patchmap/settings/` (needs view permission on installations) before it
changes a VM (infra v0.6.37). Its account also needs change permission on virtual machines.

## 0.6.0 (2026-12-21)

**Answers for two known-exploited (P1) cases that always stayed *check*.**

- **Proxmox kernels** (`7.0.14-30-pve`): no distribution answers for them, so the import reads kernel.org's own CVE
  record (`cveawg.mitre.org`). The upstream release the kernel is based on, at or past the fix of its stable line (or
  past the mainline fix): *fixed*; older than the release that brought the bug in: *not affected*; anything else
  (older than the fix, a line the record doesn't name, a record by another organisation or without releases, no
  answer): *check*. Never *affected*: Proxmox backports fixes. Every known-exploited CVE of the match must have an
  answer.
- **Debian's *unimportant* CVEs without a fix** are *Distribution package* instead of *check*: Debian doesn't treat
  them as a security issue for its build and plans no update.
- **Reason:** a match shows why the import gave its status, per CVE ("kernel.org: fixed in 7.0.13, this kernel is
  7.0.14"), on its page, in the API (`reason`, read-only), as an optional table column and in the to-do. Empty once a
  person has reviewed the match. Migration 0007.

With feedhub: needs 0.2.1, which relays `cveawg.mitre.org`; with 0.2.0 those kernels stay *check*. Without feedhub,
NetBox needs outbound HTTPS to that host.

## 0.5.1 (2026-12-21)

**English first.** CERT-Bund WID publishes its advisories in German only. A German CSAF document (`document.lang`
`de-…`) now gets an English title and summary: "Linux Kernel: Multiple vulnerabilities allow denial of service",
"A local attacker can exploit a vulnerability in sudo. Impact: privilege escalation." Translated by BSI's fixed
wording (attacker, one or more vulnerabilities, impact classes), with no translation service: offline sites get the
same text. The German original stays at the end of the summary. `english_advisories: False` keeps the publisher's
text. Migration 0006 converts the WID advisories already imported (text only); open to-dos take the new text on
their next run.

## 0.5.0 (2026-12-21)

**feedhub as the source, NetBox as the screen.** With [feedhub](https://github.com/Packetflow-be/feedhub) 0.2.0
(`feedhub_url`, `feedhub_token`):

- **Advisory data through feedhub's mirror:** every fetch of the import (WID, KEV, EPSS, GitHub, Ubuntu, OSV,
  vendor feeds and the CSAF documents they link) goes to `<feedhub>/v1/mirror/<host>/<path>`: the same bytes, so
  NetBox needs no internet access, and an offline site's NetBox reads a feedhub fed by bundles. `feedhub_mirror:
  False` keeps fetching from the internet while still taking events from feedhub.
- **Advisory data as of:** when each source was read at the origin (feedhub's `X-Feedhub-Fetched-At`, else the
  time of the import) is recorded per import and shown on the overview and the widget; data older than
  `advisory_max_age_days` (3) opens a to-do.
- **To-dos** (new models `Todo`, `ExpectedRun`; migration 0005): one per problem (channel + site + key), on the
  device or VM it is about. From feedhub's events every 5 minutes (system job *Patch map: to-dos*): items open,
  update and close; a sync closes what its source no longer reports; a failed run opens `<unit>`, an Ansible run
  one to-do per failed host, the next good run closes them; a run that says how often it runs (`every`) becomes an
  expected run, and a quiet one opens `<unit>/missed`. Open advisory matches become one to-do per site, advisory,
  software and version (closing when the match is fixed, not affected or reviewed). The plugin's own: advisory
  data too old, feedhub unreachable (30 min), events lost. Done to-dos go after `todo_keep_days` (180).
- **Where:** *Software → To-dos* and *Expected runs* (lists, filters, bulk edit; to-dos by hand too), an *Open
  to-dos* panel on devices and VMs, the dashboard widget **To-dos**, search, REST API (`todos/`, `expected-runs/`).
- **Teams** (`notifications`): per rule a card at once for urgent new to-dos, a daily digest and resolved ones;
  links to NetBox with `netbox_url`. (This replaces feedhub 0.1.0's cards.)
- `manage.py patchmap_advisories` uses the same fetcher and records freshness.

## 0.4.1 (2026-12-21)

Software that comes into use after the first import (a platform just linked, a device just added, a new catalog
entry) missed the WID advisories published before it: the import only reads what changed since the last run. Now
software whose first active installation is younger than `advisories_days` also gets the WID advisories published
within that look-back, once per run until it is older (stored advisories aren't fetched again).

## 0.4.0 (2026-12-21)

**Installations from platforms.** A software can name a platform family (`Software.platform`, field *Platform
family*): every device and virtual machine on that platform or below it runs the software. NetBox platforms nest
family > release line > exact version (FortiOS > FortiOS 7.4 > FortiOS 7.4.9); a host on an exact-version platform
gets that version, a host on the family or a line gets none (its advisories are *check*). These installations have
the new source *Platform*; an installation from automation or a person on the same host wins. A host that leaves the
family, or a software that loses its platform, makes them *removed*. They follow at once when a device, VM or
software is saved (the advisories of what changed are judged again) and with every advisory import. API: `platform`
on software, filters `platform` (slug) and `platform_id`. Migration 0004.

## 0.3.0 (2026-12-21)

Vendor bulletins from **RSS and Atom feeds** (`feeds` setting), next to WID and GitHub (source *Feed*):
- An item that links a CSAF document (Fortinet's PSIRT feed does, `csaf:link`) is judged on the document's
  products and version ranges, like WID; an item without one that names software in use (its `advisory_match`, or
  its name as a whole word) becomes a match to *check*. CVEs, CVSS and severity are read from the text; KEV/EPSS
  as before. `software: [slugs]` limits what a feed can match. A feed that cannot be read is logged and skipped.
- Version ranges: intervals with a lower and an upper bound (`FortiOS/>=7.4.0|<=7.4.8`, `vers:…/>=1|<2`), exact
  versions and Fortinet's `7.4 all versions` (the whole line). A lone lower bound is still ignored (GitHub's
  `>= 4.7.0, < 4.7.8` arrives split). **No more *fixed* on a guess**: when a match isn't affected but one of its
  ranges could not be read, it is *check* (this can turn some earlier *fixed* WID matches into *check*).

## 0.2.2 (2026-12-21)

- A package whose installed version no longer is in any repository (origin `local`: the host is behind) is judged
  by its version string, so an outdated Ubuntu package counts as a distribution build again.
- A Debian CVE without a fix in the release and urgency *unimportant* is *check*, not *affected*: Debian doesn't
  treat it as a security issue for its build; a person decides (and the decision is kept).

## 0.2.1 (2026-12-21)

The WID feed (~50 MB of JSON) is read one entry at a time instead of parsed whole: the import's peak memory drops
by about a third. A manual import next to a busy NetBox on a 4 GB VM ran it out of memory.

## 0.2.0 (2026-12-21)

Distribution packages are judged by the distribution, not by upstream version ranges (backports made those lie):
- Installations record the package, its full version, the source package, the origin (repository host) and the
  distribution and codename (the collector fills them).
- A package from the distribution's archive (ubuntu.com, debian.org) gets status **Distribution package**: fixes
  come with the nightly patching; it isn't counted as open. A P1 (known exploited) one asks the distribution about
  this exact version: Ubuntu's CVE API per release, Debian through OSV with a dpkg version comparison
  (affected / fixed / not affected; unknown stays check).
- Packages from other repositories (vendor, PGDG, …) are judged on upstream versions as before.

## 0.1.0 (2026-12-20)

First version: `Software` and `Installation` (device or VM, version, instance, depends on, services, source,
last seen), the **Software** tab on devices and VMs (dependency tree with versions, other hosts, stale), the
overview page, the **Software stack** dashboard widget, REST API, search. Advisories: CERT-Bund WID CSAF and GitHub
advisories for the software in use, judged per installation with KEV/EPSS priority, a system job twice a day.
NetBox 4.7.
