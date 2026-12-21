# Changelog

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
