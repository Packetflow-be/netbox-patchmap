# Changelog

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
