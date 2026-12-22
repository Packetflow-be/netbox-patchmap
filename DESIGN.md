# Design

NetBox as the
place to see what runs where, at which version, depending on what, so advisories can be matched to hosts and
patching can be planned from it.

## Model

| Model | What | Notes |
|---|---|---|
| `Software` | a product: PostgreSQL, NetBox, FortiOS | vendor (`dcim.Manufacturer`), kind, `purl`, `cpe`, `eol_product` (endoflife.date), `advisory_match` (regex on product names in security advisories) |
| `Installation` | one software on one host at a version | device **or** virtual machine (a Pi, a firewall, a VM); `instance` tells two of the same apart; `depends_on` (other installations, any host); `services` (`ipam.Service`, its ports); `source` manual/ansible/api; `last_seen` |

| `Advisory`, `AdvisoryMatch` | an advisory; its verdict per installation | see the README |
| `Todo` | something a person has to do | one per channel + site + key; device or VM when known; from feedhub events, advisory matches or by hand |
| `ExpectedRun` | a unit that reports every so often | learned from runs that say `every`, or made by hand; a quiet one opens a to-do |

**feedhub and NetBox** (0.5.0): feedhub fetches and keeps (advisory data as published; automation reports as
received), NetBox judges and shows (matches, to-dos). NetBox pulls from feedhub, never the other way; feedhub holds
no NetBox token. The same plugin works on an air-gapped site against a feedhub fed by bundles. To-do updates by the
job don't write change records (system jobs run without a request); a person's edits do.

Versions are strings on the installation (no version objects): automation reports what it finds, and version
spread is computed (`versions.version_key` sorts 4.7.10 after 4.7.9 and ignores Debian epochs/revisions).

## Verdicts for known-exploited CVEs on distribution builds

Upstream version ranges can't judge a build that gets its fixes as backports, so a P1 match asks whoever knows the
build. All known-exploited CVEs of the match count: one *affected* makes the match *affected*, one without an answer
makes it *check*, one that is the distribution's makes it *distribution*; only then *fixed* or *not affected*.

| Build | Asked | Answers |
|---|---|---|
| Ubuntu package | Ubuntu's CVE API | its status for the release |
| Debian package | OSV's Debian record | the installed version against the fixed one |
| Debian, *unimportant* and no fix | the same | *distribution* |
| Proxmox kernel (`-pve`) | kernel.org's CVE record | *fixed*, *not affected* or *check*, never *affected* |

**Debian *unimportant*.** Debian ships no update for these, often because its binaries aren't hit (CVE-2026-123158:
only OpenSSH built with musl). But that reason is a note in Debian's tracker; the data in OSV still lists the
version as affected and only says *unimportant*. So not *not affected* (the data doesn't say it), not *check* (an open
P1 that no update will ever close), but *distribution*: Debian handles it, nothing to do here. The reason on the match
says "unimportant, no fix planned"; whoever disagrees sets the status, and it is kept.

**Proxmox kernels.** Neither Debian nor Ubuntu knows them, but `7.0.14-30-pve` is upstream 7.0.14 plus Proxmox's
patches, and kernel.org (the CNA for the kernel) publishes the first release with the fix per stable line. A base at
or past the fix of its own line has it. When the record doesn't name the line, only the mainline release with the
original fix counts: every later line starts from it. A base below the release that brought the bug in doesn't have
it, unless the record lists the bug as backported to that older line. An older base than the fix is *check*: Proxmox
may have backported it, and only its changelog says so. Records by other CNAs (most kernel CVEs before 2024) carry no
usable releases: *check*. This trusts Proxmox not to drop a stable fix or to take a buggy change early; it only
applies to the software that is the Linux kernel (slug `linux-kernel`, name or CPE), not to every `-pve` package.

Why not adopt an existing plugin (2026-12-20): `netbox_slm` (ICTU) has no dependencies, purl/CPE or advisory
fields and is tested on 4.6; the newer software-inventory plugins sit on NetBox Labs' Limited Use License
(custom objects), which bars running them for customers as a managed service.

## Next

1. **Collector**: an Ansible role that reports installations per host after each run: package facts plus
   a version command per service role (NetBox release file, `zabbix_server -V`, …), Python packages per virtual
   environment (0.8.0) and the
   dependencies the role knows (NetBox → PostgreSQL, Redis, Python). Upsert by (software, host, instance), set
   `last_seen`; never deletes, marks *removed*.
2. **Advisories** (done in 0.1.0): more CSAF providers; a Zabbix item for open P1s.
3. **End of life**: endoflife.date per `eol_product`, end-of-support dates on the overview.
4. **Patching**: patch schedules and version pins per host or software, read by the patch automation from NetBox;
   later, once the inventory shows what needs a decision.
5. **Other ecosystems**: npm and container images, where hosts run them (OSV has npm too).
