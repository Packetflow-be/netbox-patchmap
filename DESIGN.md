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

Why not adopt an existing plugin (2026-12-20): `netbox_slm` (ICTU) has no dependencies, purl/CPE or advisory
fields and is tested on 4.6; the newer software-inventory plugins sit on NetBox Labs' Limited Use License
(custom objects), which bars running them for customers as a managed service.

## Next

1. **Collector**: an Ansible role that reports installations per host after each run: package facts plus
   a version command per service role (NetBox release file, venv `pip freeze`, `zabbix_server -V`, …) and the
   dependencies the role knows (NetBox → PostgreSQL, Redis, Python). Upsert by (software, host, instance), set
   `last_seen`; never deletes, marks *removed*.
2. **Advisories** (done in 0.1.0): more CSAF providers; a Zabbix item for open P1s.
3. **End of life**: endoflife.date per `eol_product`, end-of-support dates on the overview.
4. **Patching**: patch schedules per host or software, read by the patch automation from NetBox.
