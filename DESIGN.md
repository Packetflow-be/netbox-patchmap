# Design

Part of Packetflow's vulnerability and patch management (vault `prj-vulnerability-management`): NetBox as the
place to see what runs where, at which version, depending on what, so advisories can be matched to hosts and
patching can be planned from it.

## Model

| Model | What | Notes |
|---|---|---|
| `Software` | a product: PostgreSQL, NetBox, FortiOS | vendor (`dcim.Manufacturer`), kind, `purl`, `cpe`, `eol_product` (endoflife.date), `advisory_match` (regex on advisory product names, as in infra `scripts/advisories.py`) |
| `Installation` | one software on one host at a version | device **or** virtual machine (a Pi, a firewall, a VM); `instance` tells two of the same apart; `depends_on` (other installations, any host); `services` (`ipam.Service`, its ports); `source` manual/ansible/api; `last_seen` |

Versions are strings on the installation (no version objects): automation reports what it finds, and version
spread is computed (`versions.version_key` sorts 4.7.10 after 4.7.9 and ignores Debian epochs/revisions).

Why not adopt an existing plugin (2026-12-20): `netbox_slm` (ICTU) has no dependencies, purl/CPE or advisory
fields and is tested on 4.6; the newer software-inventory plugins sit on NetBox Labs' Limited Use License
(custom objects), which bars running them for customers as a managed service.

## Next

1. **Collector**: an Ansible role (infra) that reports installations per host after each run: package facts plus
   a version command per service role (NetBox release file, venv `pip freeze`, `zabbix_server -V`, …) and the
   dependencies the role knows (NetBox → PostgreSQL, Redis, Python). Upsert by (software, host, instance), set
   `last_seen`; never deletes, marks *removed*.
2. **Advisories**: CSAF import and matching against installations (the engine of netbox-ot's PR #78, shared),
   KEV/EPSS priority, status per installation (affected / needs review / fixed / not affected), Zabbix item for
   open P1s.
3. **End of life**: endoflife.date per `eol_product`, end-of-support dates on the overview.
4. **Patching**: `patch_schedule` per host or software from NetBox (infra `packetflow.base.patch` reads the custom
   field today).
