# netbox-stack

What runs where, in NetBox: the software on each device and virtual machine, its version, and what it depends on
(on the same host or another), with versions all the way down.

| Page | Shows |
|---|---|
| **Software** tab on every device and VM | the host's stack as a tree: NetBox 4.7.7 → Django 6.1.4 → Python 3.14.4, PostgreSQL 18.7 (18/main), Redis 8.0.5; a dependency on another host shows that host; *stale* when automation stopped reporting it |
| **Software → Overview** | per software the versions in use (newest green, older orange), on how many hosts, how many stale; recent changes |
| **Software** (list, detail) | products: vendor, kind, package URL, CPE, endoflife.date id, advisory regex; versions in use; where it runs |
| **Installations** (list, detail) | one software on one host: version, instance, status, depends on / required by (trees), services (ports), source, last seen |
| Dashboard widget **Software stack** | versions in use per software, spread and stale first |

Installations are meant to be reported by automation (source `ansible` or `api`, `last_seen` set on every run);
manual ones never go stale. REST API under `/api/plugins/stack/` (`software/`, `installations/`), filterable by
`device`, `virtual_machine`, `software`, `version`, `status`, `source`, `stale`, `depends_on_id`, `required_by_id`.

## Install

```
pip install git+https://github.com/Packetflow-be/netbox-stack.git@v0.1.0
```

```python
PLUGINS = ['netbox_stack']
PLUGINS_CONFIG = {'netbox_stack': {'stale_days': 2}}  # days without a report before an automated record is stale
```

Then `manage.py migrate`. NetBox 4.7 (4.8 untested).

## Development

Tests run against a NetBox checkout (CI: 4.7.0, the newest 4.7 and NetBox's development branch):
`manage.py test netbox_stack`, `makemigrations netbox_stack --check --dry-run` with `DEVELOPER=True`, `ruff check .`.
The design and what comes next: [DESIGN.md](DESIGN.md).
