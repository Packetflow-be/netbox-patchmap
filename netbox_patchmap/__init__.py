from netbox.plugins import PluginConfig

__version__ = '0.8.0'


class PatchmapConfig(PluginConfig):
    name = 'netbox_patchmap'
    verbose_name = 'Patch map'
    description = 'What runs where: software, versions and dependencies per device and VM'
    version = __version__
    author = 'Packetflow'
    base_url = 'patchmap'
    min_version = '4.7.0'
    max_version = '4.8.99'
    default_settings = {
        # An installation reported by automation (source ansible/api) is stale when not seen for this many days.
        'stale_days': 2,
        # May automation set the platform of a virtual machine to the OS it finds there? The collector asks this
        # (GET /api/plugins/patchmap/settings/) before it changes a VM; its account also needs change permission.
        'vm_platforms': False,
        # Advisories (a system job, twice a day; manage.py patchmap_advisories by hand)
        'wid_feed': 'https://wid.cert-bund.de/.well-known/csaf/white/bsi-wid-white.json',
        'kev_feed': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        'github_advisories': True,
        'advisories_days': 90,  # the first import looks this far back
        # English first: German advisories (CERT-Bund WID) get an English title and summary, the German original
        # kept below it. False keeps the publisher's text as it is.
        'english_advisories': True,
        # Python packages (reported per virtual environment) are judged on OSV's PyPI database, downloaded whole and
        # matched here: no package list leaves NetBox. '' = don't. With feedhub: make it a source there.
        'osv_pypi': 'https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip',
        # Vendor bulletins as RSS or Atom: [{'name': 'Fortinet PSIRT', 'url': '...', 'software': ['fortios']}].
        # An item with a CSAF document (Fortinet links one) is judged on its version ranges; any other item that
        # names software in use (advisory_match or the software's name) is a match to check. 'software' (slugs)
        # limits what a feed can match.
        'feeds': [],
        # feedhub (github.com/Packetflow-be/feedhub): advisory data through its mirror, to-dos from its events
        'feedhub_url': '',             # e.g. https://feed.internal.example.com; empty = no feedhub
        'feedhub_token': '',           # a feedhub token with read: [events, mirror] for this site
        'feedhub_verify_tls': True,
        'feedhub_mirror': True,        # False: advisories straight from the internet, only events from feedhub
        # To-dos (a system job every 5 minutes)
        'advisory_max_age_days': 3,    # older advisory data opens a to-do
        'todo_keep_days': 180,         # done to-dos are deleted after this long
        'netbox_url': '',              # links in Teams cards, e.g. https://netbox.example.com
        # Teams cards: [{'webhook_url': ..., 'channels': ['runs', 'patching', 'advisories', 'patchmap'] or None
        # for all, 'immediate': 'p2', 'digest': 'p3', 'digest_at': '07:00', 'resolved': True, 'title': ...}]
        'notifications': [],
    }

    def ready(self):
        super().ready()
        from . import jobs, signals, widgets  # noqa: F401  (system job, platform signals, dashboard widget)


config = PatchmapConfig
