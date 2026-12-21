from netbox.plugins import PluginConfig

__version__ = '0.2.2'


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
        # Advisories (a system job, twice a day; manage.py patchmap_advisories by hand)
        'wid_feed': 'https://wid.cert-bund.de/.well-known/csaf/white/bsi-wid-white.json',
        'kev_feed': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        'github_advisories': True,
        'advisories_days': 90,  # the first import looks this far back
    }

    def ready(self):
        super().ready()
        from . import jobs, widgets  # noqa: F401  (register the system job and the dashboard widget)


config = PatchmapConfig
