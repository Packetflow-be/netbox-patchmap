from netbox.plugins import PluginConfig

__version__ = '0.1.0'


class StackConfig(PluginConfig):
    name = 'netbox_stack'
    verbose_name = 'Software stack'
    description = 'What runs where: software, versions and dependencies per device and VM'
    version = __version__
    author = 'Packetflow'
    base_url = 'stack'
    min_version = '4.7.0'
    max_version = '4.8.99'
    default_settings = {
        # An installation reported by automation (source ansible/api) is stale when not seen for this many days.
        'stale_days': 2,
    }

    def ready(self):
        super().ready()
        from . import widgets  # noqa: F401  (registers the dashboard widget)


config = StackConfig
