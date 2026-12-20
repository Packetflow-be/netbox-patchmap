from netbox.search import SearchIndex

from .models import Installation, Software


class SoftwareIndex(SearchIndex):
    model = Software
    fields = (
        ('name', 100),
        ('slug', 110),
        ('purl', 300),
        ('cpe', 300),
        ('description', 500),
        ('comments', 5000),
    )
    display_attrs = ('manufacturer', 'kind', 'description')


class InstallationIndex(SearchIndex):
    model = Installation
    fields = (
        ('version', 200),
        ('instance', 200),
        ('description', 500),
        ('comments', 5000),
    )
    display_attrs = ('software', 'version', 'device', 'virtual_machine', 'status')


indexes = (SoftwareIndex, InstallationIndex)
