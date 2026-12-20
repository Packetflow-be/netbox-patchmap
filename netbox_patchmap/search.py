from netbox.search import SearchIndex

from .models import Advisory, Installation, Software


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


class AdvisoryIndex(SearchIndex):
    model = Advisory
    fields = (
        ('identifier', 100),
        ('title', 300),
        ('summary', 5000),
    )
    display_attrs = ('severity', 'published', 'title')


indexes = (SoftwareIndex, InstallationIndex, AdvisoryIndex)
