from django.core.management.base import BaseCommand

from netbox_patchmap.hub import import_fetcher
from netbox_patchmap.importer import run
from netbox_patchmap.todos import record_freshness, sync_advisories


class Command(BaseCommand):
    help = 'Import security advisories for the software in use and judge them against its installations'

    def add_arguments(self, parser):
        parser.add_argument('--days', type=int, default=None,
                            help='First import: how far back (by publication date); default the plugin setting')

    def handle(self, *args, **options):
        freshness = {}
        try:
            result = run(fetcher=import_fetcher(freshness), log=self.stdout.write, days=options['days'])
        finally:
            record_freshness(freshness)
        sync_advisories()
        self.stdout.write(self.style.SUCCESS(f"{result['advisories']} advisories, {result['matches']} matches"))
