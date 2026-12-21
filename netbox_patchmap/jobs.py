from netbox.jobs import JobRunner, system_job


@system_job(interval=720)
class AdvisoryImportJob(JobRunner):
    """Security advisories for the software in use, twice a day (netbox_patchmap.importer)."""

    class Meta:
        name = 'Patch map: advisory import'

    def run(self, *args, **kwargs):
        from .hub import import_fetcher
        from .importer import run
        from .todos import check_freshness, record_freshness, sync_advisories
        freshness = {}
        try:
            self.job.data = run(fetcher=import_fetcher(freshness), log=self.logger.info)
        finally:
            # What was read is recorded even when a later source failed: its age tells the to-do job
            record_freshness(freshness)
        self.job.data['to-dos'] = sync_advisories()
        check_freshness()


@system_job(interval=5)
class TodoJob(JobRunner):
    """To-dos: feedhub events, advisory matches, missed runs, stale data, Teams (netbox_patchmap.todos)."""

    class Meta:
        name = 'Patch map: to-dos'

    def run(self, *args, **kwargs):
        from .todos import run_all
        self.job.data = run_all(log_fn=self.logger.info)
