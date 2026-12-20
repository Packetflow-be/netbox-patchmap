from netbox.jobs import JobRunner, system_job


@system_job(interval=720)
class AdvisoryImportJob(JobRunner):
    """Security advisories for the software in use, twice a day (netbox_patchmap.importer)."""

    class Meta:
        name = 'Patch map: advisory import'

    def run(self, *args, **kwargs):
        from .importer import run
        self.job.data = run(log=self.logger.info)
