"""Platform installations follow a host's platform at once (the import job does all hosts twice a day)."""
from django.db.models.signals import post_save
from django.dispatch import receiver

from dcim.models import Device
from virtualization.models import VirtualMachine

from .models import Software


@receiver(post_save, sender=Device)
@receiver(post_save, sender=VirtualMachine)
def host_saved(sender, instance, raw=False, **kwargs):
    if raw or not Software.objects.filter(platform__isnull=False).exists():
        return
    from .platforms import sync_host
    sync_host(instance)


@receiver(post_save, sender=Software)
def software_saved(sender, instance, raw=False, **kwargs):
    if raw:
        return
    from .platforms import rematch_touched, sync
    _, touched = sync(software=[instance])
    rematch_touched(touched)
