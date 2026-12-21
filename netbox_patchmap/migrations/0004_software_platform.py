from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):

    dependencies = [
        # Pinned to NetBox 4.7.0's migrations (the oldest supported release), not the generating release's
        ('dcim', '0250_cooling_infrastructure'),
        ('netbox_patchmap', '0003_distribution'),
    ]

    operations = [
        migrations.AddField(
            model_name='software',
            name='platform',
            field=models.ForeignKey(
                blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL,
                related_name='patchmap_software', to='dcim.platform',
                help_text='Devices and VMs on this platform or below it run this software: an installation per host, '
                          'its version from the exact-version platform (e.g. FortiOS > FortiOS 7.4 > FortiOS 7.4.9)',
            ),
        ),
    ]
