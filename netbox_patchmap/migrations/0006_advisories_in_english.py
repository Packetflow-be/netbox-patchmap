"""English first for the WID advisories imported before 0.5.1 (their title and summary were stored in German).

Text only, no network: the German original stays at the end of the summary. Skipped when english_advisories is
False. Open to-dos take the new text on the next to-do run (every 5 minutes).
"""
from django.db import migrations


def forwards(apps, schema_editor):
    from netbox.plugins import get_plugin_config

    from netbox_patchmap.english import english
    if not get_plugin_config('netbox_patchmap', 'english_advisories', True):
        return
    Advisory = apps.get_model('netbox_patchmap', 'Advisory')
    for a in Advisory.objects.filter(source='wid').only('pk', 'title', 'summary').iterator():
        title, summary = english(a.title, a.summary)
        if (title, summary) != (a.title, a.summary):
            Advisory.objects.filter(pk=a.pk).update(title=title, summary=summary)


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_patchmap', '0005_todos'),
    ]

    operations = [
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]
