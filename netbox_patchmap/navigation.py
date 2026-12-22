from django.utils.text import format_lazy
from django.utils.translation import gettext_lazy as _

from netbox.plugins import PluginMenu, PluginMenuButton, PluginMenuItem


def _buttons(model):
    return (
        PluginMenuButton(
            link=f'plugins:netbox_patchmap:{model}_add', title=_('Add'), icon_class='mdi mdi-plus-thick',
            permissions=[f'netbox_patchmap.add_{model}'],
        ),
        PluginMenuButton(
            link=f'plugins:netbox_patchmap:{model}_bulk_import', title=_('Import'), icon_class='mdi mdi-upload',
            permissions=[f'netbox_patchmap.add_{model}'],
        ),
    )


def _without_packages(item):
    """Language packages have a page of their own; the lists behind these items hold them too."""
    item.url = format_lazy('{}?is_package=false', item.url)
    return item


menu = PluginMenu(
    label=_('Software'),
    icon_class='mdi mdi-layers-triple',
    groups=(
        (_('Software stack'), (
            PluginMenuItem(
                link='plugins:netbox_patchmap:overview', link_text=_('Overview'),
                permissions=['netbox_patchmap.view_installation'],
            ),
            _without_packages(PluginMenuItem(
                link='plugins:netbox_patchmap:installation_list', link_text=_('Installations'),
                permissions=['netbox_patchmap.view_installation'], buttons=_buttons('installation'),
            )),
            _without_packages(PluginMenuItem(
                link='plugins:netbox_patchmap:software_list', link_text=_('Software'),
                permissions=['netbox_patchmap.view_software'], buttons=_buttons('software'),
            )),
            PluginMenuItem(
                link='plugins:netbox_patchmap:packages', link_text=_('Python packages'),
                permissions=['netbox_patchmap.view_installation'],
            ),
        )),
        (_('To-dos'), (
            PluginMenuItem(
                link='plugins:netbox_patchmap:todo_list', link_text=_('To-dos'),
                permissions=['netbox_patchmap.view_todo'],
                buttons=(PluginMenuButton(link='plugins:netbox_patchmap:todo_add', title=_('Add'),
                                          icon_class='mdi mdi-plus-thick', permissions=['netbox_patchmap.add_todo']),),
            ),
            PluginMenuItem(
                link='plugins:netbox_patchmap:expectedrun_list', link_text=_('Expected runs'),
                permissions=['netbox_patchmap.view_expectedrun'], buttons=_buttons('expectedrun'),
            ),
        )),
        (_('Advisories'), (
            PluginMenuItem(
                link='plugins:netbox_patchmap:advisorymatch_list', link_text=_('Open on installations'),
                permissions=['netbox_patchmap.view_advisorymatch'],
            ),
            PluginMenuItem(
                link='plugins:netbox_patchmap:advisory_list', link_text=_('Advisories'),
                permissions=['netbox_patchmap.view_advisory'],
            ),
        )),
    ),
)
