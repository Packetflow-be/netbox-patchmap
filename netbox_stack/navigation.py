from django.utils.translation import gettext_lazy as _

from netbox.plugins import PluginMenu, PluginMenuButton, PluginMenuItem


def _buttons(model):
    return (
        PluginMenuButton(
            link=f'plugins:netbox_stack:{model}_add', title=_('Add'), icon_class='mdi mdi-plus-thick',
            permissions=[f'netbox_stack.add_{model}'],
        ),
        PluginMenuButton(
            link=f'plugins:netbox_stack:{model}_bulk_import', title=_('Import'), icon_class='mdi mdi-upload',
            permissions=[f'netbox_stack.add_{model}'],
        ),
    )


menu = PluginMenu(
    label=_('Software'),
    icon_class='mdi mdi-layers-triple',
    groups=(
        (_('Software stack'), (
            PluginMenuItem(
                link='plugins:netbox_stack:overview', link_text=_('Overview'),
                permissions=['netbox_stack.view_installation'],
            ),
            PluginMenuItem(
                link='plugins:netbox_stack:installation_list', link_text=_('Installations'),
                permissions=['netbox_stack.view_installation'], buttons=_buttons('installation'),
            ),
            PluginMenuItem(
                link='plugins:netbox_stack:software_list', link_text=_('Software'),
                permissions=['netbox_stack.view_software'], buttons=_buttons('software'),
            ),
        )),
    ),
)
