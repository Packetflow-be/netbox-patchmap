from django import forms
from django.template.loader import render_to_string
from django.utils.translation import gettext_lazy as _

from extras.dashboard.utils import register_widget
from extras.dashboard.widgets import DashboardWidget, WidgetConfigForm


@register_widget
class SoftwareStackWidget(DashboardWidget):
    """Software in use with its versions: several versions of one product and stale reports first."""
    default_title = _('Software stack')
    description = _('Versions in use per software, version spread and stale reports (netbox-patchmap)')
    width = 4
    height = 4
    default_config = {'max_items': 10}

    class ConfigForm(WidgetConfigForm):
        max_items = forms.IntegerField(min_value=1, max_value=50, required=False, label=_('Rows'))

    def render(self, request):
        from .views import overview_context
        if not request.user.has_perm('netbox_patchmap.view_installation'):
            return render_to_string('netbox_patchmap/widgets/stack.html', {'denied': True})
        ctx = overview_context(request.user)
        ctx['rows'] = ctx['rows'][:self.config.get('max_items') or 10]
        return render_to_string('netbox_patchmap/widgets/stack.html', ctx, request=request)
