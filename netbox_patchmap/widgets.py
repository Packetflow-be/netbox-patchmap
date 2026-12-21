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


@register_widget
class TodoWidget(DashboardWidget):
    """Open to-dos, most urgent first: failed and missed runs, patching problems, open advisories."""
    default_title = _('To-dos')
    description = _('Open to-dos by priority: runs, patching, advisories (netbox-patchmap)')
    width = 4
    height = 4
    default_config = {'max_items': 8, 'channels': []}

    class ConfigForm(WidgetConfigForm):
        max_items = forms.IntegerField(min_value=1, max_value=50, required=False, label=_('Rows'))
        channels = forms.MultipleChoiceField(required=False, label=_('Channels (none: all)'), choices=(
            ('runs', 'runs'), ('patching', 'patching'), ('advisories', 'advisories'), ('patchmap', 'patchmap'),
            ('manual', 'manual')))

    def render(self, request):
        from django.utils import timezone

        from netbox.plugins import get_plugin_config

        from .choices import TodoPriorityChoices, TodoStatusChoices
        from .models import Todo
        from .todos import data_as_of
        if not request.user.has_perm('netbox_patchmap.view_todo'):
            return render_to_string('netbox_patchmap/widgets/todos.html', {'denied': True})
        qs = Todo.objects.restrict(request.user, 'view').filter(status=TodoStatusChoices.OPEN)
        if self.config.get('channels'):
            qs = qs.filter(channel__in=self.config['channels'])
        as_of, _sources = data_as_of()
        ctx = {
            'counts': [(p, qs.filter(priority=p).count()) for p in TodoPriorityChoices.values()],
            'total': qs.count(),
            'todos': qs.select_related('device', 'virtual_machine').order_by('priority', '-last_seen')
            [:self.config.get('max_items') or 8],
            'data_as_of': as_of,
            'data_stale': bool(as_of and (timezone.now() - as_of).days >= get_plugin_config(
                'netbox_patchmap', 'advisory_max_age_days')),
        }
        return render_to_string('netbox_patchmap/widgets/todos.html', ctx, request=request)
