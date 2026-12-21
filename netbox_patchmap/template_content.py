"""An "Open to-dos" panel on device and VM pages (when the host has any)."""
from netbox.plugins import PluginTemplateExtension

from .choices import TodoStatusChoices
from .models import Todo


class HostTodos(PluginTemplateExtension):
    field = None

    def right_page(self):
        obj = self.context['object']
        user = self.context['request'].user
        if not user.has_perm('netbox_patchmap.view_todo'):
            return ''
        qs = Todo.objects.restrict(user, 'view').filter(status=TodoStatusChoices.OPEN, **{self.field: obj})
        count = qs.count()
        if not count:
            return ''
        return self.render('netbox_patchmap/inc/host_todos.html', extra_context={
            'todos': qs.order_by('priority', '-last_seen')[:10], 'count': count, 'field': f'{self.field}_id'})


class DeviceTodos(HostTodos):
    models = ['dcim.device']
    field = 'device'


class VirtualMachineTodos(HostTodos):
    models = ['virtualization.virtualmachine']
    field = 'virtual_machine'


template_extensions = [DeviceTodos, VirtualMachineTodos]
