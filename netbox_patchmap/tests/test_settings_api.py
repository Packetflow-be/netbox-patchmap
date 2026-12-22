from django.conf import settings
from django.test import override_settings
from django.urls import reverse

from utilities.testing import APITestCase


class SettingsAPITest(APITestCase):
    url = reverse('plugins-api:netbox_patchmap-api:settings')

    def get(self):
        return self.client.get(self.url, **self.header)

    def test_needs_permission(self):
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.assertEqual(self.get().status_code, 403)

    def test_the_switch(self):
        self.add_permissions('netbox_patchmap.view_installation')
        self.assertEqual(self.get().json(), {'vm_platforms': False})  # off unless somebody turns it on
        config = {**settings.PLUGINS_CONFIG,
                  'netbox_patchmap': {**settings.PLUGINS_CONFIG['netbox_patchmap'], 'vm_platforms': True}}
        with override_settings(PLUGINS_CONFIG=config):
            self.assertEqual(self.get().json(), {'vm_platforms': True})

    def test_read_only(self):
        self.add_permissions('netbox_patchmap.view_installation')
        r = self.client.post(self.url, {'vm_platforms': True}, format='json', **self.header)
        self.assertEqual(r.status_code, 405)
