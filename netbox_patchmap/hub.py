"""feedhub (github.com/Packetflow-be/feedhub): where this NetBox reads advisory data and automation reports.

- **Mirror:** with ``feedhub_url`` set, every advisory fetch goes to ``<feedhub>/v1/mirror/<host>/<path>`` instead
  of ``https://<host>/<path>``: the same bytes, so NetBox itself needs no internet access (an offline site reads
  a feedhub that is fed by bundles). feedhub says when it read the origin (``X-Feedhub-Fetched-At``): that is how
  old the advisory data is.
- **Events:** runs, items and syncs that sites reported to feedhub, pulled with a cursor (``/v1/events``) and
  turned into to-dos (todos.py).
"""
import datetime
import gzip
import json
import ssl
import urllib.parse
import urllib.request

from django.utils import timezone

from netbox.plugins import get_plugin_config

from . import __version__
from . import advisories as adv

__all__ = ('Hub', 'hub', 'import_fetcher')

UA = f'netbox-patchmap/{__version__}'


def _setting(name):
    return get_plugin_config('netbox_patchmap', name)


class Hub:
    def __init__(self, url, token, verify_tls=True, opener=None):
        self.url = url.rstrip('/')
        self.token = token
        self.verify_tls = verify_tls
        self.opener = opener or self._open

    def _open(self, url, headers, timeout):
        """(status, headers (lowercase), bytes); HTTP errors raise urllib.error.HTTPError."""
        ctx = None if self.verify_tls else ssl._create_unverified_context()
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # noqa: S310 (feedhub_url)
            data = r.read()
            h = {k.lower(): v for k, v in r.headers.items()}
        if h.get('content-encoding') == 'gzip':
            data = gzip.decompress(data)
        return r.status, h, data

    def _headers(self, extra=None):
        h = {'User-Agent': UA, 'Accept-Encoding': 'gzip', **(extra or {})}
        if self.token:
            h['Authorization'] = f'Bearer {self.token}'
        return h

    def mirror_url(self, url):
        p = urllib.parse.urlsplit(url)
        if p.scheme != 'https' or not p.hostname:
            raise ValueError(f'not an https URL: {url}')
        return f'{self.url}/v1/mirror/{p.hostname}{p.path or "/"}' + (f'?{p.query}' if p.query else '')

    def fetcher(self, freshness=None):
        """A drop-in for advisories.fetch that reads through the mirror; records X-Feedhub-Fetched-At per URL."""
        def fetch(url, timeout=120, headers=None, raw=False):
            _, h, data = self.opener(self.mirror_url(url), self._headers(headers), timeout)
            if freshness is not None and h.get('x-feedhub-fetched-at'):
                freshness[url] = h['x-feedhub-fetched-at']
            return data if raw else json.loads(data)
        return fetch

    def events(self, after=0, limit=500):
        _, _, data = self.opener(f'{self.url}/v1/events?after={int(after)}&limit={int(limit)}',
                                 self._headers({'Accept': 'application/json'}), 60)
        return json.loads(data)


def hub(opener=None):
    """The configured feedhub, or None."""
    url = _setting('feedhub_url')
    if not url:
        return None
    return Hub(url, _setting('feedhub_token') or '', _setting('feedhub_verify_tls'), opener)


def import_fetcher(freshness):
    """The fetcher for the advisory import: through feedhub's mirror when configured (feedhub_mirror), else the
    internet; either way it records when each URL's data was read."""
    h = hub()
    if h is not None and _setting('feedhub_mirror'):
        return h.fetcher(freshness)

    def fetch(url, timeout=120, headers=None, raw=False):
        data = adv.fetch(url, timeout=timeout, headers=headers, raw=raw)
        freshness[url] = timezone.now().astimezone(datetime.UTC).strftime('%Y-%m-%dT%H:%M:%SZ')
        return data
    return fetch
