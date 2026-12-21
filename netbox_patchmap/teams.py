"""Teams: an Adaptive Card to a Teams Workflow webhook ("Post to a channel when a webhook request is received")."""
import json
import urllib.request

from . import __version__

__all__ = ('card', 'post')

UA = f'netbox-patchmap/{__version__}'
CARD_MAX = 25


def _plain(text):
    """No markdown links of the sender's making: [, ], ( and ) are escaped."""
    return ''.join('\\' + c if c in '[]()' else c for c in text)


def _fact(todo, link, resolved):
    title = todo.priority.upper() + (f' {_plain(todo.host)}' if todo.host else '')
    text = _plain(todo.title)
    url = link(todo)
    if url.startswith(('https://', 'http://')):
        text = f'[{text}]({url})'
    if todo.action and not resolved:
        text += f'  \nTo do: {_plain(todo.action)}'
    return {'title': title, 'value': text}


def card(title, todos, link, resolved=False):
    urgent = not resolved and any(t.priority == 'p1' for t in todos)
    facts = [_fact(t, link, resolved) for t in todos[:CARD_MAX]]
    if len(todos) > CARD_MAX:
        facts.append({'title': '…', 'value': f'{len(todos) - CARD_MAX} more in NetBox'})
    body = [{'type': 'TextBlock', 'size': 'Medium', 'weight': 'Bolder', 'wrap': True, 'text': title,
             'color': 'Good' if resolved else ('Attention' if urgent else 'Default')},
            {'type': 'FactSet', 'facts': facts}]
    content = {'$schema': 'http://adaptivecards.io/schemas/adaptive-card.json', 'type': 'AdaptiveCard',
               'version': '1.4', 'body': body}
    return {'type': 'message',
            'attachments': [{'contentType': 'application/vnd.microsoft.card.adaptive', 'content': content}]}


def post(url, payload, timeout=30):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method='POST',
                                 headers={'Content-Type': 'application/json', 'User-Agent': UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (the webhook from the settings)
        return r.status
