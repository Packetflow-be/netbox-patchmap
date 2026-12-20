"""Dependency trees: what a host runs and what each installation needs, with versions."""
from .models import Installation

__all__ = ('MAX_DEPTH', 'dependency_rows', 'host_rows')

MAX_DEPTH = 8
RELATED = ('software', 'device', 'virtual_machine')


def _load(ids, relation):
    """All installations reachable from ids over relation (depends_on or required_by), with their edges."""
    nodes, edges, todo = {}, {}, set(ids)
    while todo:
        batch = Installation.objects.filter(pk__in=todo).select_related(*RELATED).prefetch_related(
            f'{relation}__software', f'{relation}__device', f'{relation}__virtual_machine')
        todo = set()
        for inst in batch:
            nodes[inst.pk] = inst
            nxt = sorted(getattr(inst, relation).all(), key=lambda i: (i.software.name, i.instance))
            edges[inst.pk] = [n.pk for n in nxt]
            for n in nxt:
                nodes.setdefault(n.pk, n)
                if n.pk not in edges:
                    todo.add(n.pk)
    return nodes, edges


def _walk(root, nodes, edges, host, rows, depth=0, path=()):
    inst = nodes[root]
    cycle = root in path
    rows.append({
        'installation': inst,
        'depth': depth,
        'remote': host is not None and inst.host != host,
        'cycle': cycle,
    })
    if cycle or depth >= MAX_DEPTH:
        return
    for child in edges.get(root, []):
        _walk(child, nodes, edges, host, rows, depth + 1, path + (root,))


def host_rows(host, queryset=None):
    """Rows for a host's stack: each installation nobody else on the host needs, then its dependencies indented.

    A dependency on another host is shown (remote) with what it needs in turn.
    """
    queryset = queryset if queryset is not None else Installation.objects.all()
    own = list(queryset.filter(**{_host_field(host): host}).values_list('pk', flat=True))
    nodes, edges = _load(own, 'depends_on')
    needed_here = {child for parent in own for child in edges.get(parent, []) if child in own}
    roots = sorted((pk for pk in own if pk not in needed_here),
                   key=lambda pk: (nodes[pk].software.name, nodes[pk].instance))
    rows = []
    for pk in roots:
        _walk(pk, nodes, edges, host, rows)
    return _with_advisories(rows)


def dependency_rows(installation, relation='depends_on'):
    """Rows below an installation: what it depends on (or, with relation='required_by', what needs it)."""
    nodes, edges = _load([installation.pk], relation)
    rows = []
    for child in edges.get(installation.pk, []):
        _walk(child, nodes, edges, installation.host, rows)
    return _with_advisories(rows)


def _with_advisories(rows):
    """Open advisory matches per row: count and the highest priority."""
    from .choices import MatchStatusChoices
    from .models import AdvisoryMatch
    ids = [r['installation'].pk for r in rows]
    found = {}
    for iid, prio in AdvisoryMatch.objects.filter(installation_id__in=ids, status__in=MatchStatusChoices.OPEN) \
            .values_list('installation_id', 'priority'):
        n, top = found.get(iid, (0, 'p9'))
        found[iid] = (n + 1, min(top, prio))
    for r in rows:
        r['open'], r['priority'] = found.get(r['installation'].pk, (0, ''))
    return rows


def _host_field(host):
    return 'device' if host._meta.model_name == 'device' else 'virtual_machine'
