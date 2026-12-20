import re

__all__ = ('version_key',)


def version_key(version):
    """Sort key for version strings: 4.7.10 after 4.7.9, numbers before text, empty first.

    Debian/Ubuntu package versions work too: the epoch (2:) and the revision (-1ubuntu1) are ignored.
    """
    v = (version or '').strip()
    v = re.sub(r'^\d+:', '', v)
    v = v.split('-')[0] if re.match(r'^\d', v) else v
    parts = re.findall(r'\d+|[a-zA-Z]+', v)
    return tuple((0, int(p), '') if p.isdigit() else (1, 0, p.lower()) for p in parts)
