"""English first for German advisories (CERT-Bund WID publishes in German only).

WID titles and summaries follow BSI's fixed pattern: "<product>: Mehrere Schwachstellen ermöglichen <impact>" and
"Ein <attacker> Angreifer kann <eine Schwachstelle | mehrere Schwachstellen> in <product> ausnutzen, um
<impacts>." The wording of the impacts varies (and has typos), so they are recognised by keyword into BSI's impact
classes, not translated word by word. Pure functions, no network: offline sites get the same text. The German
original stays below the English summary.
"""
import re

__all__ = ('ORIGINAL', 'english', 'is_german')

ORIGINAL = 'CERT-Bund original (German):'

# (class, pattern) checked per clause, in this order. Code execution with rights comes before privilege escalation:
# "Programmcode mit Administratorrechten auszuführen" is code execution, not an escalation.
CODE = [
    (r'(code|befehle)\w*\s+(mit\s+administratorrechten|als\s+root)|mit\s+administratorrechten\s+auszuf',
     'code execution with administrator rights'),
    (r'(code|befehle)\w*\s+mit\s+benutzerrechten|mit\s+benutzerrechten\s+auszuf', 'code execution with user rights'),
    (r'mit\s+den\s+rechten\s+des\s+dienstes', "code execution with the service's rights"),
    (r'code|befehle\s+als', 'code execution'),
]
IMPACTS = [
    ('privilege escalation',
     r'privileg|rechte|berechtigung|root|administrator'),
    ('denial of service', r'denial|\bdos\b|abstürz|absturz'),
    ('information disclosure',
     r'offenleg|offenzuleg|offenlegung|auszulesen|auslesen|ausspäh|preiszugeben|preisgabe|stehlen|vertraulich'),
    ('security bypass', r'umgeh|umgangen'),
    ('cross-site scripting', r'cross[\s-]*site'),
    ('SQL injection', r'sql[\s-]*injection'),
    ('spoofing', r'spoofing|falsche\s+informationen|vortäusch'),
    ('memory corruption',
     r'speicher\w*\s*(zu\s+)?beschädig|speicherbeschädig|speicher\w*fehler|beschädigung\s+des\s+speicher'),
    ('traffic disruption', r'datenverkehr'),
    ('unspecified attack',
     r'nicht\s+(näher\s+|genauer\s+)?(spezifi|beschrieb|bekannt|bezeichnet)|unspezifi|weitere\s+sicherheitsauswirkungen'),
]
TAMPERING = r'manipul|integrität'
# German words in WID product names ("Fortinet Produkte", "PostgreSQL ODBC Treiber", "FortiProxy und FortiSwitch")
PRODUCT_WORDS = {'produkte': 'products', 'produkten': 'products', 'produkt': 'product', 'treiber': 'driver',
                 'und': 'and', 'verschiedene': 'various', 'betriebssystem': 'operating system',
                 'betriebssysteme': 'operating systems'}
CLAUSE = re.compile(r',|;|\s–\s|\bund\b|\boder\b|\bsowie\b|\bbeziehungsweise\b|\bdarunter\b|\bmöglicherweise\b',
                    re.IGNORECASE)


def is_german(text):
    """WID wording: true for German titles and summaries, false for English ones."""
    return bool(re.search(r'schwachstelle|angreifer|ermöglich|ausnutzen', text or '', re.IGNORECASE))


def impacts(text):
    """BSI impact classes named in a German text, in the order they appear, each once."""
    found = []
    for clause in CLAUSE.split((text or '').lower()):
        here = []
        code = next((label for rx, label in CODE if re.search(rx, clause)), None)
        if code:
            here.append(code)
        for label, rx in IMPACTS:
            if label == 'privilege escalation' and code:
                continue  # "code with administrator rights / as root" is not an escalation of its own
            if re.search(rx, clause):
                here.append(label)
        if re.search(TAMPERING, clause):
            here.append('file tampering' if 'datei' in clause else 'data tampering')
        for label in here:
            if label not in found and not (label == 'code execution' and any(f.startswith('code execution')
                                                                               for f in found)):
                found.append(label)
    return found


def _product(name):
    return re.sub(r'\b\w+\b', lambda m: PRODUCT_WORDS.get(m.group(0).lower(), m.group(0)), name)


def _join(items):
    return items[0] if len(items) == 1 else ', '.join(items[:-1]) + ' and ' + items[-1]


def _attacker(text):
    t = (text or '').lower()
    auth = 'unauthenticated' if 'anonym' in t else 'authenticated' if re.search(r'authenti[sf]', t) else ''
    if 'angrenzend' in t:
        who = (f'{auth} ' if auth else '') + 'attacker on an adjacent network'
    elif 'physisch' in t:
        who = (f'{auth} ' if auth else '') + 'attacker with physical access'
    else:
        where = 'remote' if 'entfernt' in t else 'local' if 'lokal' in t else ''
        who = ', '.join(w for w in (where, auth) if w) + (' attacker' if (where or auth) else 'attacker')
    return ('An ' if who[0] in 'aeiou' else 'A ') + who


def english(title, summary):
    """(title, summary) in English for a German WID title and summary; the German original is kept at the end of
    the summary. Text that isn't WID's German wording comes back unchanged."""
    title, summary = title or '', summary or ''
    if ORIGINAL in summary or not (is_german(title) or is_german(summary)):
        return title, summary
    product, sep, rest = title.rpartition(': ')
    if not sep:
        product, rest = '', title
    if not product:  # "in <product> ausnutzen" / "im <product> ausnutzen"
        m = re.search(r'\bi[nm]\s+(?:der\s+|dem\s+|den\s+)?(.+?)\s+(?:möglicherweise\s+)?ausnutzen', summary)
        product = m.group(1).strip() if m else ''
    product = _product(product)
    head = summary.split('ausnutzen')[0].lower()
    if 'mehrere' in head or 'eine schwachstelle' in head:  # the summary counts better than the title
        plural = 'mehrere' in head
    else:
        plural = bool(re.search(r'mehrere|schwachstellen', rest, re.IGNORECASE))
    found = impacts(rest)
    if product and re.search(r'schwachstell', rest, re.IGNORECASE):
        head = 'Multiple vulnerabilities' if plural else 'Vulnerability'
        verb = 'allow' if plural else 'allows'
        title_en = f'{product}: {head}' + (f' {verb} {_join(found)}' if found else '')
    else:
        title_en = title  # not WID's pattern: keep it, the original is below anyway
    lines = []
    m = re.match(r'\s*(Eii?n\b.*?Angreifer\b.*?)\s+kann\b', summary, re.IGNORECASE | re.DOTALL)
    if m:
        what = 'multiple vulnerabilities' if plural else 'a vulnerability'
        sentence = f'{_attacker(m.group(1))} can exploit {what}' + (f' in {product}' if product else '') + '.'
        effects = impacts(summary.split('ausnutzen', 1)[1] if 'ausnutzen' in summary else summary)
        lines.append(sentence + (f' Impact: {", ".join(effects)}.' if effects else ''))
    elif found:
        lines.append(f'Impact: {", ".join(found)}.')
    original = f'{ORIGINAL} {title}' + (f'\n{summary.strip()}' if summary.strip() else '')
    return title_en[:300], ('\n\n'.join(lines + [original]))[:5000]
