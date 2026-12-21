"""Read-only pivot over the loaded snapshot: which addresses, accounts, paths and services recur.

Counts describe what was recorded. A recurring entity is not a verdict and
never authorizes a response.
"""
import re

from presentation import case_display, event_display
from tui import GLYPHS, Line, bar, cells, decoded, fit, number, seg, stamp, wrap_parts

IPV4 = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')
RANK = {'neutral': 0, 'healthy': 0, 'defended': 1, 'warning': 2, 'critical': 3}
ACCOUNT_FIELDS = ('user', 'actor', 'target_user', 'acct', 'account')
TYPES = ('address', 'account', 'path', 'service', 'application')


def classify(subject):
    subject = str(subject)
    if IPV4.match(subject) or ':' in subject and re.fullmatch(r'[0-9a-fA-F:]+', subject): return 'address', subject
    if subject.startswith('/'): return 'path', subject
    if subject.endswith('.service'): return 'service', subject
    if ':' in subject: return 'application', subject.split(':', 1)[0]
    return ('account', subject) if subject and subject != '--' else (None, None)


def named(case):
    """(type, value, event time) for every entity the evidence of one case names."""
    evidence = decoded(case.get('evidence_json'), {}) or {}
    for event in evidence.get('events', []) if isinstance(evidence, dict) else []:
        if not isinstance(event, dict): continue
        details = event.get('details') or {}; when = event.get('event_time')
        if not isinstance(details, dict): details = {}
        seen = set()
        if details.get('ip'): seen.add(('address', str(details['ip'])))
        for field in ACCOUNT_FIELDS:
            if details.get(field): seen.add(('account', str(details[field])))
        if details.get('path'): seen.add(('path', str(details['path'])))
        if isinstance(details.get('unit'), str) and details['unit'].endswith('.service'):
            seen.add(('service', details['unit']))
        if details.get('application'): seen.add(('application', str(details['application'])))
        if not details.get('application'): seen.add(classify(event.get('subject', '')))
        for kind, value in seen:
            if kind and value not in (None, ''): yield kind, value, when


def related(data, case):
    """[(other case, [(type, value)])]: loaded cases whose evidence names an entity this case names."""
    own = {(kind, value) for kind, value, _ in named(case)}; out = []
    for other in data.get('cases', []):
        if other.get('id') == case.get('id'): continue
        shared = sorted(own & {(kind, value) for kind, value, _ in named(other)})
        if shared: out.append((other, shared))
    return sorted(out, key=lambda pair: (-len(pair[1]), -(pair[0].get('updated_at') or 0)))


def csv_text(data, query='', severity=None, kind=None):
    """Entity table as CSV. Cells that a spreadsheet would read as a formula are neutralised."""
    import csv, datetime, io
    guard = lambda value: "'"+value if str(value)[:1] in ('=', '+', '-', '@', '\t', '\r') else str(value)
    allowed = {'warning': ('warning', 'critical'), 'critical': ('critical',)}.get(severity)
    needle = str(query).strip().lower()
    rows = [r for r in extract(data) if (not kind or r['type'] == kind) and (not allowed or r['level'] in allowed) and (not needle or needle in r['value'].lower() or needle in r['type'].lower())]
    stream = io.StringIO(); writer = csv.writer(stream, lineterminator='\n')
    writer.writerow(('type', 'entity', 'observations', 'cases', 'worst_level', 'last_seen_utc'))
    for row in rows:
        last = datetime.datetime.fromtimestamp(row['last'], datetime.timezone.utc).isoformat(timespec='seconds') if row['last'] else ''
        writer.writerow((row['type'], guard(row['value'].replace('\n', ' ')), row['events'], row['cases'], row['level'], last))
    return stream.getvalue()


def extract(data):
    """[{type, value, events, cases, level, last}] ordered by severity, case count and volume."""
    found = {}

    def note(kind, value, level, when, case_id=None, count=True):
        if not kind or value in (None, ''): return
        row = found.setdefault((kind, str(value)), dict(type=kind, value=str(value), events=0, cases=set(), level='neutral', last=0))
        if count: row['events'] += 1
        if case_id: row['cases'].add(case_id)
        if RANK[level] > RANK[row['level']]: row['level'] = level
        if isinstance(when, (int, float)) and when > row['last']: row['last'] = when

    for event in data.get('observations', []):
        kind, value = classify(event.get('subject', ''))
        note(kind, value, event_display(event)['level'], event.get('time'))
    for case in data.get('cases', []):
        level = case_display(case)['level']
        # Evidence events are counted once per case, never added to the observation volume.
        for kind, value, when in named(case): note(kind, value, level, when, case.get('id'), count=False)
    rows = [dict(row, cases=len(row['cases'])) for row in found.values()]
    return sorted(rows, key=lambda r: (-RANK[r['level']], -r['cases'], -r['events'], r['type'], r['value']))


def lines(data, width, now, cursor=None, kind=None, query='', severity=None):
    """Table rows plus ``spans``: the row index of every selectable entity."""
    all_rows = extract(data)
    allowed = {'warning': ('warning', 'critical'), 'critical': ('critical',)}.get(severity)
    needle = str(query).strip().lower()
    rows = [r for r in all_rows if (not kind or r['type'] == kind) and (not allowed or r['level'] in allowed) and (not needle or needle in r['value'].lower() or needle in r['type'].lower())]
    out = Rows(); out.entities = rows; out.total = len(all_rows)
    value_width = max(16, width-67); top = max((r['events'] for r in rows), default=0)
    out.append(seg([('    '+'TYPE'.ljust(13)+'ENTITY'.ljust(value_width+1)+'OBSERVED'.ljust(20)+'CASES'.ljust(7)+'WORST'.ljust(12)+'LAST SEEN', 'dim')], width))
    for index, row in enumerate(rows):
        level = row['level']; tone = level if level != 'neutral' else 'dim'; picked = index == cursor
        out.spans.append(len(out))
        out.append(seg([('▶ ' if picked else '  ', 'accent-b'), (GLYPHS[level]+' ', tone), (row['type'].ljust(13), 'accent2'),
                        (fit(row['value'], value_width)+' ', 'strong' if picked or level != 'neutral' else 'neutral')]+
                       bar(row['events']/top if top else 0, 12, 'accent' if level in ('neutral', 'healthy') else level)+
                       [(' '+number(row['events']).rjust(5)+'  ', 'neutral'), (str(row['cases']).ljust(7), 'strong' if row['cases'] else 'dim'),
                        ({'neutral': 'info', 'warning': 'suspicious', 'critical': 'error', 'defended': 'defended', 'healthy': 'info'}[level].ljust(12), tone),
                        (stamp(row['last']) if row['last'] else '--', 'dim')], width, level))
    if not rows:
        empty = 'No entities match the active filter (Esc clears).' if all_rows and (kind or needle or severity) else 'No entities in the loaded snapshot.'
        out += wrap_parts([(empty, 'dim')], width)
    out.append(Line(' '*width))
    out += wrap_parts([('Built from the loaded observations and case evidence only. OBSERVED counts loaded observations; CASES counts loaded cases whose evidence names the entity. '
                        'A shared address or account is context, not proof of one actor, and never authorizes a response.', 'dim')], width)
    return out


class Rows(list):
    def __init__(self, *args):
        super().__init__(*args); self.spans = []; self.entities = []
