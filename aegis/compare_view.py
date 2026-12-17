"""Read-only difference between two console snapshots: what was recorded since the earlier one.

Both sides are bounded windows of recorded state. A case that is no longer
loaded left the window; that is not a resolution. Nothing here is a live
host-state check and no difference authorizes a response.
"""
from presentation import case_display
from tui import Line, decoded, pill, seg, stamp, wrap_parts

RANK = {'critical': 0, 'warning': 1, 'defended': 2, 'healthy': 3, 'neutral': 4}
SOURCE_LEVEL = {'DOWN': 'critical', 'STALE': 'critical', 'MISSING': 'critical', 'GAP': 'warning', 'LAGGING': 'warning', 'UNKNOWN': 'warning', 'LIVE': 'healthy', 'QUIET': 'healthy'}
ATTENTION = ('prepared', 'forward_uncertain', 'undo_running', 'undo_uncertain', 'refused')
ENTITY_LIMIT = 12


def taken(data):
    return (data.get('heartbeat') or {}).get('time') or (data.get('sensor_health') or {}).get('time')


def evidence_size(case):
    evidence = decoded(case.get('evidence_json'), {}) or {}
    return len(evidence.get('events', [])) if isinstance(evidence, dict) else 0


def changes(old, new):
    """[{tag, level, text, case}] ordered by level, then by the order below."""
    from entities_view import extract
    out = []

    def add(tag, level, text, case=None):
        out.append(dict(tag=tag, level=level, text=str(text), case=case))

    before = {c.get('id'): c for c in old.get('cases', [])}; after = {c.get('id'): c for c in new.get('cases', [])}
    for identifier, case in after.items():
        view = case_display(case); what = view['kind_label']+' / '+str(case.get('subject', '--'))
        if identifier not in before:
            add('NEW CASE', view['level'], view['label']+' — '+what, identifier); continue
        was = case_display(before[identifier])
        if was['label'] != view['label']:
            add('ASSESSMENT', view['level'], was['label']+' → '+view['label']+' — '+what, identifier)
        grown = evidence_size(case)-evidence_size(before[identifier])
        if grown:
            add('EVIDENCE', 'neutral', f"{'+' if grown > 0 else ''}{grown} events ({evidence_size(before[identifier])} → {evidence_size(case)}) — {what}", identifier)
    for identifier, case in before.items():
        if identifier not in after:
            view = case_display(case)
            add('NOT LOADED', 'neutral', view['label']+' — '+view['kind_label']+' / '+str(case.get('subject', '--'))+' left the loaded window; this is not a resolution')

    sources = lambda data: {s.get('name'): s for s in (data.get('sensor_health') or {}).get('sources', []) if isinstance(s, dict)}
    was, now = sources(old), sources(new)
    for name, source in now.items():
        status = source.get('status', 'UNKNOWN'); previous = was.get(name, {}).get('status')
        if name not in was: add('COLLECTOR', SOURCE_LEVEL.get(status, 'neutral'), f'{name}: now reported as {status}')
        elif previous != status: add('COLLECTOR', SOURCE_LEVEL.get(status, 'neutral'), f"{name}: {previous} → {status} — {source.get('reason', '')}".rstrip(' —'))
    for name in was:
        if name not in now: add('COLLECTOR', 'warning', f'{name}: no longer reported')

    receipts = lambda data: {r.get('id'): r for r in data.get('responses', []) if isinstance(r, dict)}
    was, now = receipts(old), receipts(new)
    for identifier, receipt in now.items():
        state = str(receipt.get('state', 'unknown')); what = str(receipt.get('action', 'action'))+' / '+str(receipt.get('target') or 'restricted target')
        level = 'warning' if state in ATTENTION else 'defended' if state in ('contained', 'restored') else 'neutral'
        if identifier not in was: add('RESPONSE', level, f'new receipt: {what} — recorded state {state}')
        elif was[identifier].get('state') != receipt.get('state'): add('RESPONSE', level, f"{what}: {was[identifier].get('state')} → {state}")

    review = (len(old.get('review_cases', [])), len(new.get('review_cases', [])))
    if review[0] != review[1]:
        add('REVIEW', 'critical' if review[1] > review[0] else 'healthy', f'items requiring an administrator: {review[0]} → {review[1]}')

    known = {(e['type'], e['value']) for e in extract(old)}
    fresh = [e for e in extract(new) if e['cases'] and (e['type'], e['value']) not in known]
    for entity in fresh[:ENTITY_LIMIT]:
        add('NEW ENTITY', entity['level'], f"{entity['type']} {entity['value']} — named in {entity['cases']} case{'s' if entity['cases'] != 1 else ''}")
    if len(fresh) > ENTITY_LIMIT: add('NEW ENTITY', 'neutral', f'{len(fresh)-ENTITY_LIMIT} more entities not listed')
    order = {tag: n for n, tag in enumerate(('NEW CASE', 'ASSESSMENT', 'REVIEW', 'COLLECTOR', 'RESPONSE', 'EVIDENCE', 'NEW ENTITY', 'NOT LOADED'))}
    return sorted(out, key=lambda r: (RANK.get(r['level'], 4), order[r['tag']]))


def lines(old, new, width, now=None):
    # Without an earlier snapshot there is nothing to compare; listing everything as new would mislead.
    found = changes(old, new or {}) if old else []; out = []
    start, end = taken(old or {}), taken(new or {})
    gap = ('\xa0\xa0 ', 'neutral')
    span = [('Earlier\xa0', 'dim'), (stamp(start) if start else '--', 'strong'), gap, ('Later\xa0', 'dim'), (stamp(end) if end else '--', 'strong'), gap, ('Differences\xa0', 'dim'), (str(len(found)), 'strong')]
    for level in ('critical', 'warning', 'defended'):
        count = sum(r['level'] == level for r in found)
        if count: span += [gap, (str(count)+'\xa0'+{'critical': 'error', 'warning': 'suspicious', 'defended': 'defended'}[level], level)]
    out += wrap_parts(span, width); out.append(Line(' '*width))
    if not old: out += wrap_parts([('No earlier snapshot is available for comparison.', 'warning')], width, level='warning')
    elif not found: out += wrap_parts([('No recorded differences between the two snapshots.', 'dim')], width)
    for row in found:
        level = row['level']; tone = level if level not in ('neutral', 'healthy') else 'neutral'
        out += wrap_parts([pill(row['tag'].ljust(10), level), ('  '+row['text'], tone)]+([('  case\xa0'+str(row['case']), 'dim')] if row['case'] else []), width, indent=4, level=level)
    out.append(Line(' '*width))
    out += wrap_parts([('Differences between two bounded snapshots of recorded state. A case that is no longer loaded left the window; that is not a resolution. '
                        'This is not a live host-state check and no difference authorizes a response.', 'dim')], width)
    return out
