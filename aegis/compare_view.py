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
NORMAL_MODEL = ('IDLE', 'ANALYZING', 'WAITING FOR MODEL')
ENTITY_LIMIT = 12


def taken(data):
    return (data.get('heartbeat') or {}).get('time') or (data.get('sensor_health') or {}).get('time')


def evidence_size(case):
    evidence = decoded(case.get('evidence_json'), {}) or {}
    return len(evidence.get('events', [])) if isinstance(evidence, dict) else 0


def _nonneg_int(value):
    if isinstance(value, bool): return None
    if isinstance(value, int) and value >= 0: return value
    if isinstance(value, str) and value.isdigit(): return int(value)
    return None


def _model_status(data):
    model = data.get('model_health')
    if not isinstance(model, dict) or not model: return None
    at = taken(data) or model.get('time')
    if not isinstance(at, (int, float)): return str(model.get('status') or 'MODEL UNAVAILABLE')
    return str(model.get('status', 'MODEL UNAVAILABLE')) if 0 <= at - model.get('time', 0) < 45 else 'MODEL UNAVAILABLE'


def _worker_ok(data):
    worker = data.get('response_worker')
    if not isinstance(worker, dict) or not worker: return None
    at = taken(data) or worker.get('time')
    if not isinstance(at, (int, float)): return None
    return worker.get('status') != 'stopped' and 0 <= at - worker.get('time', 0) < 40


def changes(old, new):
    """[{tag, level, text, case}] ordered by level, then by the order below."""
    from entities_view import extract
    out = []

    def add(tag, level, text, case=None, entity=None):
        row = dict(tag=tag, level=level, text=str(text), case=case)
        if entity is not None: row['entity'] = str(entity)
        out.append(row)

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

    old_mode = (old.get('heartbeat') or {}).get('response_mode')
    new_mode = (new.get('heartbeat') or {}).get('response_mode')
    if old_mode and new_mode and old_mode != new_mode:
        add('POLICY', 'warning' if str(new_mode).lower() == 'enforce' else 'neutral',
            f'response mode: {str(old_mode).upper()} → {str(new_mode).upper()}')

    old_model, new_model = _model_status(old), _model_status(new)
    if old_model and new_model and old_model != new_model and (old_model not in NORMAL_MODEL or new_model not in NORMAL_MODEL):
        level = 'critical' if new_model == 'CLOCK SKEW' else 'warning' if new_model not in NORMAL_MODEL else 'healthy'
        add('MODEL', level, f'model worker: {old_model} → {new_model}')

    old_worker, new_worker = _worker_ok(old), _worker_ok(new)
    if old_worker is not None and new_worker is not None and old_worker != new_worker:
        add('WORKER', 'healthy' if new_worker else 'critical',
            'response worker reporting again' if new_worker else 'response worker stopped or not reporting')

    old_pressure = (old.get('storage_health') or {}).get('pressure')
    new_pressure = (new.get('storage_health') or {}).get('pressure')
    if isinstance(old_pressure, bool) and isinstance(new_pressure, bool) and old_pressure != new_pressure:
        add('STORAGE', 'critical' if new_pressure else 'healthy',
            'storage pressure reported' if new_pressure else 'storage pressure cleared')

    old_health = old.get('sensor_health') or {}; new_health = new.get('sensor_health') or {}
    old_spool = old_health.get('audit_spool') or {}; new_spool = new_health.get('audit_spool') or {}
    sources = lambda data: {s.get('name'): s for s in (data.get('sensor_health') or {}).get('sources', []) if isinstance(s, dict)}
    was_src, now_src = sources(old), sources(new)
    for label, a, b in (
        ('kernel audit lost', (old_health.get('audit') or {}).get('lost'), (new_health.get('audit') or {}).get('lost')),
        ('audit inbox rejected', old_spool.get('dropped'), new_spool.get('dropped')),
        ('audit stream gaps', old_spool.get('stream_gaps'), new_spool.get('stream_gaps')),
        ('audit parse errors', (was_src.get('Kernel audit') or {}).get('audit_parse_errors'), (now_src.get('Kernel audit') or {}).get('audit_parse_errors')),
        ('case enrollment refusals', (old.get('correlation_overload') or {}).get('rejections', 0), (new.get('correlation_overload') or {}).get('rejections', 0)),
    ):
        va, vb = _nonneg_int(a), _nonneg_int(b)
        if va is not None and vb is not None and vb > va:
            add('AUDIT LOSS', 'critical', f'{label}: {va} → {vb} (+{vb-va})')
    if not old_spool.get('io_error_pending') and new_spool.get('io_error_pending'):
        add('AUDIT LOSS', 'critical', 'pending audit I/O loss marker recorded')
    for key, label in (('journal', 'SSH journal'), ('journal_context', 'Service journal')):
        oj = old_health.get(key) if isinstance(old_health.get(key), dict) else {}
        nj = new_health.get(key) if isinstance(new_health.get(key), dict) else {}
        va, vb = _nonneg_int(oj.get('dropped_events')), _nonneg_int(nj.get('dropped_events'))
        if va is not None and vb is not None and vb > va:
            add('COLLECTOR', 'critical', f'{label} dropped events: {va} → {vb} (+{vb-va})')
        if not oj.get('cursor_gap_at') and nj.get('cursor_gap_at'):
            add('COLLECTOR', 'warning', f'{label}: cursor gap reported')

    was, now = was_src, now_src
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
        add('NEW ENTITY', entity['level'], f"{entity['type']} {entity['value']} — named in {entity['cases']} case{'s' if entity['cases'] != 1 else ''}", entity=entity['value'])
    if len(fresh) > ENTITY_LIMIT: add('NEW ENTITY', 'neutral', f'{len(fresh)-ENTITY_LIMIT} more entities not listed')
    order = {tag: n for n, tag in enumerate(('AUDIT LOSS', 'WORKER', 'STORAGE', 'POLICY', 'MODEL', 'NEW CASE', 'ASSESSMENT', 'REVIEW', 'COLLECTOR', 'RESPONSE', 'EVIDENCE', 'NEW ENTITY', 'NOT LOADED'))}
    return sorted(out, key=lambda r: (RANK.get(r['level'], 4), order[r['tag']]))


def lines(old, new, width, now=None, cursor=None):
    from entities_view import Rows
    # Without an earlier snapshot there is nothing to compare; listing everything as new would mislead.
    found = changes(old, new or {}) if old else []; out = Rows(); out.items = []
    start, end = taken(old or {}), taken(new or {})
    gap = ('\xa0\xa0 ', 'neutral')
    span = [('Earlier\xa0', 'dim'), (stamp(start) if start else '--', 'strong'), gap, ('Later\xa0', 'dim'), (stamp(end) if end else '--', 'strong'), gap, ('Differences\xa0', 'dim'), (str(len(found)), 'strong')]
    for level in ('critical', 'warning', 'defended'):
        count = sum(r['level'] == level for r in found)
        if count: span += [gap, (str(count)+'\xa0'+{'critical': 'error', 'warning': 'suspicious', 'defended': 'defended'}[level], level)]
    out += wrap_parts(span, width); out.append(Line(' '*width))
    if not old: out += wrap_parts([('No earlier snapshot is available for comparison.', 'warning')], width, level='warning')
    elif not found: out += wrap_parts([('No recorded differences between the two snapshots.', 'dim')], width)
    for index, row in enumerate(found):
        level = row['level']; tone = level if level not in ('neutral', 'healthy') else 'neutral'; picked = cursor is not None and index == cursor
        start_row = len(out)
        lead = ([('▶ ', 'accent-b')] if picked else [('  ', 'neutral')]) if cursor is not None else None
        out += wrap_parts([pill(row['tag'].ljust(10), level), ('  '+row['text'], 'strong' if picked else tone)]+([('  case\xa0'+str(row['case']), 'dim')] if row['case'] else []), width, indent=6 if cursor is not None else 4, level=level, first=lead)
        out.spans.append((start_row, len(out))); out.items.append(row)
    out.append(Line(' '*width))
    out += wrap_parts([('Differences between two bounded snapshots of recorded state. A case that is no longer loaded left the window; that is not a resolution. '
                        'This is not a live host-state check and no difference authorizes a response.', 'dim')], width)
    return out
