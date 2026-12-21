"""Read-only charts over the already loaded console snapshot; no extra queries, no raw log data."""
import collections, math

from presentation import case_display, event_display
from tui import Line, bar, cells, decoded, hstack, number, panel, seg, stacked, wrap_parts

RANK = {'neutral': 0, 'healthy': 0, 'defended': 1, 'warning': 2, 'critical': 3}
STAGES = (('collection_ms', 'collect', 'accent'), ('model_queue_ms', 'model queue', 'accent2'), ('model_ms', 'model', 'warning'),
          ('result_wait_ms', 'result wait', 'muted'), ('response_ms', 'response', 'defended'))
COLUMN = ' ▁▂▃▄▅▆▇█'
# Coarse grouping of recorded event kinds; a label for orientation, not an attribution.
TACTICS = (('Initial access', ('http_sqli_signature', 'sqli_signature', 'http_attack_signature', 'sql_auth_bypass')),
           ('Credential access', ('ssh_auth_failure', 'sudo_auth_failure', 'su_auth_failure', 'system_auth_failure')),
           ('Execution', ('process_exec', 'application_signal')),
           ('Persistence', ('account_created', 'persistence_change', 'app_persistence_job', 'app_account_job', 'system_schedule')),
           ('Privilege change', ('identity_change', 'security_file_change', 'sudo_command', 'su_session_open', 'system_identity', 'system_privilege', 'system_authorization_denied')),
           ('System & integrity', ('system_access_denied', 'system_kernel_security', 'system_sensor_failure', 'system_resource_failure', 'system_process_fault', 'system_warning')))


def tactics(data):
    """[(label, count, level)] over loaded observations and case evidence, each event counted once."""
    seen = {}
    for event in data.get('observations', []):
        seen[('o', event.get('id', id(event)))] = event.get('kind')
    for case in data.get('cases', []):
        evidence = decoded(case.get('evidence_json'), {}) or {}
        for event in evidence.get('events', []) if isinstance(evidence, dict) else []:
            if isinstance(event, dict): seen[('e', event.get('event_id', id(event)))] = event.get('kind')
    counts = collections.Counter(seen.values())
    def tone(kinds):
        levels = {event_display({'kind': k})['level'] for k in kinds if counts[k]}
        return 'critical' if 'critical' in levels else 'warning' if 'warning' in levels else 'accent'
    return [(label, sum(counts[k] for k in kinds), tone(kinds)) for label, kinds in TACTICS]


def span(data, now, limit=600):
    """Chart window: the time covered by the loaded observations, between one and ten minutes."""
    times = [e.get('time') for e in data.get('observations', []) if isinstance(e.get('time'), (int, float))]
    if not times: return limit
    end = now if 0 <= now-max(times) < limit else max(times)
    return min(limit, max(60, math.ceil((end-min(times))/60)*60))


def activity(data, now, buckets, window=None):
    """Observation counts per time bucket plus the most severe level seen in each bucket."""
    counts = [0]*max(0, buckets); worst = ['neutral']*max(0, buckets)
    events = [(e.get('time'), event_display(e)['level']) for e in data.get('observations', []) if isinstance(e.get('time'), (int, float))]
    if not events or buckets <= 0: return counts, worst, now
    window = window or span(data, now)
    newest = max(t for t, _ in events)
    # A recording older than the window is charted relative to its own newest event.
    end = now if 0 <= now-newest < 600 else newest
    for when, level in events:
        age = end-when
        if 0 <= age < window:
            n = buckets-1-int(age/window*buckets)
            counts[n] += 1
            if RANK[level] > RANK[worst[n]]: worst[n] = level
    return counts, worst, end


def histogram(counts, worst, width, height=7):
    """Multi-row column chart; each column is tinted by its most severe event."""
    top = max(counts, default=0); rows = []
    for row in range(height, 0, -1):
        parts = []
        for count, level in zip(counts, worst):
            filled = count/top*height*8 if top else 0
            cell = max(0, min(8, round(filled-(row-1)*8)))
            if count and row == 1: cell = max(1, cell)
            parts.append((COLUMN[cell], 'accent' if level in ('neutral', 'healthy') else level))
        label = (number(top) if row == height else '0' if row == 1 else '').rjust(4)
        rows.append(seg([(label+' ', 'dim')]+parts, width))
    return rows


def ranked(title, items, width, height=None, total=None, empty='No data in the loaded snapshot.'):
    """Horizontal bar list from [(label, value, style)]."""
    inner = width-4; rows = []
    total = total if total is not None else sum(v for _, v, _ in items)
    top = max((v for _, v, _ in items), default=0)
    label_width = min(max((cells(str(l)) for l, _, _ in items), default=0), max(8, inner*2//5))
    count_width = max((len(number(v)) for _, v, _ in items), default=1)
    bar_width = max(4, inner-label_width-count_width-8)
    for label, value, style in items:
        share = f'{value/total*100:3.0f}%' if total else '  --'
        rows.append(seg([(str(label)[:label_width].ljust(label_width)+' ', 'neutral')]+bar(value/top if top else 0, bar_width, style)+
                        [(' '+number(value).rjust(count_width), 'strong'), (' '+share, 'dim')], inner))
    if not rows: rows = wrap_parts([(empty, 'dim')], inner)
    return panel(title, rows, width, height)


def lines(data, width, now):
    wide = width >= 100
    left = (width-1)*55//100 if wide else width; right = width-1-left if wide else width

    # Activity over the correlation-sized window.
    buckets = max(8, left-9)
    counts, worst, end = activity(data, now, buckets)
    chart = histogram(counts, worst, left-4)
    window = span(data, now); minutes = f'-{window//60}m'
    axis = seg([('     ', 'neutral'), (minutes, 'dim'), (' '*max(1, buckets-len(minutes)-(3 if abs(end-now) < 1 else 9)), 'neutral'), ('now' if abs(end-now) < 1 else 'last seen', 'dim')], left-4)
    legend = wrap_parts([('█', 'accent'), ('\xa0recorded', 'dim'), ('  ', 'neutral'), ('█', 'warning'), ('\xa0suspicious', 'dim'), ('  ', 'neutral'), ('█', 'critical'), ('\xa0sensor\xa0error', 'dim'), ('  ', 'neutral'),
                         (number(sum(counts))+' of '+number(len(data.get('observations', [])))+' loaded observations', 'muted')], left-4, first=[('     ', 'neutral')], rest=[('     ', 'neutral')])
    block_activity = panel('ACTIVITY · observations per '+str(max(1, round(window/buckets)))+'s', chart+[axis]+legend, left)

    # Latency of the most recent case.
    timing = data.get('latest_timing') or {}
    shares = [(timing.get(key) or 0, style) for key, _, style in STAGES]
    total = sum(v for v, _ in shares)
    rows = [seg(stacked(shares, left-4), left-4)]
    legend_parts = []
    for key, label, style in STAGES:
        value = timing.get(key)
        legend_parts += [('█', style), ('\xa0'+label.replace(' ', '\xa0')+'\xa0', 'dim'), ((number(round(value))+'ms' if value is not None else '--'), 'neutral'), ('  ', 'neutral')]
    rows += wrap_parts(legend_parts, left-4)
    case_note = [('Case ', 'dim'), (str(timing['case_id']), 'muted'), (' · ', 'border')] if timing.get('case_id') else []
    rows += wrap_parts(case_note+[('End to end ', 'dim'), (f'{total/1000:.2f}s' if total else '--', 'strong'), (' · measured stages of the latest case, not a latency guarantee', 'dim')], left-4)
    block_latency = panel('LAST CASE · where the time went', rows, left)

    # Model budget.
    model = data.get('model_health', {}); cap = model.get('cap') or 0; calls = model.get('hourly_calls') or 0; reserve = model.get('reserve') or 0
    fresh = 0 <= now-model.get('time', 0) < 45
    ordinary = max(0, cap-reserve)
    gauge_width = max(8, left-4-26)
    over = calls >= ordinary and cap
    rows = [seg([('Calls this hour  ', 'dim')]+bar(calls/cap if cap else 0, gauge_width, 'critical' if calls >= cap and cap else 'warning' if over else 'healthy')+[(f' {number(calls)}/{number(cap) if cap else "--"}', 'strong')], left-4),
            ]
    rows += wrap_parts([('Ordinary\xa0', 'dim'), (number(ordinary) if cap else '--', 'neutral'), (' · ', 'border'), ('Response\xa0reserve\xa0', 'dim'), (number(reserve) if cap else '--', 'neutral'), (' · ', 'border'),
                        ('Pending\xa0', 'dim'), (number(model.get('pending', 0)) if fresh else '--', 'neutral'), (' · ', 'border'), ('Oldest\xa0', 'dim'), (f"{model.get('oldest_seconds', 0):.0f}s" if fresh else '--', 'neutral')], left-4)
    rows += wrap_parts([('Status ', 'dim'), (str(model.get('status', 'MODEL UNAVAILABLE')) if fresh else 'MODEL UNAVAILABLE', 'healthy' if fresh and model.get('status') in ('IDLE', 'ANALYZING') else 'warning'),
                        (' · the reserve is kept for response-eligible chains', 'dim')], left-4)
    block_model = panel('MODEL BUDGET', rows, left)
    block_tactics = ranked('ACTIVITY BY CATEGORY · grouping of event kinds, not attribution', tactics(data), left)

    # Totals by sensor.
    metrics = sorted(((m.get('source', '--'), m.get('total', 0) or 0) for m in data.get('metrics', [])), key=lambda m: -m[1])
    palette = ('accent', 'accent2', 'defended', 'healthy', 'warning', 'muted')
    block_sources = ranked('EVENTS BY SENSOR · since install', [(name, total, palette[n % len(palette)]) for n, (name, total) in enumerate(metrics[:7])], right)

    # Recent event kinds.
    kinds = collections.Counter(); levels = {}
    for event in data.get('observations', []):
        kind = event.get('kind', 'unknown'); kinds[kind] += 1; levels[kind] = event_display(event)['level']
    block_kinds = ranked('RECENT EVENT KINDS · loaded window', [(kind, count, 'accent' if levels[kind] == 'neutral' else levels[kind]) for kind, count in kinds.most_common(7)], right)

    # Cases by displayed assessment.
    states = collections.Counter(); state_levels = {}
    for case in data.get('cases', []):
        view = case_display(case); states[view['label']] += 1; state_levels[view['label']] = view['level']
    block_cases = ranked('CASES BY ASSESSMENT · latest '+str(len(data.get('cases', []))), [(label, count, 'muted' if state_levels[label] == 'neutral' else state_levels[label]) for label, count in states.most_common(7)], right)

    note = wrap_parts([('Charts summarize the loaded console snapshot (latest 60 observations, 40 cases). They are descriptive counts, not detections, and never authorize a response.', 'dim')], width)
    if wide:
        column_left = block_activity+block_tactics+block_latency+block_model; column_right = block_sources+block_kinds+block_cases
        return hstack([column_left, column_right])+note
    return block_activity+block_sources+block_kinds+block_cases+block_tactics+block_latency+block_model+note
