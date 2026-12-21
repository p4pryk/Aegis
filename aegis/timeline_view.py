"""Read-only time axis over the evidence of every loaded case.

Events are placed by their recorded time. Two events being close in time is
not an evidence link, and nothing here authorizes a response.
"""
import string

from presentation import case_display, event_display
from tui import Line, decoded, fit, pill, safe, seg, stamp, wrap_parts

LIMIT = 400
TAGS = string.ascii_uppercase


def gather(data):
    """([{tag, case, view, times}], [(time, tag, level, kind, subject)]) ordered by first recorded event."""
    lanes = []
    for case in data.get('cases', []):
        evidence = decoded(case.get('evidence_json'), {}) or {}; events = []
        for event in evidence.get('events', []) if isinstance(evidence, dict) else []:
            if isinstance(event, dict) and isinstance(event.get('event_time'), (int, float)):
                events.append((event['event_time'], str(event.get('kind', 'unknown')), str(event.get('subject', '--'))))
        if events: lanes.append(dict(case=case, view=case_display(case), events=sorted(events)))
    lanes.sort(key=lambda lane: lane['events'][0][0])
    merged = []
    for index, lane in enumerate(lanes):
        lane['tag'] = TAGS[index] if index < len(TAGS) else TAGS[index//len(TAGS)-1]+TAGS[index % len(TAGS)]
        merged += [(when, lane['tag'], lane['view']['level'], kind, subject) for when, kind, subject in lane['events']]
    return lanes, sorted(merged)


def duration(seconds):
    seconds = max(0, int(seconds))
    if seconds < 120: return f'{seconds}s'
    if seconds < 7200: return f'{seconds//60}m {seconds % 60:02d}s'
    return f'{seconds//3600}h {seconds % 3600//60:02d}m'


def lines(data, width, now=None, cursor=None):
    from entities_view import Rows
    lanes, merged = gather(data); out = Rows(); out.items = []
    if not merged:
        out += wrap_parts([('No case evidence with a recorded time in the loaded snapshot.', 'dim')], width)
        return out
    lead = 2 if cursor is not None else 0
    start, end = merged[0][0], merged[-1][0]; label = min(30, max(14, width//4)); room = max(8, width-label-10-lead)
    out += wrap_parts([('▍', 'accent'), ('CASE LANES', 'heading'), (' — each mark is one or more recorded evidence events · span '+duration(end-start), 'dim')], width)
    for index, lane in enumerate(lanes):
        level = lane['view']['level']; tone = level if level != 'neutral' else 'accent'; picked = cursor is not None and index == cursor
        cells = [0]*room
        for when, _, _ in lane['events']:
            cells[min(room-1, int((when-start)/(end-start)*(room-1)) if end > start else 0)] += 1
        first = next(n for n, count in enumerate(cells) if count); last = max(n for n, count in enumerate(cells) if count)
        prefix = ([('▶ ', 'accent-b')] if picked else [('  ', 'neutral')]) if cursor is not None else []
        row = prefix+[pill(lane['tag'], level), (' '+fit(lane['view']['kind_label'], label)+' ', 'strong' if picked or level != 'neutral' else 'neutral')]
        for n, count in enumerate(cells):
            row.append(('●' if count == 1 else '█', tone+'-b' if tone != 'accent' else 'accent') if count else ('─', tone) if first < n < last else ('·', 'track'))
        row.append((' '+str(len(lane['events'])).rjust(3), 'dim'))
        out.spans.append((len(out), len(out)+1)); out.items.append(lane['case'].get('id'))
        out.append(seg(row, width, level))
    axis = ' '*(label+len(lanes[0]['tag'])+4+lead); right = stamp(end)
    out.append(seg([(axis+stamp(start), 'dim'), (' '*max(1, room-8-len(right)), 'neutral'), (right, 'dim')], width))
    out.append(Line(' '*width))
    out += wrap_parts([('▍', 'accent'), ('RECORDED ORDER', 'heading'), (' — all case evidence, oldest first', 'dim')], width)
    shown = merged[-LIMIT:]
    if len(merged) > LIMIT: out += wrap_parts([(f'{len(merged)-LIMIT} older events not listed.', 'dim')], width)
    previous = None
    for when, tag, level, kind, subject in shown:
        tone = event_display({'kind': kind})['level']; gap = '' if previous is None else '+'+duration(when-previous)
        out += wrap_parts([(stamp(when)+'\xa0', 'dim'), (gap.rjust(9).replace(' ', '\xa0')+'\xa0\xa0', 'track' if not gap else 'dim'), pill(tag, level), ('\xa0'+safe(kind), tone+'-b' if tone != 'neutral' else 'strong'), (' '+safe(subject), 'neutral')], width, indent=24, level='neutral')
        previous = when
    out.append(Line(' '*width))
    out += wrap_parts([('Evidence events of the loaded cases on one time axis; the gap column is the time since the previous listed event. '
                        'Closeness in time is not an evidence link and never authorizes a response.', 'dim')], width)
    return out
