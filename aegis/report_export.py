"""Markdown incident report from one console snapshot. Read-only; recorded state, not a live check."""
import datetime, re

from presentation import case_display, action_display
from tui import decoded, plain, safe

TOKEN = re.compile(r'\b[0-9a-f]{32,}\b', re.I)


def clean(value):
    """Single-line, control-free text that cannot open Markdown structure or HTML."""
    text = TOKEN.sub('[redacted]', safe(value).replace('\n', ' '))
    return text.replace('|', '\\|').replace('<', '&lt;').replace('>', '&gt;').replace('`', "'").strip()


def when(value):
    try: return datetime.datetime.fromtimestamp(float(value), datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    except (TypeError, ValueError, OverflowError, OSError): return 'time unavailable'


def markdown(data, now, demo=False, case_id=None, baseline=None):
    from console import agent_state, chain_lines, model_state, worker_state
    from monitoring import visible_sources
    from entities_view import extract, related
    cases = sorted(data.get('cases', []), key=lambda c: c.get('updated_at', 0), reverse=True)
    if case_id: cases = [c for c in cases if c.get('id') == case_id]
    health = data.get('sensor_health', {}); model, model_status, _ = model_state(data, now)
    out = ['# AEGIS incident report', '', f'Generated {when(now)} from a read-only console snapshot.',
           '', '> **Synthetic demo dataset — not a recording of a host.**' if demo else '> Recorded state at generation time. This report is not a live host-state check and does not certify containment.', '']
    out += ['## Agent state', '', '| Item | Recorded value |', '| --- | --- |',
            f'| Agent | {agent_state(data, now)[0]} |', f"| Response policy | {clean(str(data.get('heartbeat', {}).get('response_mode', 'unknown')).upper())} |",
            f"| Model | {clean(model_status)} — {model.get('hourly_calls', '--')}/{model.get('cap', '--')} calls this hour, reserve {model.get('reserve', '--')} |",
            f'| Response worker | {worker_state(data, now)[0]} |', f"| Kernel audit lost | {clean(health.get('audit', {}).get('lost', '--'))} |",
            f"| Audit inbox rejected | {clean(health.get('audit_spool', {}).get('dropped', '--'))} |", '']
    out += ['## Collectors', '', '| Source | Status | Note |', '| --- | --- | --- |']
    out += [f"| {clean(s['name'])} | {clean(s['status'])} | {clean(s.get('reason', ''))} |" for s in visible_sources(data, now)]
    out += ['', f'## Cases ({len(cases)})', '']
    if not cases: out += ['No cases in the loaded snapshot.', '']
    for case in cases:
        view = case_display(case); evidence = decoded(case.get('evidence_json'), {}) or {}
        out += [f"### {clean(view['label'])} — {clean(view['kind_label'])}", '',
                f"- Case: `{clean(case.get('id', '--'))}` (version {clean(case.get('version', 0))})", f"- Updated: {when(case.get('updated_at'))}",
                f"- Status: {clean(view['status_label'])}", f"- Evidence: {len(evidence.get('events', []))} events, {len(evidence.get('edges', []))} links",
                f"- {clean(view['origin_label'])}: {clean(view['summary'])}"]
        if view.get('uncertainty'): out.append(f"- Uncertainty: {clean(view['uncertainty'])}")
        actions = decoded(case.get('result_json'), []) or []
        for action in actions if isinstance(actions, list) else []:
            if isinstance(action, dict):
                shown = action_display(action); out.append(f"- Response: {clean(shown['message'])} — {clean(shown['label'])}")
        for other, shared in related(data, case)[:8]:
            seen = case_display(other)
            out.append(f"- Related (context only): {clean(seen['label'])} — {clean(seen['kind_label'])} `{clean(other.get('id', '--'))}` shares "+', '.join(clean(kind+' '+value) for kind, value in shared[:4]))
        out += ['', '```text']+[plain(line).rstrip().replace('```', "'''") for line in chain_lines({'cases': [case]}, 100, case.get('id'))]+['```', '']
    if not case_id:
        receipts = sorted(data.get('responses', []), key=lambda r: r.get('updated_at', r.get('time', 0)), reverse=True)
        out += [f'## Response receipts ({len(receipts)})', '', '| Updated | Action | Target | Recorded state |', '| --- | --- | --- | --- |']
        out += [f"| {when(r.get('updated_at', r.get('time')))} | {clean(r.get('action'))} | {clean(r.get('target') or 'restricted target')} | {clean(r.get('state'))} |" for r in receipts]
        entities = [e for e in extract(data) if e['cases'] or e['level'] != 'neutral'][:15]
        out += ['', '## Recurring entities', '', '| Type | Entity | Observed | Cases | Worst level |', '| --- | --- | --- | --- | --- |']
        out += [f"| {e['type']} | {clean(e['value'])} | {e['events']} | {e['cases']} | {e['level']} |" for e in entities]
        out += ['', 'Entity counts are descriptive. A shared address or account is context, not proof of one actor.']
    if baseline is not None and not case_id:
        from compare_view import changes, taken
        found = changes(baseline, data); since = taken(baseline)
        out += ['', f"## Changes since {when(since) if since else 'the earlier snapshot'} ({len(found)})", '']
        out += [f"- **{clean(row['tag'])}** ({row['level']}): {clean(row['text'])}"+(f" `{clean(row['case'])}`" if row['case'] else '') for row in found] or ['No recorded differences.']
        out += ['', 'Differences between two bounded snapshots. A case that is no longer loaded left the window; that is not a resolution.']
    out += ['', '---', 'Generated by the AEGIS read-only console. Rollback remains a separate root-only operation.', '']
    return '\n'.join(out)
