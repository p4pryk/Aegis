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


def cases_csv(data, query='', severity=None, sort='recent'):
    """Loaded cases as CSV. Formula cells are neutralised and 32+ hex tokens are redacted."""
    import csv, io
    from console import narrowed, ordered_cases
    guard = lambda value: "'"+value if str(value)[:1] in ('=', '+', '-', '@', '\t', '\r') else str(value)
    flat = lambda value: guard(TOKEN.sub('[redacted]', safe(value).replace('\n', ' ')).strip())
    shown = narrowed(data, query, severity)
    stream = io.StringIO(); writer = csv.writer(stream, lineterminator='\n')
    writer.writerow(('id', 'updated_utc', 'kind', 'label', 'level', 'status', 'subject', 'evidence_events', 'evidence_links', 'signals', 'verified_actions', 'summary'))
    for case in ordered_cases(shown, sort):
        view = case_display(case); evidence = decoded(case.get('evidence_json'), {}) or {}; actions = decoded(case.get('result_json'), []) or []
        events = evidence.get('events', []) if isinstance(evidence, dict) else []
        edges = evidence.get('edges', []) if isinstance(evidence, dict) else []
        signals = [s.get('kind', '') for s in (evidence.get('signals', []) if isinstance(evidence, dict) else []) if isinstance(s, dict) and s.get('kind')]
        verified = sum(isinstance(a, dict) and a.get('status') == 'executed' and (a.get('result') or {}).get('verified') is True for a in (actions if isinstance(actions, list) else []))
        cell = lambda value: guard(safe(value).replace('\n', ' ').strip())
        writer.writerow((cell(case.get('id', '')), when(case.get('updated_at')), cell(case.get('kind', '')), view['label'], view['level'], cell(case.get('status', '')),
                         flat(case.get('subject', '--')), len(events), len(edges), ';'.join(signals), verified, flat(view['summary'])))
    return stream.getvalue()


def markdown(data, now, demo=False, case_id=None, baseline=None):
    from console import agent_state, chain_lines, find_case, model_state, worker_state
    from monitoring import visible_sources, audit_stream_counts
    from entities_view import extract, related
    cases = sorted(data.get('cases', []), key=lambda c: c.get('updated_at', 0), reverse=True)
    if case_id:
        found = find_case(data, case_id)
        cases = [found] if found else []
    health = data.get('sensor_health', {}); spool = health.get('audit_spool', {}); storage = data.get('storage_health', {}); queue = data.get('queue_counts', {})
    model, model_status, _ = model_state(data, now)
    stream_total, stream_reviewed, _ = audit_stream_counts(spool)
    out = ['# AEGIS incident report', '', f'Generated {when(now)} from a read-only console snapshot.',
           '', '> **Synthetic demo dataset — not a recording of a host.**' if demo else '> Recorded state at generation time. This report is not a live host-state check and does not certify containment.', '']
    out += ['## Agent state', '', '| Item | Recorded value |', '| --- | --- |',
            f'| Agent | {agent_state(data, now)[0]} |', f"| Response policy | {clean(str(data.get('heartbeat', {}).get('response_mode', 'unknown')).upper())} |",
            f"| Model | {clean(model_status)} — {model.get('hourly_calls', '--')}/{model.get('cap', '--')} calls this hour, reserve {model.get('reserve', '--')} |",
            f'| Response worker | {worker_state(data, now)[0]} |',
            f"| Storage | {storage.get('database_used_bytes', 0)/1048576:.1f} MiB ({'PRESSURE' if storage.get('pressure') else 'within target'}) |",
            f"| Analysis queue | {queue.get('awaiting_analysis', 0)} awaiting, {queue.get('collecting', 0)} collecting |",
            f"| Items requiring review | {len(data.get('review_cases', []))} |",
            f"| Kernel audit lost | {clean(health.get('audit', {}).get('lost', '--'))} |",
            f"| Audit inbox rejected / stream gaps | {clean(spool.get('dropped', '--'))} / {clean(stream_total if stream_total is not None else 'unknown')} (reviewed {clean(stream_reviewed)}) |", '']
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
        coverage = health.get('coverage_check') if isinstance(health, dict) else None
        if isinstance(coverage, dict) and isinstance(coverage.get('rows'), list) and coverage['rows']:
            out += ['', f"## Coverage check ({coverage.get('gaps', 0)} review items)", '', '| Check | Status | Evidence |', '| --- | --- | --- |']
            out += [f"| {clean(row.get('name', ''))} | {clean(row.get('status', ''))} | {clean(row.get('evidence', ''))} |" for row in coverage['rows'][:40] if isinstance(row, dict)]
            out += ['', 'Coverage check is metadata-only and does not prove event delivery or parser completeness.']
    if baseline is not None and not case_id:
        from compare_view import changes, taken
        found = changes(baseline, data); since = taken(baseline)
        out += ['', f"## Changes since {when(since) if since else 'the earlier snapshot'} ({len(found)})", '']
        out += [f"- **{clean(row['tag'])}** ({row['level']}): {clean(row['text'])}"+(f" `{clean(row['case'])}`" if row['case'] else '') for row in found] or ['No recorded differences.']
        out += ['', 'Differences between two bounded snapshots. A case that is no longer loaded left the window; that is not a resolution.']
    out += ['', '---', 'Generated by the AEGIS read-only console. Rollback remains a separate root-only operation.', '']
    return '\n'.join(out)


def write_bundle(directory, data, now, html_text, demo=False, case_id=None, baseline=None, query='', severity=None, sort='recent', entity_type=None):
    """Write a private (0700/0600) offline handoff bundle with SHA-256 manifest into a new directory."""
    import hashlib, json, os, pathlib, shutil, stat
    from console import write_private
    from entities_view import csv_text
    target = pathlib.Path(directory)
    if os.path.lexists(target):
        raise OSError('Bundle directory already exists: '+str(target))
    os.mkdir(target, 0o700)
    try:
        os.chmod(target, 0o700)
        info = os.lstat(target)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise OSError('Unsafe bundle directory: '+str(target))
        artifacts = {
            'snapshot.json': json.dumps(data, default=str),
            'report.md': markdown(data, now, demo=demo, case_id=case_id, baseline=baseline),
            'cases.csv': cases_csv(data, query=query, severity=severity, sort=sort),
            'entities.csv': csv_text(data, query=query, severity=severity, kind=entity_type),
            'console.html': html_text,
        }
        manifest_files = {}
        for name, content in artifacts.items():
            encoded = content.encode('utf-8')
            write_private(target / name, content, quiet=True)
            manifest_files[name] = {'bytes': len(encoded), 'sha256': hashlib.sha256(encoded).hexdigest()}
        manifest = {
            'schema': 'aegis-bundle-v1',
            'generated_at': now,
            'generated_utc': when(now),
            'demo': bool(demo),
            'scope': 'Recorded snapshot at export time; read-only handoff package, not a live host-state check.',
            'filters': {'case_id': case_id, 'query': query or None, 'severity': severity, 'sort': sort, 'entity_type': entity_type},
            'files': manifest_files,
        }
        write_private(target / 'manifest.json', json.dumps(manifest, indent=2)+'\n', quiet=True)
        return manifest
    except BaseException:
        shutil.rmtree(target, ignore_errors=True)
        raise


def verify_bundle(directory):
    """Read-only integrity check of an exported incident bundle against its manifest.json."""
    import hashlib, json, os, pathlib, stat
    target = pathlib.Path(directory)
    result = {'bundle': str(target), 'schema': None, 'valid': False, 'checked': 0, 'missing': [], 'mismatch': [], 'unexpected': [], 'errors': []}
    try:
        info = os.lstat(target)
    except OSError as exc:
        result['errors'].append('Bundle directory unreadable: '+str(exc))
        return result
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        result['errors'].append('Bundle path is not a regular directory')
        return result
    manifest_path = target / 'manifest.json'
    try:
        fd = os.open(manifest_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'r', encoding='utf-8') as stream:
            minfo = os.fstat(stream.fileno())
            if not stat.S_ISREG(minfo.st_mode) or minfo.st_size > 1048576:
                raise ValueError('Unsafe or oversized manifest.json')
            manifest = json.load(stream)
    except (OSError, ValueError) as exc:
        result['errors'].append('Manifest unreadable or invalid: '+str(exc))
        return result
    if not isinstance(manifest, dict) or manifest.get('schema') != 'aegis-bundle-v1' or not isinstance(manifest.get('files'), dict):
        result['errors'].append('Unsupported or invalid bundle manifest schema')
        return result
    result['schema'] = manifest['schema']
    expected_names = set()
    for name, meta in sorted(manifest['files'].items()):
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,128}', name) or name in ('.', '..', 'manifest.json'):
            result['errors'].append('Invalid manifest entry name: '+str(name))
            continue
        if not isinstance(meta, dict) or type(meta.get('bytes')) is not int or not isinstance(meta.get('sha256'), str) or not re.fullmatch(r'[a-f0-9]{64}', meta['sha256']):
            result['errors'].append('Invalid manifest metadata for '+name)
            continue
        expected_names.add(name)
        item = target / name
        try:
            fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            result['missing'].append(name)
            continue
        except OSError as exc:
            result['errors'].append(name+': '+str(exc))
            continue
        try:
            with os.fdopen(fd, 'rb') as stream:
                sinfo = os.fstat(stream.fileno())
                if not stat.S_ISREG(sinfo.st_mode):
                    result['errors'].append(name+': not a regular file')
                    continue
                raw = stream.read()
        except OSError as exc:
            result['errors'].append(name+': '+str(exc))
            continue
        result['checked'] += 1
        if len(raw) != meta['bytes'] or hashlib.sha256(raw).hexdigest() != meta['sha256']:
            result['mismatch'].append(name)
    try:
        with os.scandir(target) as entries:
            for entry in entries:
                if entry.name != 'manifest.json' and entry.name not in expected_names:
                    result['unexpected'].append(entry.name)
    except OSError as exc:
        result['errors'].append('Cannot scan bundle directory: '+str(exc))
    result['unexpected'].sort()
    result['valid'] = not (result['missing'] or result['mismatch'] or result['unexpected'] or result['errors'])
    return result
