"""Shape check for a console snapshot loaded from a file.

The agent writes well-formed rows, but ``--data-file`` and ``--compare`` accept
any JSON. ``normalize`` keeps what has the expected shape and drops the rest, so
a damaged or hand-edited file renders as missing data instead of stopping the
console. It never repairs, infers or invents evidence.
"""
import json
import math

NUMBERS = {'time', 'pid', 'rejections', 'analysis_window', 'queue_window', 'lost', 'dropped_events', 'backpressure_count', 'dropped', 'stream_gaps', 'stream_reviewed',
           'records_per_second', 'journal_queue_depth', 'response_pending', 'pending', 'hourly_calls', 'cap', 'reserve', 'total', 'last_event', 'version', 'position',
           'attempts', 'read', 'parsed', 'unrecognized', 'duplicates', 'stale', 'invalid', 'gaps', 'part', 'actions', 'collecting', 'awaiting_analysis', 'confidence',
           'event_time', 'io_error_pending', 'audit_parse_reviewed', 'stream_recovered', 'minimum_confidence', 'failure_count', 'distinct_accounts', 'unique_events'}
NUMBER_SUFFIXES = ('_ms', '_seconds', '_at', '_bytes', '_count', '_errors', '_gaps', '_depth')
DICTS = {'correlation_overload', 'heartbeat', 'sensor_health', 'storage_health', 'response_worker', 'model_health', 'latest_timing', 'queue_counts', 'audit', 'journal', 'journal_context',
         'audit_spool', 'system_log_coverage', 'coverage_check', 'journal_counts', 'paths', 'details', 'policy', 'continuation', 'history_context', 'event_counts', 'audited_inode', 'action', 'result'}
ROWS = {'cases', 'observations', 'responses', 'response_steps', 'review_cases', 'queue_rows', 'metrics', 'sources', 'application_coverage', 'events', 'edges', 'signals'}
LISTS = {'categories', 'allowed_actions', 'web_signals', 'parts'}
ENCODED = {'evidence_json': dict, 'analysis_json': dict, 'result_json': list, 'action_json': dict, 'review_details': dict}
REQUIRED = {'cases': ('id',), 'review_cases': ('id',), 'queue_rows': ('id',), 'sources': ('name', 'status'), 'events': ('event_id', 'event_time', 'kind'), 'edges': ('from', 'to'), 'application_coverage': ('application', 'name', 'format', 'path'), 'rows': ('name', 'status')}
DEFAULTS = {'cases': {'kind': 'unknown', 'subject': '--', 'status': 'unknown', 'updated_at': 0}, 'review_cases': {'kind': 'unknown', 'subject': '--', 'status': 'unknown', 'updated_at': 0},
            'observations': {'time': 0, 'source': '--', 'kind': 'unknown', 'subject': '--', 'description': ''}, 'events': {'subject': '--', 'details': {}},
            'queue_rows': {'kind': 'unknown', 'subject': '--', 'reason': 'UNKNOWN', 'boot_id': '', 'part': None, 'version': 0},
            'rows': {'evidence': '', 'next_step': ''}}
BOOLEANS = {'pressure', 'eligible', 'verified', 'undo_available', 'attack', 'queue_available', 'response_steps_more', 'review_more', 'response_history_more', 'earlier_parts_omitted'}
MOMENTS = {'time', 'event_time', 'last_event', 'first_event'}
DEPTH = 8


def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def numeric(key):
    return key in NUMBERS or key.endswith(NUMBER_SUFFIXES)


def scalar(key, value, parent=''):
    """A value for a plain field, or ``KeyError`` when it cannot be used."""
    if key in BOOLEANS:
        if isinstance(value, bool) or value is None: return value
        raise KeyError(key)
    if key in MOMENTS or key.endswith('_at'):
        # A moment outside the representable range cannot be shown as a time.
        if is_number(value) and 0 <= value < 4e9: return value
        raise KeyError(key)
    if parent == 'event_counts':
        if is_number(value): return value
        raise KeyError(key)
    if numeric(key) or parent == 'details' and is_number(value):
        if is_number(value): return value
        if value is None and key in ('part',): return None
        raise KeyError(key)
    # Every other field is text to the views: keep strings, spell numbers out, drop the rest.
    if isinstance(value, str): return value
    if is_number(value) or (isinstance(value, bool) and key == 'enabled'): return value if key == 'enabled' else str(value)
    raise KeyError(key)


def table(name, value, depth):
    out = []
    for row in value if isinstance(value, list) else []:
        if name == 'signals' and isinstance(row, dict): out.append(record(row, depth+1)); continue
        if not isinstance(row, dict): continue
        row = record(row, depth+1, name)
        for key, default in DEFAULTS.get(name, {}).items(): row.setdefault(key, {} if isinstance(default, dict) else default)
        if all(row.get(key) not in (None, '') for key in REQUIRED.get(name, ())):
            out.append(row)
    return out


def record(value, depth=0, parent=''):
    """A dict with only usable fields. Unknown containers are dropped; unknown scalars are kept."""
    out = {}
    if not isinstance(value, dict) or depth > DEPTH: return out
    for key, item in value.items():
        if not isinstance(key, str): continue
        if key in ENCODED:
            kind = ENCODED[key]
            try: decoded = json.loads(item) if isinstance(item, str) else item
            except (ValueError, RecursionError): decoded = None
            if isinstance(decoded, dict) and (kind is dict or key == 'result_json'): decoded = record(decoded, depth+1, key)
            elif kind is dict: decoded = {}
            else: decoded = [record(row, depth+1, key) for row in decoded if isinstance(row, dict)] if isinstance(decoded, list) else []
            out[key] = json.dumps(decoded)
        elif key in ROWS: out[key] = table(key, item, depth)
        elif key == 'rows':
            # audit_spool.rows is a count; coverage_check.rows is a table.
            if isinstance(item, list) and parent == 'coverage_check': out[key] = table('rows', item, depth)
            elif is_number(item) and parent != 'coverage_check': out[key] = item
        elif key in DICTS:
            # A receipt names its action as text; a response result carries the action as an object.
            if isinstance(item, dict) and not (key == 'action' and parent in ('action', 'responses')): out[key] = record(item, depth+1, key)
            elif key == 'action' and isinstance(item, str) and parent != 'result_json': out[key] = item
        elif key in LISTS: out[key] = [entry if isinstance(entry, str) else record(entry, depth+1, key) for entry in item if isinstance(entry, str) or key == 'allowed_actions' and isinstance(entry, dict)] if isinstance(item, list) else []
        elif isinstance(item, (dict, list)): continue
        else:
            try: out[key] = scalar(key, item, parent)
            except KeyError: continue
    return out


def normalize(data):
    """The snapshot with every malformed part removed; ``{}`` when it is not an object at all."""
    return record(data) if isinstance(data, dict) else {}
