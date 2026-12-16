"""Synthetic console snapshot for demonstrations and screenshots.

Nothing here is read from a host: every address is from a documentation
range and every identifier is invented. The stream advances with the clock so
the live console has something to animate.
"""
import hashlib, json, math, random

BOOT = 'demo-boot-0001'
ATTACKER = '203.0.113.77'
SPRAYER = '198.51.100.23'
ADMIN = '192.0.2.14'


def ident(*parts):
    return hashlib.sha256(':'.join(str(p) for p in parts).encode()).hexdigest()[:24]


def event(name, when, kind, subject, **details):
    return {'event_id': ident('event', name), 'event_time': when, 'kind': kind, 'subject': subject, 'details': details}


def case(name, kind, status, updated, events, edges=(), allowed=(), analysis=None, results=(), signals=(), subject='', policy=None, **extra):
    ids = {e['event_id'] for e in events}
    evidence = {'events': events, 'edges': [dict(e) for e in edges if e['from'] in ids and e['to'] in ids], 'signals': list(signals),
                'allowed_actions': list(allowed), 'policy': policy or {'mode': 'correlated', 'minimum_confidence': .85}}
    return dict({'id': ident('case', name), 'created_at': updated-40, 'updated_at': updated, 'kind': kind, 'subject': subject or name, 'version': 2, 'status': status,
                 'evidence_json': json.dumps(evidence), 'analysis_json': json.dumps(analysis or {}), 'result_json': json.dumps(list(results))}, **extra)


def link(a, b, relation):
    return {'from': a['event_id'], 'to': b['event_id'], 'relation': relation}


STREAM = (
    ('auditd', 'process_exec', '/usr/bin/id', 'Process execution; PID {pid}'),
    ('sshd', 'ssh_auth_failure', SPRAYER, 'Authentication failed / unknown account.'),
    ('journald', 'http_request', 'nginx.service', 'GET /health 200'),
    ('application:gateway', 'application_event', 'shop:{rid}', 'Application-reported activity.'),
    ('journald', 'service_event', 'postgresql.service', 'Service state or log event.'),
    ('auditd', 'process_exec', '/usr/bin/systemctl', 'Process execution; PID {pid}'),
    ('sshd', 'ssh_auth_failure', SPRAYER, 'Authentication failed / unknown account.'),
    ('application:backend', 'application_event', 'shop:{rid}', 'Application-reported activity.'),
    ('journald', 'http_request', 'aegis-target.service', 'POST /login 401'),
    ('journald', 'sudo_command', 'deploy', 'Sudo command recorded.'),
    ('application:gateway', 'application_signal', 'shop:{rid}', 'Application security signal.'),
    ('journald', 'http_sqli_signature', 'aegis-target.service', 'POST /login matched an SQL-injection signature'),
    ('auditd', 'security_file_change', '/etc/sudoers.d/90-deploy', 'Identity or permission file changed.'),
    ('sshd', 'ssh_login_success', 'deploy', 'Successful sign-in for account deploy'),
    ('auditd', 'ssh_session_open', 'deploy', 'SSH source linked to audit session'),
    ('journald', 'http_attack_signature', 'nginx.service', 'GET /../../etc/passwd matched a traversal probe'),
)


def observations(now, count=60, step=4):
    """Deterministic event stream: one slot per ``step`` seconds, bursts on some slots."""
    rows = []; slot = int(now//step)
    while len(rows) < count:
        rng = random.Random(slot)
        burst = 3 if slot % 17 == 0 else 2 if slot % 5 == 0 else 1 if slot % 3 else 0
        for n in range(burst):
            source, kind, subject, description = STREAM[rng.randrange(len(STREAM))]
            rid = f'{rng.randrange(16**8):08x}'
            rows.append({'id': ident('obs', slot, n), 'time': slot*step-n*.4-rng.random(), 'source': source, 'kind': kind,
                         'subject': subject.format(rid=rid), 'description': description.format(pid=1000+rng.randrange(60000))})
        slot -= 1
    return sorted(rows, key=lambda r: r['time'], reverse=True)[:count]


def cases(now):
    out = []

    # 1. SQL injection → application account job → kernel-confirmed account: defended.
    t = now-31
    a = event('sqli-request', t, 'http_sqli_signature', 'aegis-target.service', source='journald', ip=ATTACKER, method='POST', status=200, request_id='req-7f3a91')
    b = event('sqli-bypass', t+.2, 'sql_auth_bypass', 'admin', user='admin', ip=ATTACKER, request_id='req-7f3a91', outcome='success', application='aegis-target')
    c = event('sqli-job', t+3.1, 'app_account_job', 'svc_backup', ip=ATTACKER, request_id='req-81c2d0', operation='create_account', pid=4312, boot_id=BOOT)
    d = event('sqli-exec', t+3.3, 'process_exec', '/usr/sbin/useradd', exe='/usr/sbin/useradd', pid=4319, ppid=4312, start_ticks=918822, parent_start_ticks=918410, boot_id=BOOT, uid='0')
    e = event('sqli-account', t+3.4, 'account_created', 'svc_backup', acct='svc_backup', id='1007', pid=4319, start_ticks=918822, boot_id=BOOT)
    actions = [{'action': 'revoke_app_session', 'token': 'redacted'}, {'action': 'quarantine_account', 'user': 'svc_backup'}, {'action': 'block_ip', 'ip': ATTACKER}]
    out.append(case('sqli-account', 'app_sql_account', 'defended', now-14, [a, b, c, d, e],
                    [link(a, b, 'shared_server_generated_request_id'), link(b, c, 'broker_session_and_login_reference'), link(c, d, 'kernel_pid_ppid_boot_and_broker_start_ticks'), link(d, e, 'same_boot_pid_start_ticks_and_audit_identity')],
                    actions, {'attack': True, 'confidence': .96, 'language': 'en', 'summary': 'A login request matching an SQL-injection signature bypassed authentication as admin; the same application session then created the local account svc_backup, confirmed by kernel audit.',
                              'uncertainty': 'The operator of the source address is unknown.', 'next_step': 'Review the application login query and rotate the admin credential.'},
                    [{'action': actions[0], 'status': 'executed', 'result': {'verified': True, 'undo_receipt': ident('receipt', 'session'), 'undo_available': False}},
                     {'action': actions[1], 'status': 'executed', 'result': {'verified': True, 'undo_receipt': ident('receipt', 'account'), 'undo_available': True}},
                     {'action': actions[2], 'status': 'executed', 'result': {'verified': True, 'undo_receipt': ident('receipt', 'ip'), 'undo_available': True}}], subject=ATTACKER))

    # 2. SSH password spraying: suspicious, nothing authorized.
    t = now-210; failures = [event('spray-'+user, t+n*6, 'ssh_auth_failure', SPRAYER, source='sshd journal', user=user, ip=SPRAYER) for n, user in enumerate(('admin', 'root', 'oracle', 'postgres', 'test', 'ubuntu', 'git'))]
    out.append(case('ssh-spray', 'ssh_threshold', 'insufficient_evidence', now-160, failures,
                    [link(failures[n], failures[n+1], 'same_source_and_account_prior_failure_not_causal') for n in range(len(failures)-1)], (),
                    {'attack': True, 'confidence': .71, 'language': 'en', 'summary': 'Seven failed SSH logins for seven different account names from one address within 40 seconds. No successful login or later activity is linked.',
                     'uncertainty': 'A shared address or a misconfigured client can produce the same pattern.', 'next_step': 'Watch for a successful login from this address.'},
                    signals=[{'kind': 'possible_ssh_password_spray', 'distinct_accounts': 7}], subject=SPRAYER))

    # 3. User-level persistence written from an SSH session: review required.
    t = now-330
    s = event('persist-session', t, 'ssh_session_open', 'deploy', user='deploy', ip=ADMIN, session='118', auid='1001', boot_id=BOOT)
    p = event('persist-file', t+41, 'persistence_change', '/home/deploy/.config/systemd/user/sync.service', path='/home/deploy/.config/systemd/user/sync.service', operation='CREATE', pid=5120, start_ticks=921004, audit_session='118', auid='1001', boot_id=BOOT)
    q = event('persist-cron', t+58, 'persistence_change', '/var/spool/cron/crontabs/deploy', path='/var/spool/cron/crontabs/deploy', operation='NORMAL', pid=5133, start_ticks=921377, audit_session='118', auid='1001', boot_id=BOOT)
    out.append(case('persistence', 'persistence_change', 'review_required', now-250, [s, p, q], [link(s, p, 'exact_audit_session_attribution_not_causal'), link(s, q, 'exact_audit_session_attribution_not_causal')], (),
                    {'attack': False, 'confidence': .55, 'language': 'en', 'summary': 'The deploy account added a user-level systemd unit and edited its crontab during one SSH session. File contents are not collected, so intent cannot be assessed.',
                     'uncertainty': 'Both changes are consistent with routine deployment work.', 'next_step': 'Inspect the unit file and crontab entry as an administrator.'}, subject='deploy'))

    # 4. Identity change still waiting for the model.
    t = now-79
    g = event('host-sudoers', t, 'security_file_change', '/etc/sudoers.d/90-deploy', path='/etc/sudoers.d/90-deploy', operation='NORMAL', pid=6002, start_ticks=930112, audit_session='121', auid='1001', boot_id=BOOT)
    h = event('host-group', t+2, 'identity_change', 'deploy', op='add-user-to-group', acct='deploy', grp='sudo', pid=6010, start_ticks=930190, audit_session='121', auid='1001', boot_id=BOOT)
    out.append(case('host-change', 'host_change', 'awaiting_analysis', now-52, [g, h], [link(g, h, 'same_audit_session_context_not_causal')], subject='deploy', queue_reason='ANALYZING', queued_at=now-52))

    # 5. Approved administrator session.
    t = now-520
    m = event('admin-session', t, 'ssh_session_open', 'ops', user='ops', ip=ADMIN, session='97', auid='1000', boot_id=BOOT)
    n = event('admin-account', t+30, 'account_created', 'ci-runner', acct='ci-runner', id='1008', pid=3990, start_ticks=880010, audit_session='97', auid='1000', boot_id=BOOT)
    out.append(case('admin-account', 'ssh_session_account', 'authorized', now-470, [m, n], [link(m, n, 'same_boot_audit_session_and_loginuid')], (),
                    {'attack': False, 'confidence': 1, 'language': 'en', 'origin': 'local-authorization-policy', 'summary': 'Account ci-runner was created by ops, an actor approved by local policy for account management.'},
                    subject='ops', policy={'actor_authorization': 'approved'}))

    # 6. Generic application telemetry whose assessment failed.
    t = now-640; reported = [event('app-'+str(i), t+i, 'application_event', 'shop', source='gateway', application='shop', event='http_request', status=401 if i < 5 else 200, ip=SPRAYER, trust='producer_reported_not_independently_verified') for i in range(6)]
    out.append(case('app-activity', 'application_activity', 'analysis_error', now-600, reported, [link(reported[i], reported[i+1], 'same_reported_application_account_ip_prior_failure_not_causal') for i in range(5)],
                    signals=[{'kind': 'reported_app_success_after_failures', 'failure_count': 5}], subject='shop:alice'))
    return out


def snapshot(now):
    """One complete console snapshot in the shape produced by console.read_snapshot()."""
    listed = cases(now); wave = math.sin(now/7)
    receipts = [
        {'id': ident('receipt', 'ip'), 'time': now-13, 'action': 'block_ip', 'target': ATTACKER, 'state': 'contained', 'eligible': True, 'last_state': 'contained', 'updated_at': now-13, 'error': ''},
        {'id': ident('receipt', 'account'), 'time': now-13.5, 'action': 'quarantine_account', 'target': 'svc_backup', 'state': 'contained', 'eligible': True, 'last_state': 'contained', 'updated_at': now-13.5, 'error': ''},
        {'id': ident('receipt', 'old-ip'), 'time': now-5400, 'action': 'block_ip', 'target': '198.51.100.200', 'state': 'restored', 'eligible': False, 'last_state': 'restored', 'updated_at': now-1800, 'error': ''},
        {'id': ident('receipt', 'old-file'), 'time': now-9000, 'action': 'quarantine_persistence', 'target': '/etc/cron.d/backup-sync', 'state': 'undo_uncertain', 'eligible': False, 'last_state': 'undo_uncertain', 'updated_at': now-8600, 'error': 'Restore verification deadline exceeded; the file state was not confirmed.'},
    ]
    defended = listed[0]; results = json.loads(defended['result_json'])
    steps = [{'case_id': defended['id'], 'position': n, 'status': r['status'], 'attempts': 1, 'action_json': json.dumps(r['action']), 'result_json': json.dumps(r['result'])} for n, r in enumerate(results)]
    waiting = listed[3]
    sources = [
        dict(name='Kernel audit', status='LIVE', last_record_at=now-1, pending=0, lag_seconds=0, unit='records', reason='Collector is alive; intake is current', audit_parse_errors=0, audit_stream_gaps=0),
        dict(name='SSH journal', status='LIVE', last_record_at=now-3, pending=0, lag_seconds=0, unit='records', reason='Collector is alive; intake is current'),
        dict(name='Service journal', status='LAGGING', last_record_at=now-9, pending=212, lag_seconds=6.4, unit='records', reason='Collector is alive; backlog is delayed'),
        dict(name='Application', status='QUIET', last_record_at=now-64, pending=0, lag_seconds=0, unit='bytes', reason='Collector is alive; no recent records'),
        dict(name='App gateway', status='LIVE', last_record_at=now-2, pending=0, lag_seconds=0, unit='bytes', reason='Collector is alive; intake is current', application='shop', read=1840, parsed=1836, unrecognized=4, duplicates=0, stale=0, invalid=0),
        dict(name='App backend', status='GAP', last_record_at=now-140, pending=0, lag_seconds=0, unit='bytes', reason='Invalid application records observed', application='shop', read=912, parsed=905, unrecognized=0, duplicates=2, stale=0, invalid=7),
    ]
    coverage = {'time': now-12, 'gaps': 2, 'rows': [
        {'status': 'READY', 'name': 'Kernel audit rules', 'evidence': 'identity, persistence and authentication watches loaded', 'next_step': 'No action; a loaded watch is not proof of delivery.'},
        {'status': 'READY', 'name': 'SSH authentication', 'evidence': 'ssh.service:active / journal reader connected', 'next_step': 'No action.'},
        {'status': 'PARTIAL', 'name': 'Nginx', 'evidence': 'nginx.service:active, /var/log/nginx/access.log', 'next_step': 'Access logs can use the access adapter; error logs need a supported structured export.'},
        {'status': 'NEEDS CONFIG', 'name': 'PostgreSQL', 'evidence': 'postgresql.service:active, /var/log/postgresql', 'next_step': 'Native database audit/query logs need a supported JSONL export; service logs alone do not cover database activity.'},
        {'status': 'OBSERVED', 'name': 'App gateway', 'evidence': '/var/log/shop/gateway.jsonl / jsonl', 'next_step': 'Selected records parsed in this collector session; other events may still be absent.'}],
        'scope': 'Fixed service/path hints and up to eight configured application files; no log contents, config contents, directory scans or automatic enrollment.'}
    return {
        'heartbeat': {'time': now, 'pid': 812, 'boot_id': BOOT, 'analysis_window': 90, 'response_mode': 'enforce', 'queue_window': 7200},
        'sensor_health': {'time': now, 'audit': {'enabled': '1', 'lost': 0}, 'journal': {'dropped_events': 0, 'backpressure_count': 2}, 'journal_context': {'dropped_events': 0, 'backpressure_count': 1},
                          'audit_spool': {'rows': 3, 'oldest_seconds': .2, 'dropped': 0, 'stream_gaps': 0, 'stream_reviewed': 0}, 'records_per_second': round(41.5+wave*17+math.sin(now/2.3)*6, 1),
                          'loop_p95_ms': round(34.2+wave*5, 1), 'journal_queue_depth': 212, 'journal_oldest_seconds': 6.4, 'response_pending': 0, 'sources': sources, 'coverage_check': coverage,
                          'system_log_coverage': {'enabled': True, 'mode': 'journal', 'journal_counts': {'read': 18233, 'parsed': 17904, 'unrecognized': 329}, 'categories': ['sudo / su', 'service transitions', 'web access (journal)'],
                                                  'paths': {'auth': '/var/log/auth.log'}, 'limitations': 'Only selected units and identifiers are read; unrecognized lines are counted, not stored.'},
                          'application_coverage': [{'application': 'shop', 'name': 'gateway', 'format': 'jsonl', 'path': '/var/log/shop/gateway.jsonl'}, {'application': 'shop', 'name': 'backend', 'format': 'jsonl', 'path': '/var/log/shop/backend.jsonl'}]},
        'storage_health': {'database_used_bytes': 18.4*1048576, 'pressure': False},
        'response_worker': {'time': now, 'status': 'idle'},
        'model_health': {'time': now, 'status': 'ANALYZING', 'pending': 1, 'oldest_seconds': 52, 'hourly_calls': 17, 'cap': 40, 'reserve': 10},
        'latest_timing': {'case_id': defended['id'], 'collection_ms': 5012, 'model_queue_ms': 310, 'model_ms': 3620, 'result_wait_ms': 44, 'response_ms': 1180},
        'metrics': [{'source': 'auditd', 'total': 182440+int(now) % 500, 'last_event': now}, {'source': 'journald', 'total': 61207, 'last_event': now}, {'source': 'sshd', 'total': 9318, 'last_event': now},
                    {'source': 'application:gateway', 'total': 5840, 'last_event': now}, {'source': 'application:backend', 'total': 2912, 'last_event': now}, {'source': 'application', 'total': 640, 'last_event': now}],
        'cases': listed, 'observations': observations(now), 'responses': receipts, 'response_history_status': 'AVAILABLE', 'response_steps': steps, 'response_steps_more': False,
        'review_cases': [dict(c, review_details=json.dumps({'error': 'Model response did not match the expected fields.'} if c['status'] == 'analysis_error' else {})) for c in listed if c['status'] in ('analysis_error', 'review_required')], 'review_more': False,
        'queue_available': True, 'queue_counts': {'collecting': 0, 'awaiting_analysis': 1},
        'queue_rows': [{'id': waiting['id'], 'kind': waiting['kind'], 'subject': waiting['subject'], 'version': 2, 'updated_at': now-52, 'queued_at': now-52, 'boot_id': BOOT, 'reason': 'ANALYZING', 'actions': 0, 'root_id': None, 'part': None}],
    }


def earlier(now, age=900):
    """The synthetic host a quarter of an hour before ``snapshot(now)``: fewer cases, healthy collectors."""
    data = snapshot(now-age); listed = data['cases']
    gone = {listed[0]['id'], listed[3]['id']}
    kept = [dict(c) for c in listed if c['id'] not in gone]
    spray = kept[0]; evidence = json.loads(spray['evidence_json']); evidence['events'] = evidence['events'][:4]
    ids = {e['event_id'] for e in evidence['events']}; evidence['edges'] = [e for e in evidence['edges'] if e['from'] in ids and e['to'] in ids]
    spray.update(status='awaiting_analysis', analysis_json='{}', evidence_json=json.dumps(evidence), queue_reason='ANALYZING')
    data['cases'] = kept; data['responses'] = data['responses'][2:]; data['response_steps'] = []
    data['review_cases'] = [c for c in data['review_cases'] if c['status'] == 'analysis_error']
    for source in data['sensor_health']['sources']:
        if source['status'] in ('LAGGING', 'GAP'): source.update(status='LIVE', pending=0, lag_seconds=0, reason='Collector is alive; intake is current')
    return data
