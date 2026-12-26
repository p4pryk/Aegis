"""Bounded retention of terminal cases and stale model output; explicit case export."""
import argparse
import fcntl
import json
import os
import pathlib
import re
import sqlite3
import stat
import time

TABLES = ('case_events', 'case_status_history', 'case_versions', 'response_runs',
          'response_steps', 'response_attempts', 'case_timings', 'case_parts', 'analysis_queue')
ACTIVE = ('collecting', 'awaiting_analysis', 'recognized')
REVIEW = ('review_required', 'analysis_error', 'defense_error')


def operator_identity():
    sudo_uid=os.environ.get('SUDO_UID','')
    return {'uid':os.getuid(),'effective_uid':os.geteuid(),
            'sudo_uid':int(sudo_uid) if re.fullmatch(r'[0-9]{1,10}',sudo_uid) else None}


def storage(db):
    page = db.execute('PRAGMA page_size').fetchone()[0]
    total = db.execute('PRAGMA page_count').fetchone()[0]
    free = db.execute('PRAGMA freelist_count').fetchone()[0]
    return {'database_bytes': page*total, 'database_used_bytes': page*(total-free)}


def rotate_consumed_app_log(engine):
    path = engine.c.get('application_log', '/var/log/defense-agent/application.jsonl')
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    except FileNotFoundError:
        return False
    with os.fdopen(fd, 'r+') as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Untrusted application log')
        if info.st_size < engine.c.get('application_log_max_bytes', 16*1024*1024):
            return False
        with engine.store.atomic():
            offset = engine.store.state('app_offset') or {}
            if offset.get('ino') != info.st_ino or offset.get('offset') != info.st_size:
                return False  # Never discard unread telemetry to meet a size target.
            file.truncate(0)
            file.flush()
            os.fsync(file.fileno())
            engine.store.state('app_offset', {'ino': info.st_ino, 'offset': 0})
        return True


def maintain(engine, now=None):
    now = time.time() if now is None else now
    db = engine.db
    keep = max(600, float(engine.c.get('retention_days', 7))*86400)
    target = int(engine.c.get('database_retention_bytes', 128*1024*1024))
    before = storage(db)
    # Bounded deletion; only completed cases older than the correlation window qualify.
    cutoff = now-600 if before['database_used_bytes'] > target else now-keep
    with engine.store.atomic():
        protected = ACTIVE + REVIEW
        placeholders = ','.join('?' for _ in protected)
        ids = [r[0] for r in db.execute(f"SELECT id FROM cases WHERE status NOT IN ({placeholders}) AND updated_at<? ORDER BY updated_at LIMIT 100", (*protected, cutoff))]
        for identifier in ids:
            for table in TABLES:
                db.execute('DELETE FROM '+table+' WHERE case_id=?', (identifier,))
            db.execute('DELETE FROM cases WHERE id=?', (identifier,))
    removed_files = 0
    directory = pathlib.Path(engine.c.get('ai_results_dir', '/var/lib/defense-agent-ai'))
    file_bytes = 0
    if directory.exists() and not directory.is_symlink():
        for path in directory.glob('*'):
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            file_bytes += info.st_size
            match = re.fullmatch(r'([a-f0-9]{24})-v(\d+)\.(?:json|tmp)', path.name)
            if not match or removed_files >= 500 or info.st_mtime > now-600:
                continue
            case = db.execute('SELECT version,status FROM cases WHERE id=?', (match[1],)).fetchone()
            if not case or int(match[2]) != case[0] or case[1] not in ACTIVE:
                path.unlink(missing_ok=True)
                file_bytes -= info.st_size
                removed_files += 1
    db.execute('PRAGMA incremental_vacuum(128)')
    db.commit()
    app_rotated = rotate_consumed_app_log(engine)
    state = dict(storage(db), time=now, deleted_cases=len(ids), deleted_model_files=removed_files,
                 model_output_bytes=file_bytes, application_log_rotated=app_rotated,
                 target_bytes=target, maximum_bytes=int(engine.c.get('database_max_bytes',256*1024*1024)),
                 free_disk_bytes=__import__('shutil').disk_usage(engine.c['data_dir']).free)
    app_path=pathlib.Path(engine.c.get('application_log','/var/log/defense-agent/application.jsonl'))
    state['application_log_bytes']=app_path.stat().st_size if app_path.exists() else 0
    state['pressure'] = (state['application_log_bytes'] > engine.c.get('application_log_max_bytes',16*1024*1024)) or (state['database_used_bytes'] > target or file_bytes > int(engine.c.get('model_output_max_bytes',32*1024*1024)) or state['free_disk_bytes'] < 128*1024*1024)
    engine.store.state('storage_health', state)
    return state


def export_case(database, identifier, output):
    if not isinstance(identifier, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', identifier):
        raise ValueError('Invalid case ID')
    db = sqlite3.connect(pathlib.Path(database).resolve().as_uri()+'?mode=ro', uri=True)
    db.execute('PRAGMA query_only=ON')
    db.row_factory = sqlite3.Row
    try:
        db.execute('BEGIN')
        case = db.execute('SELECT * FROM cases WHERE id=?', (identifier,)).fetchone()
        if case is None:
            raise ValueError('Case not found (it may have expired under retention policy)')
        result = {'exported_at': time.time(), 'case': dict(case)}
        for table in TABLES:
            result[table] = [dict(r) for r in db.execute('SELECT * FROM '+table+' WHERE case_id=?', (identifier,))]
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as file:
                os.fchmod(file.fileno(), 0o600)
                json.dump(result, file, indent=2)
                file.flush();os.fsync(file.fileno())
        except BaseException:
            try: os.unlink(output)
            except OSError: pass
            raise
    finally:
        db.close()


def list_reviews(database, limit=200):
    """Read-only list of cases awaiting manual review, with exact version and pending-response flag."""
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError('Limit must be 1–1000')
    db = sqlite3.connect(pathlib.Path(database).resolve().as_uri()+'?mode=ro', uri=True, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        db.execute('PRAGMA query_only=ON')
        placeholders = ','.join('?' for _ in REVIEW)
        rows = db.execute(f"""SELECT c.id, c.version, c.status, c.kind, c.subject, c.updated_at,
            (SELECT details_json FROM case_status_history h WHERE h.case_id=c.id AND h.status=c.status ORDER BY h.time DESC LIMIT 1) AS review_details,
            EXISTS(SELECT 1 FROM response_steps s WHERE s.case_id=c.id AND s.status IN ('pending','running')) AS pending_response
            FROM cases c WHERE c.status IN ({placeholders}) ORDER BY c.updated_at DESC LIMIT ?""", (*REVIEW, limit)).fetchall()
        out = []
        for row in rows:
            reason = ''
            try:
                detail = json.loads(row['review_details']) if row['review_details'] else {}
                if isinstance(detail, dict) and detail.get('error'):
                    reason = re.sub(r'\b[0-9a-f]{32,}\b', '[redacted]', str(detail['error']), flags=re.I)
            except (ValueError, TypeError):
                pass
            out.append({
                'id': row['id'], 'version': row['version'], 'status': row['status'], 'kind': row['kind'],
                'subject': re.sub(r'\b[0-9a-f]{32,}\b', '[redacted]', str(row['subject'] or ''), flags=re.I),
                'updated_at': row['updated_at'], 'pending_response': bool(row['pending_response']), 'reason': reason,
            })
        return out
    finally:
        db.close()


def resolve_review(database, identifier, version, reason):
    """Record an operator's review; this does not execute or undo a response."""
    if os.geteuid() != 0: raise PermissionError('Run as root')
    if not re.fullmatch(r'[a-f0-9]{24}', identifier) or type(version) is not int or version < 1:
        raise ValueError('Invalid case ID or version')
    if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 500:
        raise ValueError('A reason of 1–500 characters is required')
    db = sqlite3.connect(pathlib.Path(database).resolve().as_uri()+'?mode=rw', uri=True)
    try:
        db.execute('BEGIN IMMEDIATE')
        case = db.execute('SELECT version,status FROM cases WHERE id=?', (identifier,)).fetchone()
        if not case or case[0] != version or case[1] not in REVIEW:
            raise ValueError('Case or version changed, or no review is pending')
        if db.execute("SELECT 1 FROM response_steps WHERE case_id=? AND status IN ('pending','running')", (identifier,)).fetchone():
            raise ValueError('Response is still pending; inspect it before closing the review')
        now = time.time()
        details = {'reason': reason.strip(), 'version': version, 'previous_status': case[1],**operator_identity()}
        db.execute("UPDATE cases SET status='review_closed',updated_at=? WHERE id=?", (now, identifier))
        db.execute('INSERT INTO case_status_history VALUES (?,?,?,?)',
                   (identifier, 'review_closed', now, json.dumps(details)))
        db.commit()
    finally:
        db.close()


def acknowledge_audit_parse(database, expected_count, reason):
    """Record review of a specific audit gap without pretending to recover records."""
    from monitoring import audit_parse_counts
    if os.geteuid()!=0:raise PermissionError('Run as root')
    if type(expected_count) is not int or expected_count<1:raise ValueError('Invalid expected count')
    if not isinstance(reason,str) or not 1<=len(reason.strip())<=500:raise ValueError('A reason of 1–500 characters is required')
    db=sqlite3.connect(pathlib.Path(database).resolve().as_uri()+'?mode=rw',uri=True,timeout=10)
    try:
        db.execute('BEGIN IMMEDIATE')
        values={key:json.loads(value) for key,value in db.execute("SELECT key,value FROM state WHERE key IN ('audit_parse_error','audit_parse_ack')")}
        gap=values.get('audit_parse_error');total,_,unresolved=audit_parse_counts(gap,values.get('audit_parse_ack'))
        if total!=expected_count or not unresolved:raise ValueError('Audit gap changed or is already reviewed; inspect current source health')
        if not isinstance(gap,dict):raise ValueError('Invalid audit gap; manual investigation required')
        now=time.time()
        entry={'time':now,'count':total,'reason':reason.strip(),**operator_identity(),
               'gap_time':gap.get('time'),'last_record_id':gap.get('last_record_id')}
        db.execute('CREATE TABLE IF NOT EXISTS audit_gap_reviews(time REAL,count INTEGER,details_json TEXT)')
        db.execute('INSERT INTO audit_gap_reviews VALUES (?,?,?)',(now,total,json.dumps(entry)))
        db.execute("INSERT OR REPLACE INTO state VALUES ('audit_parse_ack',?)",(json.dumps(entry),))
        db.commit()
    finally:db.close()


def audit_gap_history(database):
    db=sqlite3.connect(pathlib.Path(database).resolve().as_uri()+'?mode=ro',uri=True,timeout=10)
    try:
        db.execute('PRAGMA query_only=ON')
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_gap_reviews'").fetchone():return []
        return [json.loads(row[0]) for row in db.execute('SELECT details_json FROM audit_gap_reviews ORDER BY rowid DESC LIMIT 100')]
    finally:db.close()


def acknowledge_audit_stream(database, expected_identity, expected_count, reason):
    """Acknowledge one exact inbox generation and count under its write lock."""
    from monitoring import audit_stream_counts
    if os.geteuid()!=0:raise PermissionError('Run as root')
    if not isinstance(expected_identity,str) or not re.fullmatch('[a-f0-9]{32}',expected_identity):raise ValueError('Invalid inbox identity')
    if type(expected_count) is not int or expected_count<1:raise ValueError('Invalid expected count')
    if not isinstance(reason,str) or not 1<=len(reason.strip())<=500:raise ValueError('A reason of 1–500 characters is required')
    db=sqlite3.connect(pathlib.Path(database).resolve().as_uri()+'?mode=rw',uri=True,timeout=10)
    try:
        db.execute('BEGIN IMMEDIATE')
        values=dict(db.execute("SELECT key,value FROM meta WHERE key IN ('identity','stream_gaps','stream_reviewed')"))
        total,_,unresolved=audit_stream_counts(values)
        if values.get('identity')!=expected_identity or total!=expected_count or not unresolved:
            raise ValueError('Inbox or stream gap changed or is already reviewed; inspect current source health')
        entry={'time':time.time(),'inbox_identity':expected_identity,'count':total,'reason':reason.strip(),**operator_identity()}
        db.execute('CREATE TABLE IF NOT EXISTS stream_gap_reviews(time REAL,count INTEGER,details_json TEXT)')
        db.execute('INSERT INTO stream_gap_reviews VALUES (?,?,?)',(entry['time'],total,json.dumps(entry)))
        db.execute("INSERT OR REPLACE INTO meta VALUES ('stream_reviewed',?)",(total,))
        db.commit()
    finally:db.close()


def audit_stream_history(database):
    db=sqlite3.connect(pathlib.Path(database).resolve().as_uri()+'?mode=ro',uri=True,timeout=10)
    try:
        db.execute('PRAGMA query_only=ON')
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stream_gap_reviews'").fetchone():return []
        return [json.loads(row[0]) for row in db.execute('SELECT details_json FROM stream_gap_reviews ORDER BY rowid DESC LIMIT 100')]
    finally:db.close()


def acknowledge_journal_gap(database, source, reason):
    """Record review of a journal cursor/invalid/drop gap without pretending to recover logs."""
    from monitoring import journal_gap_status
    if os.geteuid()!=0:raise PermissionError('Run as root')
    if source not in ('ssh','journal_context'):raise ValueError('Journal source must be ssh or journal_context')
    if not isinstance(reason,str) or not 1<=len(reason.strip())<=500:raise ValueError('A reason of 1–500 characters is required')
    db=sqlite3.connect(pathlib.Path(database).resolve().as_uri()+'?mode=rw',uri=True,timeout=10)
    try:
        db.execute('BEGIN IMMEDIATE')
        loss_key='journal_loss_'+source;ack_key='journal_loss_ack_'+source
        values={key:json.loads(value) for key,value in db.execute('SELECT key,value FROM state WHERE key IN (?,?,?)',(loss_key,ack_key,'sensor_health'))}
        loss=values.get(loss_key) if isinstance(values.get(loss_key),dict) else {}
        sensor=values.get('sensor_health') if isinstance(values.get('sensor_health'),dict) else {}
        hkey='journal' if source=='ssh' else 'journal_context'
        live=sensor.get(hkey) if isinstance(sensor.get(hkey),dict) else {}
        gap_at=live.get('cursor_gap_at') if live.get('cursor_gap_at') is not None else loss.get('cursor_gap_at')
        if loss.get('cursor_gap_at') is not None and (gap_at is None or loss['cursor_gap_at']>gap_at):gap_at=loss['cursor_gap_at']
        invalid=max(int(loss.get('invalid_records',0)),int(live.get('invalid_records',0)))
        dropped=int(live.get('dropped_events',0))
        current={'cursor_gap_at':gap_at,'invalid_records':invalid,'dropped_events':dropped}
        has_gap,unresolved=journal_gap_status(current,values.get(ack_key))
        if not has_gap or not unresolved:
            raise ValueError('Journal gap is absent or already reviewed; inspect current source health')
        now=time.time()
        entry={'time':now,'source':source,'cursor_gap_at':gap_at,'invalid_records':invalid,'dropped_events':dropped,'reason':reason.strip(),**operator_identity()}
        db.execute('CREATE TABLE IF NOT EXISTS journal_gap_reviews(time REAL,source TEXT,details_json TEXT)')
        db.execute('INSERT INTO journal_gap_reviews VALUES (?,?,?)',(now,source,json.dumps(entry)))
        db.execute('INSERT OR REPLACE INTO state VALUES (?,?)',(ack_key,json.dumps(entry)))
        db.commit()
    finally:db.close()


def journal_gap_history(database):
    db=sqlite3.connect(pathlib.Path(database).resolve().as_uri()+'?mode=ro',uri=True,timeout=10)
    try:
        db.execute('PRAGMA query_only=ON')
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='journal_gap_reviews'").fetchone():return []
        return [json.loads(row[0]) for row in db.execute('SELECT details_json FROM journal_gap_reviews ORDER BY rowid DESC LIMIT 100')]
    finally:db.close()


def storage_summary(database):
    """Read-only SQLite storage, retention pressure and case status distribution summary."""
    db=sqlite3.connect(pathlib.Path(database).resolve().as_uri()+'?mode=ro',uri=True,timeout=10)
    try:
        db.execute('PRAGMA query_only=ON')
        sizes=storage(db)
        sizes['freelist_bytes']=max(0,sizes['database_bytes']-sizes['database_used_bytes'])
        tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        cases_by_status={};oldest=None;newest=None;cases_total=0
        if 'cases' in tables:
            for status,count in db.execute('SELECT status, count(*) FROM cases GROUP BY status ORDER BY status'):
                cases_by_status[str(status)]=int(count)
                cases_total+=int(count)
            bounds=db.execute('SELECT min(updated_at), max(updated_at) FROM cases').fetchone()
            if bounds:oldest,newest=bounds[0],bounds[1]
        observations_total=int(db.execute('SELECT count(*) FROM observations').fetchone()[0]) if 'observations' in tables else 0
        health=None
        if 'state' in tables:
            row=db.execute("SELECT value FROM state WHERE key='storage_health'").fetchone()
            if row and row[0]:
                try:
                    parsed=json.loads(row[0])
                    if isinstance(parsed,dict):health=parsed
                except (ValueError,TypeError):pass
        return {
            **sizes,
            'cases_total':cases_total,
            'cases_by_status':cases_by_status,
            'observations_total':observations_total,
            'oldest_case_at':oldest,
            'newest_case_at':newest,
            'storage_health':health,
            'scope':'Read-only local SQLite storage and retention summary; does not modify the database or run vacuum.',
        }
    finally:db.close()


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description='Export a case, list/record reviews, or inspect storage and audit/journal gap history')
    parser.add_argument('case_id',nargs='?');parser.add_argument('--output')
    parser.add_argument('--list-reviews',action='store_true');parser.add_argument('--storage-status',action='store_true');parser.add_argument('--json',action='store_true')
    parser.add_argument('--resolve-review',action='store_true');parser.add_argument('--version',type=int);parser.add_argument('--reason')
    parser.add_argument('--ack-audit-parse',type=int,metavar='COUNT');parser.add_argument('--audit-gap-history',action='store_true')
    parser.add_argument('--ack-journal-gap',choices=('ssh','journal_context'),metavar='SOURCE');parser.add_argument('--journal-gap-history',action='store_true')
    parser.add_argument('--database',default='/var/lib/defense-agent/incidents.db')
    parser.add_argument('--ack-audit-stream',type=int,metavar='COUNT');parser.add_argument('--spool-identity');parser.add_argument('--audit-stream-history',action='store_true')
    parser.add_argument('--spool-database',default='/var/lib/defense-agent-audit/inbox.db')
    args=parser.parse_args()
    stream_requested=args.ack_audit_stream is not None or args.spool_identity is not None or args.audit_stream_history
    journal_requested=args.ack_journal_gap is not None or args.journal_gap_history
    if not stream_requested and not journal_requested and args.storage_status and not args.list_reviews and not args.case_id and not args.output and not args.resolve_review and args.version is None and args.reason is None and args.ack_audit_parse is None and not args.audit_gap_history:
        info=storage_summary(args.database)
        if args.json:print(json.dumps(info,indent=2))
        else:
            print('AEGIS / LOCAL STORAGE STATUS')
            print(f"Database: {info['database_used_bytes']} used / {info['database_bytes']} total bytes (freelist: {info['freelist_bytes']} bytes)")
            print(f"Cases: {info['cases_total']} · Observations: {info['observations_total']}")
            if info['cases_by_status']:
                print('By status: '+', '.join(f'{k}={v}' for k,v in info['cases_by_status'].items()))
            if isinstance(info.get('storage_health'),dict) and isinstance(info['storage_health'].get('pressure'),bool):
                print('Pressure: '+('YES' if info['storage_health']['pressure'] else 'no'))
            print(info['scope'])
    elif not stream_requested and not journal_requested and not args.storage_status and args.list_reviews and not args.case_id and not args.output and not args.resolve_review and args.version is None and args.reason is None and args.ack_audit_parse is None and not args.audit_gap_history:
        items=list_reviews(args.database)
        if args.json:print(json.dumps(items,indent=2))
        elif not items:print('No cases currently require review.')
        else:
            for item in items:
                blocked=' [PENDING RESPONSE]' if item['pending_response'] else ''
                extra=' — '+item['reason'] if item['reason'] else ''
                print(f"{item['id']} v{item['version']} [{item['status'].upper()}] {item['kind']} ({item['subject']}){blocked}{extra}")
    elif not stream_requested and not journal_requested and not args.storage_status and not args.list_reviews and args.resolve_review and args.case_id and not args.output and args.version is not None and args.reason and args.ack_audit_parse is None and not args.audit_gap_history:
        resolve_review(args.database,args.case_id,args.version,args.reason);print('Review recorded; no response or rollback was performed.')
    elif not stream_requested and not journal_requested and not args.storage_status and not args.list_reviews and args.output and args.case_id and not args.resolve_review and args.version is None and args.reason is None and args.ack_audit_parse is None and not args.audit_gap_history:
        export_case(args.database,args.case_id,args.output)
    elif not stream_requested and not journal_requested and not args.storage_status and not args.list_reviews and args.ack_audit_parse is not None and args.reason and not args.case_id and not args.output and not args.resolve_review and args.version is None and not args.audit_gap_history:
        acknowledge_audit_parse(args.database,args.ack_audit_parse,args.reason);print('Audit gap review recorded; lost records were not recovered.')
    elif not stream_requested and not journal_requested and not args.storage_status and not args.list_reviews and args.audit_gap_history and not args.case_id and not args.output and not args.resolve_review and args.version is None and args.reason is None and args.ack_audit_parse is None:
        print(json.dumps(audit_gap_history(args.database),indent=2))
    elif not stream_requested and not args.storage_status and not args.list_reviews and args.ack_journal_gap and args.reason and not args.journal_gap_history and not args.case_id and not args.output and not args.resolve_review and args.version is None and args.ack_audit_parse is None and not args.audit_gap_history:
        acknowledge_journal_gap(args.database,args.ack_journal_gap,args.reason);print('Journal gap review recorded; lost records were not recovered.')
    elif not stream_requested and not args.storage_status and not args.list_reviews and args.journal_gap_history and not args.ack_journal_gap and not args.case_id and not args.output and not args.resolve_review and args.version is None and args.reason is None and args.ack_audit_parse is None and not args.audit_gap_history:
        print(json.dumps(journal_gap_history(args.database),indent=2))
    elif not journal_requested and not args.storage_status and not args.list_reviews and args.ack_audit_stream is not None and args.spool_identity and args.reason and not args.audit_stream_history and not args.case_id and not args.output and not args.resolve_review and args.version is None and args.ack_audit_parse is None and not args.audit_gap_history:
        acknowledge_audit_stream(args.spool_database,args.spool_identity,args.ack_audit_stream,args.reason);print('Audit stream gap review recorded; lost records were not recovered.')
    elif not journal_requested and not args.storage_status and not args.list_reviews and args.audit_stream_history and args.ack_audit_stream is None and args.spool_identity is None and args.reason is None and not args.case_id and not args.output and not args.resolve_review and args.version is None and args.ack_audit_parse is None and not args.audit_gap_history:
        print(json.dumps(audit_stream_history(args.spool_database),indent=2))
    else:parser.error('Choose one export, storage-status, review or audit/journal-gap operation; run --help for options')
