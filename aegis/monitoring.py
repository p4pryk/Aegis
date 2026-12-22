"""Small bounded operational counters; no raw event data."""
import collections
import time


class Meter:
    def __init__(self):
        self.since = time.monotonic()
        self.count = 0
        self.loops = collections.deque(maxlen=256)

    def add(self, count, seconds):
        self.count += count
        self.loops.append(seconds*1000)

    def snapshot(self):
        now = time.monotonic()
        ordered = sorted(self.loops)
        result = {'records_per_second': round(self.count/max(.001, now-self.since), 1),
                  'loop_p95_ms': round(ordered[min(len(ordered)-1, int(len(ordered)*.95))], 2) if ordered else 0}
        self.count = 0
        self.since = now
        return result


def case_timing(engine, identifier, result):
    now = time.time()
    created = engine.db.execute('SELECT created_at FROM cases WHERE id=?', (identifier,)).fetchone()[0]
    row = engine.db.execute("SELECT max(time) FROM case_status_history WHERE case_id=? AND status='awaiting_analysis'", (identifier,)).fetchone()
    ready = row[0] or now
    started = result.get('started_at', now)
    completed = result.get('completed_at', now)
    if not all(type(v) in (int, float) and 0 <= v <= now+5 for v in (started, completed)):
        return
    engine.db.execute('INSERT OR REPLACE INTO case_timings(case_id,collection_ms,model_queue_ms,model_ms,result_wait_ms) VALUES (?,?,?,?,?)',
                      (identifier, max(0, ready-created)*1000, max(0, started-ready)*1000,
                       max(0, completed-started)*1000, max(0, now-completed)*1000))


def process_state(pid,start_ticks=None):
    """Probe liveness independently of event traffic; reject a recycled PID."""
    import pathlib
    try:
        raw=(pathlib.Path('/proc')/str(int(pid))/'stat').read_text()
        fields=raw[raw.rfind(')')+2:].split()
        if start_ticks is not None and int(fields[19])!=start_ticks:return 'exited'
        return 'stopped' if fields[0] in ('T','t') else 'exited' if fields[0] in ('Z','X') else 'running'
    except (OSError,ValueError,TypeError,IndexError):return 'unavailable'


def service_active(unit):
    import subprocess
    try:
        result=subprocess.run(['systemctl','is-active',unit],capture_output=True,text=True,timeout=2)
        return result.stdout.strip()=='active'
    except (OSError,subprocess.TimeoutExpired):return False


def audit_parse_counts(gap, acknowledgement):
    """Return total, acknowledged, unresolved; malformed state never clears a gap."""
    if gap is None or gap == {}:
        return (0,0,False) if acknowledgement is None or acknowledgement == {} else (None,0,True)
    if not isinstance(gap,dict):return None,0,True
    total=gap.get('count',1)  # Records from older releases had no counter.
    if type(total) is not int or total<1:return None,0,True
    if acknowledgement is None or acknowledgement=={}:return total,0,True
    if not isinstance(acknowledgement,dict):return total,0,True
    reviewed=acknowledgement.get('count')
    if type(reviewed) is not int or not 1<=reviewed<=total:return total,0,True
    return total,reviewed,reviewed!=total


def audit_stream_counts(health):
    """Return total, reviewed and unresolved without masking malformed state."""
    total=health.get('stream_gaps',0);reviewed=health.get('stream_reviewed',0)
    if type(total) is not int or total<0 or type(reviewed) is not int or not 0<=reviewed<=total:
        return None,0,True
    return total,reviewed,reviewed!=total


def journal_gap_status(health, acknowledgement):
    """Return (has_gap, unresolved); malformed state or any newer gap never clears a warning."""
    if not isinstance(health, dict):
        return False, False
    gap_at = health.get('cursor_gap_at')
    invalid = health.get('invalid_records', 0)
    dropped = health.get('dropped_events', 0)
    if (gap_at is not None and (type(gap_at) not in (int, float) or gap_at < 0)) or type(invalid) is not int or invalid < 0 or type(dropped) is not int or dropped < 0:
        return True, True
    has_gap = bool(gap_at) or invalid > 0 or dropped > 0
    if not has_gap:
        return False, False
    if not isinstance(acknowledgement, dict):
        return True, True
    ack_gap = acknowledgement.get('cursor_gap_at')
    ack_invalid = acknowledgement.get('invalid_records', 0)
    ack_dropped = acknowledgement.get('dropped_events', 0)
    if (bool(gap_at) and ack_gap != gap_at) or type(ack_invalid) is not int or ack_invalid != invalid or type(ack_dropped) is not int or ack_dropped != dropped:
        return True, True
    return True, False


def source_states(engine,spool,journals,pending,now,kernel_status=None):
    import json
    from journal_stream import arguments
    sources=[]
    def add(name,enabled,alive,last,backlog,lag,loss,reason,unit='records',issue='Loss or possible gap recorded; review history'):
        status='DISABLED' if not enabled else 'DOWN' if not alive else 'GAP' if loss else 'LAGGING' if backlog and lag>=5 else 'QUIET' if not last or now-last>=30 else 'LIVE'
        sources.append(dict(name=name,status=status,last_record_at=last,pending=backlog,lag_seconds=round(lag,1),unit=unit,
                            reason='Disabled by configuration' if not enabled else reason if not alive else issue if loss else 'Collector is alive; backlog is delayed' if status=='LAGGING' else 'Collector is alive; no recent records' if status=='QUIET' else 'Collector is alive; intake is current',
                            loss=loss,checked_at=now))
    health=spool.health();producer={}
    try:producer=json.loads((spool.path.parent/'producer.json').read_text())
    except (OSError,ValueError):pass
    audit=engine.store.state('sensor_health') or {}
    kernel=audit.get('audit',{}) if kernel_status is None else kernel_status
    alive=producer.get('start_ticks') is not None and producer.get('boot_id')==engine.boot_id and process_state(producer.get('pid'),producer.get('start_ticks'))=='running' and service_active('auditd.service') and kernel.get('enabled') in ('1','2')
    assembly=engine.store.state('audit_assembly_gap') or {}
    legacy=engine.store.state('persistence_incomplete') or engine.store.state('persistence_overload')
    assembly_loss=engine.c.get('persistence_enabled',False) and bool(assembly or legacy)
    total,reviewed,unresolved=audit_parse_counts(engine.store.state('audit_parse_error'),engine.store.state('audit_parse_ack'))
    stream_total,stream_reviewed,stream_unresolved=audit_stream_counts(health)
    add('Kernel audit',True,alive,health.get('last_received_at'),health['rows'],health['oldest_seconds'],bool(health.get('dropped') or stream_unresolved or health.get('io_error_at') or health.get('io_error_pending') or int(kernel.get('lost',0)) or assembly_loss or unresolved), 'Audit producer stopped, unavailable, or kernel audit disabled',issue=f"Kernel lost: {kernel.get('lost',0)}; inbox rejected: {health.get('dropped',0)}; audit stream gaps: {stream_total if stream_total is not None else 'unknown'}; reviewed: {stream_reviewed}; I/O loss: {'recorded or pending' if health.get('io_error_at') or health.get('io_error_pending') else 'none'}; audit parse errors: {total if total is not None else 'unknown'}; reviewed: {reviewed}; file audit assembly gap: {'recorded' if assembly_loss else 'none'}; check audit history")
    sources[-1].update(audit_parse_errors=total,audit_parse_reviewed=reviewed,audit_stream_gaps=stream_total,audit_stream_reviewed=stream_reviewed,audit_stream_identity=health.get('identity'))
    journal_active=service_active('systemd-journald.service')
    for key,name in (('ssh','SSH journal'),('journal_context','Service journal')):
        h=journals[key];count,age=pending.get(key,(0,0))
        enabled=arguments(key,engine.c) is not None
        alive=h.get('start_ticks') is not None and h.get('connected') and process_state(h.get('pid'),h.get('start_ticks'))=='running' and journal_active
        has_gap,gap_unresolved=journal_gap_status(h,engine.store.state('journal_loss_ack_'+key))
        add(name,enabled,alive,h.get('last_received_at'),count,age,gap_unresolved, 'Journal reader stopped or unavailable',issue=f"Cursor gap: {'recorded' if h.get('cursor_gap_at') else 'none'}; invalid records: {h.get('invalid_records',0)}")
        sources[-1].update(journal_gap_reviewed=bool(has_gap and not gap_unresolved))
    h=getattr(engine,'app_health',{})
    # The bundled application's broker is the producer of the trusted JSONL file.
    producer_ok=all(service_active(unit) for unit in ('aegis-target-broker.service','aegis-target.service')) if engine.c.get('application_enabled',False) else False
    add('Application',engine.c.get('application_enabled',False),h.get('connected') and producer_ok and now-h.get('checked_at',0)<15,h.get('last_received_at'),h.get('pending_bytes',0),h.get('pending_seconds',0),bool(h.get('invalid_records') or engine.store.state('app_source_gap')), 'Application log unreadable or producer stopped',unit='bytes',issue=(engine.store.state('app_source_gap') or {}).get('reason','Invalid application records observed'))
    return sources


def visible_sources(data,now):
    """A stale core cannot paint last-known collector states as current."""
    health=data.get('sensor_health',{});sources=health.get('sources',[])
    if not sources:return [dict(name=name,status='UNKNOWN',reason='Waiting for source health',pending=0,unit='records',lag_seconds=0,last_record_at=None) for name in ('Kernel audit','SSH journal','Service journal','Application')]
    stale=not 0<=now-health.get('time',0)<15
    return [dict(source,status='STALE',reason='Core health expired; collector state is unknown') if stale else dict(source) for source in sources]


def model_health(directory,now=None):
    """Read bounded worker diagnostics; never use them to authorize a response."""
    import json,pathlib,math,os,stat
    try:
        fd=os.open(pathlib.Path(directory)/'heartbeat.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd) as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size>16384:raise ValueError('invalid heartbeat file')
            data=json.loads(stream.read(16385))
        # The worker may refresh the file while we read it. Sample the clock
        # afterwards so a fresh heartbeat is not mistaken for a future one.
        now=time.time() if now is None else now
        stamp=data['time']
        if type(stamp) not in (int,float) or not 0<=now-stamp<45:raise ValueError('stale')
        statuses=('ANALYZING','IDLE','WAITING FOR MODEL','BUDGET EXHAUSTED','RESPONSE BUDGET RESERVED','MODEL UNAVAILABLE','CLOCK SKEW')
        if data['status'] not in statuses:raise ValueError('unknown state')
        result={'time':stamp,'status':data['status']}
        for key in ('pending','oldest_seconds','hourly_calls','cap','reserve','budget_resets_at','unavailable_until'):
            value=data.get(key,0)
            if type(value) not in (int,float) or not math.isfinite(value) or value<0:raise ValueError('invalid counter')
            result[key]=value
        return result
    except (OSError,ValueError,TypeError,KeyError):return {'time':time.time() if now is None else now,'status':'MODEL UNAVAILABLE'}
