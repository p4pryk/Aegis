#!/usr/bin/env python3
"""Local policy engine. No model output is executable input."""
from contextlib import contextmanager
from policy import account_allowed, require_enforce
import argparse, collections, signal, grp, hashlib, ipaddress, json, math, os, pathlib, pwd, re, socket, sqlite3, stat, struct, subprocess, threading, time

JOURNAL_HEALTH = {'dropped_events':0,'connected':False}
JOURNAL_CONTEXT_HEALTH = {'dropped_events':0,'connected':False}

class ShutdownFlag:
    def __init__(self):self.requested=False
    def __call__(self,signum,frame):self.requested=True
    def is_set(self):return self.requested

def shutdown_flag():
    flag=ShutdownFlag()
    signal.signal(signal.SIGTERM,flag);signal.signal(signal.SIGINT,flag)
    return flag

DEFAULTS = dict(response_mode='observe', response_users=[], protected_groups=['sudo','wheel','adm'], lab_response_enabled=False, mode='correlated', protected_ips=[], protected_users=['root','labadmin'], ssh_threshold=5, ssh_window=30, block_seconds=600, data_dir='/var/lib/defense-agent', runtime_dir='/run/defense-agent', audit_socket='/run/defense-agent/audit.sock', executor_socket='/run/defense-agent/executor.sock')
DEFAULTS.update(journal_comms=['sudo','su','su-l'], journal_identifiers=['sudo','su','systemd'], journal_units=['aegis-target.service','nginx.service','apache2.service','httpd.service'])

def run(args, ok=(0,)):
    p = subprocess.run(args, capture_output=True, text=True, timeout=10)
    if p.returncode not in ok:
        raise RuntimeError(f'{args[0]} failed ({p.returncode}): {p.stderr[:300]}')
    return p.stdout

def safe_ip(value, config):
    try: ip = ipaddress.ip_address(value)
    except (ValueError,TypeError): return None
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or any(ip in ipaddress.ip_network(network,strict=False) for network in config['protected_ips']): return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return safe_ip(str(ip.ipv4_mapped), config)
    return str(ip)

def ssh_spray_signal(events,ip):
    failures=[]
    for event in events:
        details=event.get('details',{});user=details.get('user');stamp=event.get('event_time')
        if event.get('kind')=='ssh_failure' and details.get('ip')==ip and isinstance(user,str) and re.fullmatch(r'[A-Za-z0-9_.@-]{1,64}',user) and type(stamp) in (int,float) and math.isfinite(stamp):
            failures.append((stamp,user.casefold()))
    if not failures:return []
    latest=max(stamp for stamp,_ in failures)
    accounts={user for stamp,user in failures if 0<=latest-stamp<=120}
    return [dict(kind='possible_ssh_password_spray',distinct_accounts=len(accounts),window_seconds=120)] if len(accounts)>=5 else []

def ssh_success_after_failures(events,ip):
    valid=lambda user:isinstance(user,str) and bool(re.fullmatch(r'[A-Za-z0-9_.@-]{1,64}',user))
    successes=[e for e in events if e.get('kind')=='ssh_success' and e.get('details',{}).get('ip')==ip and valid(e.get('details',{}).get('user')) and type(e.get('event_time')) in (int,float) and math.isfinite(e['event_time'])]
    for success in sorted(successes,key=lambda e:e['event_time'],reverse=True):
        user=success['details']['user'];stamp=success['event_time'];failures=set()
        for event in events:
            details=event.get('details',{});when=event.get('event_time');identifier=event.get('event_id')
            if event.get('kind')=='ssh_failure' and details.get('ip')==ip and details.get('user')==user and isinstance(identifier,str) and type(when) in (int,float) and math.isfinite(when) and 0<=stamp-when<=300:
                failures.add(identifier)
        if len(failures)>=5:return [dict(kind='ssh_success_after_failures',failure_count=len(failures),window_seconds=300)]
    return []

def trusted_file(path):
    s = os.lstat(path)
    return stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022

def ssh_response_user(user,config):
    scoped=user in config.get('ssh_response_users',[]) or bool(config.get('ssh_lab_users_enabled',False) and re.fullmatch(r'lab_[a-z0-9_]{1,24}',user))
    return scoped and account_allowed(user,dict(config,response_users=[user],lab_response_enabled=False))

def audit_processes(boot_id,session,auid):
    if type(session) is not int or type(auid) is not int or session<0 or session>=4294967295 or auid<1000 or auid==65534:raise ValueError('invalid session identity')
    if pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=boot_id:raise ValueError('session belongs to previous boot')
    result=[]
    for base in pathlib.Path('/proc').iterdir():
        if not base.name.isdigit():continue
        try:
            if int((base/'sessionid').read_text())==session and int((base/'loginuid').read_text())==auid:
                snap=process_snapshot(int(base.name))
                if snap and snap['pid']>1:result.append(snap)
        except (OSError,ValueError):continue
    return result

class Executor:
    def __init__(self, config): self.c=config
    def firewall_init(self):
        # Only this table is managed; never alter unrelated firewall rules.
        exists = subprocess.run(['nft','list','table','inet','defense_lab'],capture_output=True).returncode == 0
        if not exists:
            rules="""table inet defense_lab {
    set blocked4 {
        type ipv4_addr
        flags timeout
    }
    set blocked6 {
        type ipv6_addr
        flags timeout
    }
    chain ingress {
        type filter hook input priority -10; policy accept;
        ip saddr @blocked4 counter drop
        ip6 saddr @blocked6 counter drop
    }
}
"""
            p=subprocess.run(['nft','-f','-'],input=rules,text=True,capture_output=True)
            if p.returncode: raise RuntimeError(p.stderr)
    def execute(self, request, undo_token=None):
        require_enforce(self.c)
        if request.get('action') == 'quarantine_persistence':
            from persistence import quarantine
            return quarantine(request)
        if request.get('action') == 'revoke_app_session':
            if set(request)!={'action','session'} or not re.fullmatch('[a-f0-9]{32}',request.get('session','')):raise ValueError('Invalid application session')
            from vulnerable_app import rpc
            result=rpc({'op':'revoke','session':request['session']})
            if result.get('verified') is not True:raise RuntimeError('Application session revocation not verified')
            return result
        if request.get('action') == 'block_ip':
            ip=safe_ip(request.get('ip'),self.c)
            if not ip: raise ValueError('protected or invalid IP')
            ttl=int(self.c['block_seconds'])
            if 'expires_at' in request:ttl=min(ttl,int(request['expires_at']-time.time()))
            if not 1 <= ttl <= 3600: raise ValueError('invalid TTL')
            family='blocked4' if ipaddress.ip_address(ip).version==4 else 'blocked6'
            # add is idempotent while present; don't reset expiry on repeated incident.
            present=subprocess.run(['nft','get','element','inet','defense_lab',family,'{',ip,'}'],capture_output=True).returncode==0
            if not present:
                comment=['comment','"aegis-undo-'+undo_token+'"'] if undo_token else []
                run(['nft','add','element','inet','defense_lab',family,'{',ip,'timeout',f'{ttl}s',*comment,'}'])
            run(['nft','get','element','inet','defense_lab',family,'{',ip,'}'])
            return dict(verified=True,ip=ip,ttl=ttl,already_present=present)
        if request.get('action') == 'terminate_session':
            if set(request)!={'action','boot_id','session','auid','user'}:raise ValueError('invalid session fields')
            user=request['user'];account=pwd.getpwnam(user)
            if user in self.c['protected_users'] or account.pw_uid!=request['auid']:raise ValueError('protected session')
            if not ssh_response_user(user,self.c):raise ValueError('session outside response scope')
            processes=audit_processes(request['boot_id'],request['session'],request['auid'])
            killed=[]
            for proc in processes:
                try:
                    fd=os.pidfd_open(proc['pid'])
                    try:
                        current=process_snapshot(proc['pid']);base=pathlib.Path('/proc')/str(proc['pid'])
                        if current and current['start_ticks']==proc['start_ticks'] and int((base/'sessionid').read_text())==request['session'] and int((base/'loginuid').read_text())==request['auid']:
                            signal.pidfd_send_signal(fd,signal.SIGKILL);killed.append(proc['pid'])
                    finally:os.close(fd)
                except ProcessLookupError:continue
                except FileNotFoundError:continue
            deadline=time.monotonic()+2
            while audit_processes(request['boot_id'],request['session'],request['auid']) and time.monotonic()<deadline:time.sleep(.05)
            remaining=audit_processes(request['boot_id'],request['session'],request['auid'])
            if remaining:raise RuntimeError('session termination not verified')
            return dict(verified=True,session=request['session'],auid=request['auid'],user=user,killed_pids=killed,already_closed=not processes)
        if request.get('action') == 'quarantine_account':
            name=request.get('user','')
            if not account_allowed(name,self.c): raise ValueError('account outside response policy')
            account=pwd.getpwnam(name)
            if type(request.get('expected_uid')) is not int or account.pw_uid!=request['expected_uid']:raise ValueError('Account identity changed')
            if account.pw_uid<1000 or account.pw_uid==65534 or account.pw_uid==os.getuid() and os.getuid()!=0: raise ValueError('protected uid')
            # Only local accounts, never modify directory users.
            local=[x.split(':') for x in pathlib.Path('/etc/passwd').read_text().splitlines()]
            if not any(x[0]==name and int(x[2])==account.pw_uid for x in local): raise ValueError('not a local account')
            run(['usermod','-L','-s','/usr/sbin/nologin','-e','1970-01-02',name])
            # terminate existing sessions/processes; no username interpolation in shell.
            run(['pkill','-KILL','-u',str(account.pw_uid)],ok=(0,1))
            updated=pwd.getpwnam(name)
            shadow=next(x.split(':') for x in pathlib.Path('/etc/shadow').read_text().splitlines() if x.split(':')[0]==name)
            p=subprocess.run(['pgrep','-u',str(account.pw_uid)],capture_output=True)
            verified=updated.pw_uid==request['expected_uid'] and updated.pw_shell=='/usr/sbin/nologin' and shadow[1].startswith('!') and shadow[7]=='1' and p.returncode==1
            if not verified: raise RuntimeError('quarantine verification failed')
            return dict(verified=True,user=name,uid=account.pw_uid,locked=True,expired=True,no_processes=True)
        raise ValueError('unknown action')

class AtomicConnection(sqlite3.Connection):
    deferred = False
    def commit(self):
        if not self.deferred:super().commit()

def sqlite_error_note(error):
    """Expose SQLite's non-sensitive extended result without logging SQL or evidence."""
    name=getattr(error,'sqlite_errorname',None);code=getattr(error,'sqlite_errorcode',None)
    if isinstance(name,str) and re.fullmatch(r'SQLITE_[A-Z0-9_]+',name) and type(code) is int:
        error.add_note(f'AEGIS SQLite extended result: {name} ({code})')

class Store:
    def __init__(self,c):
        self.path=pathlib.Path(c['data_dir'])/'incidents.db'
        if self.path.is_symlink():raise ValueError('Refusing symlink database')
        self.db=sqlite3.connect(self.path, timeout=10, factory=AtomicConnection)
        self.db.execute('PRAGMA journal_mode=DELETE')
        self.db.execute('PRAGMA auto_vacuum=INCREMENTAL')
        self.db.execute('PRAGMA max_page_count='+str(int(c.get('database_max_bytes',256*1024*1024))//4096))
        self.db.executescript('CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY,value TEXT);')
        self.db.executescript('CREATE TABLE IF NOT EXISTS observations(id TEXT PRIMARY KEY, time REAL, source TEXT, kind TEXT, subject TEXT, description TEXT); CREATE TABLE IF NOT EXISTS sensor_metrics(source TEXT PRIMARY KEY, total INTEGER, last_event REAL);')
        self.db.commit(); os.chmod(self.path,0o640)
        try: os.chown(self.path,0,grp.getgrnam('defense-ai').gr_gid)
        except KeyError: pass
    @contextmanager
    def atomic(self):
        if self.db.deferred:raise RuntimeError('Nested transaction')
        self.db.commit()
        self.db.execute('BEGIN IMMEDIATE')
        self.db.deferred=True
        try:
            yield
            self.db.deferred=False
            self.db.commit()
        except BaseException as error:
            if isinstance(error,sqlite3.Error):sqlite_error_note(error)
            try:self.db.rollback()
            except sqlite3.Error as rollback_error:
                name=getattr(rollback_error,'sqlite_errorname',None);code=getattr(rollback_error,'sqlite_errorcode',None)
                detail=f'{name} ({code})' if isinstance(name,str) and re.fullmatch(r'SQLITE_[A-Z0-9_]+',name) and type(code) is int else 'unknown SQLite error'
                error.add_note('AEGIS transaction rollback also failed: '+detail+'; restart and inspect the database')
            raise
        finally:
            self.db.deferred=False
    def state(self,key,value=None):
        if value is None:
            row=self.db.execute('SELECT value FROM state WHERE key=?',(key,)).fetchone(); return json.loads(row[0]) if row else None
        self.db.execute('INSERT OR REPLACE INTO state VALUES (?,?)',(key,json.dumps(value))); self.db.commit()
    def observe(self,source,kind,subject,description,event_id,timestamp=None):
        identifier=hashlib.sha256((source+':'+event_id).encode()).hexdigest()[:24]
        now=time.time()
        cursor=self.db.execute('INSERT OR IGNORE INTO observations VALUES (?,?,?,?,?,?)',(identifier,timestamp or now,source,kind,str(subject)[:100],description[:300]))
        if cursor.rowcount:
            self.db.execute('INSERT INTO sensor_metrics VALUES (?,?,?) ON CONFLICT(source) DO UPDATE SET total=total+1,last_event=excluded.last_event',(source,1,now))
            self.db.execute('DELETE FROM observations WHERE rowid NOT IN (SELECT rowid FROM observations ORDER BY rowid DESC LIMIT 2000)')
            print(json.dumps({'event':kind,'source':source,'subject':str(subject)[:100],'description':description[:300]},ensure_ascii=False),flush=True)
        # Telemetry is committed in one batch per core loop; reactions retain their immediate commits.

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False)

def process_snapshot(pid):
    try:
        base=pathlib.Path('/proc')/str(int(pid))
        raw=(base/'stat').read_text();tail=raw[raw.rfind(')')+2:].split()
        return {'pid':int(pid),'ppid':int(tail[1]),'start_ticks':int(tail[19]),'cgroup':(base/'cgroup').read_text()[:4096]}
    except (OSError,ValueError,IndexError):return None

class CorrelatedEngine:
    """Root evidence producer. Descriptions gate actions, never create permissions."""
    def __init__(self,c,store,execute):
        self.c=c;self.store=store;self.db=store.db;self.execute=execute
        self.boot_id=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip() if pathlib.Path('/proc/sys/kernel/random/boot_id').exists() else 'test-boot'
        self.db.executescript('''CREATE TABLE IF NOT EXISTS case_parts(case_id TEXT PRIMARY KEY,root_id TEXT,parent_id TEXT,part INTEGER);
        CREATE INDEX IF NOT EXISTS case_parts_root ON case_parts(root_id);
        CREATE TABLE IF NOT EXISTS analysis_queue(case_id TEXT PRIMARY KEY,version INTEGER,queued_at REAL,boot_id TEXT,reason TEXT);
        CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY,created_at REAL,updated_at REAL,kind TEXT,subject TEXT,version INTEGER,status TEXT,evidence_json TEXT,analysis_json TEXT,result_json TEXT);
        CREATE INDEX IF NOT EXISTS case_subject_lookup ON cases(kind,subject,created_at DESC);
        CREATE TABLE IF NOT EXISTS case_events(case_id TEXT,event_id TEXT,event_time REAL,kind TEXT,subject TEXT,details_json TEXT,PRIMARY KEY(case_id,event_id));
        CREATE INDEX IF NOT EXISTS case_event_lookup ON case_events(event_id,case_id);
        CREATE TABLE IF NOT EXISTS case_status_history(case_id TEXT,status TEXT,time REAL,details_json TEXT);
        CREATE TABLE IF NOT EXISTS correlation_events(event_id TEXT PRIMARY KEY,event_time REAL,kind TEXT,subject TEXT,details_json TEXT);
        CREATE INDEX IF NOT EXISTS correlation_time ON correlation_events(event_time);
        CREATE INDEX IF NOT EXISTS correlation_subject_time ON correlation_events(kind,subject,event_time);
        CREATE INDEX IF NOT EXISTS correlation_kind_time ON correlation_events(kind,event_time);
        CREATE INDEX IF NOT EXISTS correlation_app_auth_lookup ON correlation_events(subject,json_extract(details_json,'$.user'),json_extract(details_json,'$.ip'),json_extract(details_json,'$.outcome'),event_time) WHERE kind='application_event' AND json_extract(details_json,'$.event')='authentication';
        CREATE INDEX IF NOT EXISTS case_history_lookup ON case_status_history(case_id,time);
        CREATE TABLE IF NOT EXISTS pending_account_resolution(event_id TEXT PRIMARY KEY,event_time REAL,details_json TEXT,deadline REAL);
        CREATE TABLE IF NOT EXISTS ssh_sessions(identity TEXT PRIMARY KEY,event_id TEXT,event_time REAL,details_json TEXT,active INTEGER);''');self.db.commit()
        from telemetry import ensure_session_index
        ensure_session_index(self.db)
        import response
        response.initialize(self.db)
        self.last_cleanup=0;self.last_session_reconcile=0
        self.persistence_pending=store.state('audit_assembly') or {}
        self.audit_snapshots=None
    def status(self,identifier,status,details=None):
        now=time.time();self.db.execute('UPDATE cases SET status=?,updated_at=? WHERE id=?',(status,now,identifier));self.db.execute('INSERT INTO case_status_history VALUES (?,?,?,?)',(identifier,status,now,canonical(details or {})));self.db.commit()
    def events(self,identifier):
        return [dict(event_id=r[0],event_time=r[1],kind=r[2],subject=r[3],details=json.loads(r[4])) for r in self.db.execute('SELECT event_id,event_time,kind,subject,details_json FROM case_events WHERE case_id=? ORDER BY event_time,event_id',(identifier,))]
    def remember(self,event):
        cur=self.db.execute('INSERT OR IGNORE INTO correlation_events VALUES (?,?,?,?,?)',(event['event_id'],event['event_time'],event['kind'],event['subject'],canonical(event['details'])));self.db.commit();return bool(cur.rowcount)
    def create_or_append(self,kind,subject,event,extra=(),case_id=None):
        now=time.time()
        context_seconds=max(120,min(3600,int(self.c.get('incident_context_seconds',3600)))) if kind in ('application_activity','host_change','system_activity') else 120
        row=self.db.execute("SELECT id FROM cases WHERE kind=? AND subject=? AND created_at>? AND status NOT IN ('defended','recognized','defense_error','superseded','review_closed') ORDER BY created_at DESC LIMIT 1",(kind,subject,now-context_seconds)).fetchone()
        if case_id:
            row=self.db.execute("SELECT id FROM cases WHERE id=? AND kind=? AND subject=? AND status NOT IN ('defended','recognized','defense_error','superseded','review_closed')",(case_id,kind,subject)).fetchone()
            if not row:return None
        parent=None;identity_event=event
        continuation_kind=kind in ('application_activity','host_change','system_activity')
        part_limit=32 if kind=='application_activity' else 64
        if row and not continuation_kind and self.db.execute('SELECT status FROM cases WHERE id=?',(row[0],)).fetchone()[0]=='review_required':
            fresh=next((e for e in [event,*extra] if not self.db.execute('SELECT 1 FROM case_events WHERE case_id=? AND event_id=?',(row[0],e['event_id'])).fetchone()),None)
            if fresh:
                identity_event=fresh
                row=None
        if row and kind=='ssh_threshold' and self.db.execute('SELECT count(*) FROM case_events WHERE case_id=?',(row[0],)).fetchone()[0]>=256 and not self.db.execute('SELECT 1 FROM case_events WHERE case_id=? AND event_id=?',(row[0],event['event_id'])).fetchone():
            row=None
        if row and kind=='waf_threshold' and self.db.execute('SELECT count(*) FROM case_events WHERE case_id=?',(row[0],)).fetchone()[0]>=24 and not self.db.execute('SELECT 1 FROM case_events WHERE case_id=? AND event_id=?',(row[0],event['event_id'])).fetchone():
            row=None
        if continuation_kind and row:
            identifier=row[0]
            if kind=='application_activity' and self.db.execute('SELECT 1 FROM case_events e JOIN case_parts p ON p.case_id=e.case_id WHERE p.root_id=(SELECT root_id FROM case_parts WHERE case_id=?) AND e.event_id=?',(identifier,event['event_id'])).fetchone():return identifier
            if kind=='application_activity' and self.db.execute('SELECT 1 FROM case_events WHERE case_id=? AND event_id=?',(identifier,event['event_id'])).fetchone():return identifier
            current_status=self.db.execute('SELECT status FROM cases WHERE id=?',(identifier,)).fetchone()[0]
            if (len(self.events(identifier))>=part_limit or current_status=='review_required') and not self.db.execute('SELECT 1 FROM case_events WHERE case_id=? AND event_id=?',(identifier,event['event_id'])).fetchone():
                parent=identifier
                # Seal the preceding part before new evidence can invalidate its assessment.
                if self.db.execute('SELECT status FROM cases WHERE id=?',(parent,)).fetchone()[0]=='collecting':
                    evidence=canonical(self.snapshot(parent,kind,subject,self.db.execute('SELECT version FROM cases WHERE id=?',(parent,)).fetchone()[0]))
                    self.db.execute('UPDATE cases SET evidence_json=? WHERE id=?',(evidence,parent))
                    self.status(parent,'awaiting_analysis')
                previous=self.events(parent)
                if kind=='system_activity' and subject.startswith('system-auth:'):
                    chosen={e['event_id']:e for e in [*extra,*previous[-8:]] if e['event_id']!=event['event_id']}
                    extra=list(chosen.values())[:32]
                else:
                    from application_sources import carry_context,auth_chain
                    carried=carry_context(previous)
                    success,failures=auth_chain([event,*extra]) if kind=='application_activity' else (None,[])
                    extra=list({e['event_id']:e for e in ([success,*failures[-5:],*carried] if success else carried)}.values())[:31]
                row=None
        identifier=row[0] if row else hashlib.sha256((kind+':'+subject+':'+identity_event['event_id']).encode()).hexdigest()[:24]
        if not row:
            # Enrichment can revisit the same account after containment. Keep the
            # immutable completed case instead of inserting its deterministic ID again.
            if self.db.execute('SELECT 1 FROM cases WHERE id=?',(identifier,)).fetchone():return identifier
            active=self.db.execute("SELECT count(*) FROM cases WHERE status IN ('collecting','awaiting_analysis','recognized')").fetchone()[0]
            if active>=256:
                previous=self.store.state('correlation_overload') or {}
                self.store.state('correlation_overload',{'time':now,'active_cases':active,'rejections':previous.get('rejections',0)+1});return None
            self.db.execute('INSERT INTO cases VALUES (?,?,?,?,?,?,?,?,?,?)',(identifier,now,now,kind,subject,0,'collecting','{}','{}','{}'));self.db.execute('INSERT INTO case_status_history VALUES (?,?,?,?)',(identifier,'collecting',now,'{}'))
        if continuation_kind:
            prior=self.db.execute('SELECT root_id,part FROM case_parts WHERE case_id=?',(parent,)).fetchone() if parent else None
            self.db.execute('INSERT OR IGNORE INTO case_parts VALUES (?,?,?,?)',(identifier,prior[0] if prior else identifier,parent,prior[1]+1 if prior else 1))
        if continuation_kind and not parent:
            root=self.db.execute('SELECT root_id FROM case_parts WHERE case_id=?',(identifier,)).fetchone()[0]
            extra=[e for e in extra if not self.db.execute('SELECT 1 FROM case_events e JOIN case_parts p ON p.case_id=e.case_id WHERE e.event_id=? AND p.root_id=? AND p.case_id!=? LIMIT 1',(e['event_id'],root,identifier)).fetchone()]
        changed=False
        if kind=='ssh_threshold':ordered=[identity_event,event,*extra] if identity_event is not event else [event,*extra]
        elif kind=='waf_threshold':ordered=[event,*extra]
        else:ordered=[event,*extra] if continuation_kind else [identity_event,*extra,event] if identity_event is not event else [*extra,event]
        for e in ordered:
            count=self.db.execute('SELECT count(*) FROM case_events WHERE case_id=?',(identifier,)).fetchone()[0]
            if count>=(24 if kind=='waf_threshold' else 32 if kind=='application_activity' else 64 if kind in ('host_change','system_activity') else 256):break
            cur=self.db.execute('INSERT OR IGNORE INTO case_events VALUES (?,?,?,?,?,?)',(identifier,e['event_id'],e['event_time'],e['kind'],e['subject'],canonical(e['details'])));changed|=bool(cur.rowcount)
        if changed:
            from response import archive
            archive(self.db,identifier)
            self.db.execute("UPDATE cases SET updated_at=?,version=version+1,status='collecting',analysis_json='{}',result_json='{}' WHERE id=?",(now,identifier));self.db.execute('INSERT INTO case_status_history VALUES (?,?,?,?)',(identifier,'collecting',now,canonical({'reason':'new evidence invalidates analysis'})))
        self.db.commit();return identifier
    def normalize(self,kind,subject,details,event_id,timestamp):
        if len(event_id)>80:event_id='ev:'+hashlib.sha256(event_id.encode()).hexdigest()[:32]
        return {'event_id':event_id,'event_time':float(timestamp),'kind':kind,'subject':str(subject),'details':details}
    def failure(self,kind,ip,timestamp,event_id,rule=None,user=None):
        if kind!='ssh':return
        ip=safe_ip(ip,self.c)
        if not ip or not isinstance(timestamp,(int,float)) or not -5<=time.time()-timestamp<=600:return
        event=self.normalize('ssh_failure',ip,{'ip':ip,'user':user,'rule':str(rule)[:100] if rule else None},'ssh:'+event_id,timestamp)
        if self.remember(event):
            # Carry a bounded representative failure per account across case boundaries.
            rows=self.db.execute("SELECT event_id,event_time,kind,subject,details_json FROM correlation_events WHERE kind='ssh_failure' AND subject=? AND event_time BETWEEN ? AND ? ORDER BY event_time DESC LIMIT 256",(ip,timestamp-120,timestamp+120)).fetchall()
            accounts={}
            for eid,stamp,ev_kind,subject,raw in rows:
                details=json.loads(raw);name=details.get('user')
                if eid!=event['event_id'] and isinstance(name,str) and re.fullmatch(r'[A-Za-z0-9_.@-]{1,64}',name):
                    accounts.setdefault(name.casefold(),dict(event_id=eid,event_time=stamp,kind=ev_kind,subject=subject,details=details))
                if len(accounts)>=31:break
            extra=list(accounts.values())
            # A journal replay may deliver an earlier failure after its later success.
            # Rejoin only the exact account/source and bounded event-time window.
            if isinstance(user,str) and re.fullmatch(r'[A-Za-z0-9_.@-]{1,64}',user):
                success=self.db.execute("SELECT event_id,event_time,kind,subject,details_json FROM correlation_events WHERE kind='ssh_success' AND subject=? AND event_time BETWEEN ? AND ? AND json_extract(details_json,'$.user')=? ORDER BY event_time LIMIT 1",(ip,timestamp,timestamp+300,user)).fetchone()
                if success:
                    eid,stamp,ev_kind,subject,raw=success
                    extra.append(dict(event_id=eid,event_time=stamp,kind=ev_kind,subject=subject,details=json.loads(raw)))
                    prior=self.db.execute("SELECT event_id,event_time,kind,subject,details_json FROM correlation_events WHERE kind='ssh_failure' AND subject=? AND event_time BETWEEN ? AND ? ORDER BY event_time DESC LIMIT 256",(ip,stamp-300,stamp)).fetchall()
                    matched=0
                    for eid,when,ev_kind,subject,raw in prior:
                        details=json.loads(raw)
                        if details.get('user')==user:
                            extra.append(dict(event_id=eid,event_time=when,kind=ev_kind,subject=subject,details=details));matched+=1
                            if matched>=32:break
            self.create_or_append('ssh_threshold',ip,event,extra)
    def ssh_success(self,ip,user,timestamp,event_id,pid=None):
        ip=safe_ip(ip,self.c)
        if not ip or type(timestamp) not in (int,float) or not math.isfinite(timestamp) or not -5<=time.time()-timestamp<=600:return
        event=self.normalize('ssh_success',ip,{'ip':ip,'user':user,'sshd_pid':pid},'sshsuccess:'+event_id,timestamp)
        if self.remember(event):
            rows=self.db.execute("SELECT event_id,event_time,kind,subject,details_json FROM correlation_events WHERE kind='ssh_failure' AND subject=? AND event_time BETWEEN ? AND ? ORDER BY event_time DESC LIMIT 256",(ip,timestamp-300,timestamp)).fetchall()
            recent=[]
            for eid,stamp,kind,subject,raw in rows:
                details=json.loads(raw)
                if isinstance(user,str) and details.get('user')==user:
                    recent.append(dict(event_id=eid,event_time=stamp,kind=kind,subject=subject,details=details))
                if len(recent)>=32:break
            self.create_or_append('ssh_threshold',ip,event,recent)
    def session_record(self,kind,fields,content,event_id,timestamp):
        payload=content.split('msg=',1)[-1]
        if fields.get('uid')!='0' or not re.search(r'\bexe="/usr/sbin/(?:sshd|sshd-session)"',payload) or not re.search(r'\bres=success\b',payload):return
        account=re.search(r'\bacct="([a-z_][a-z0-9_-]{0,31})"',payload);address=re.search(r'\baddr=([0-9a-fA-F:.]+)(?:\s|\x27)',payload)
        if not account or not address:return
        try:
            uid=int(fields['auid']);session=int(fields['ses']);pid=int(fields['pid']);ip=str(ipaddress.ip_address(address[1]));user=account[1]
            if uid<1000 or uid==65534 or session<0 or session>=4294967295 or pwd.getpwnam(user).pw_uid!=uid:return
        except (ValueError,KeyError):return
        identity=f'{self.boot_id}:{session}:{uid}'
        if kind in ('USER_END','1106'):
            self.db.execute('UPDATE ssh_sessions SET active=0 WHERE identity=?',(identity,));self.db.commit();return
        snap=self.audit_snapshot(pid)
        details={'boot_id':self.boot_id,'session':str(session),'auid':str(uid),'user':user,'ip':ip,'sshd_pid':pid,'sshd_start_ticks':snap.get('start_ticks') if snap else None,'identity':identity}
        event=self.normalize('ssh_session_open',identity,details,event_id+':session',timestamp)
        if not self.remember(event):return
        self.db.execute('INSERT OR REPLACE INTO ssh_sessions VALUES (?,?,?,?,1)',(identity,event['event_id'],timestamp,canonical(details)));self.db.commit()
        self.store.observe('auditd','ssh_session_open',user,'SSH source linked to audit session '+str(session)+'.',event['event_id'],timestamp)
        self.enrich_ssh_accounts()
    def reconcile_sessions(self,now):
        if now-self.last_session_reconcile<5:return
        self.last_session_reconcile=now
        for identity,stamp,raw in self.db.execute('SELECT identity,event_time,details_json FROM ssh_sessions WHERE active=1 ORDER BY event_time DESC LIMIT 1000').fetchall():
            d=json.loads(raw)
            if d.get('boot_id')!=self.boot_id:
                self.db.execute('UPDATE ssh_sessions SET active=0 WHERE identity=?',(identity,));continue
            if d.get('sshd_start_ticks') is None or now-stamp<2:continue
            snap=process_snapshot(d['sshd_pid'])
            if not snap or snap['start_ticks']!=d['sshd_start_ticks']:self.db.execute('UPDATE ssh_sessions SET active=0 WHERE identity=?',(identity,))
        self.db.commit()
    def session_chain(self,account):
        d=account['details']
        if d.get('boot_id')!=self.boot_id:return []
        identity=f"{d.get('boot_id')}:{d.get('session')}:{d.get('auid')}"
        row=self.db.execute('SELECT event_id,event_time,details_json,active FROM ssh_sessions WHERE identity=?',(identity,)).fetchone()
        # Closed SSH sessions remain historical attribution evidence. The executor
        # verifies exact boot/session/loginuid and safely handles already-closed sessions.
        if not row or row[1]>account['event_time']:return []
        login=self.normalize('ssh_session_open',identity,json.loads(row[2]),row[0],row[1]);ld=login['details']
        producer=self.recent_exec(d.get('pid'),account['event_time'])
        if not producer:return []
        pd=producer['details']
        if any(pd.get(k)!=d.get(k) for k in ('boot_id','session','auid')) or pd.get('uid')!='0' or pathlib.PurePath(pd.get('exe','')).name not in ('useradd','adduser'):return []
        failures=[]
        for r in self.db.execute("SELECT event_id,event_time,kind,subject,details_json FROM correlation_events WHERE kind='ssh_failure' AND subject=? AND event_time BETWEEN ? AND ? ORDER BY event_time",(ld['ip'],login['event_time']-self.c.get('ssh_compromise_window',300),login['event_time'])):
            e=dict(event_id=r[0],event_time=r[1],kind=r[2],subject=r[3],details=json.loads(r[4]))
            if e['details'].get('user')==ld['user']:failures.append(e)
        return [*failures[-32:],login,producer,account]
    def session_context_events(self,login,until):
        from telemetry import session_events
        return session_events(self,login,until)
    def web_context_events(self,lineage,until):
        if not lineage:return []
        units=set(self.c.get('web_units',[]));observed=set()
        for event in lineage:
            for line in (event['details'].get('cgroup') or '').splitlines():
                unit=line.rsplit(':',1)[-1].split('/')[-1]
                if unit in units:observed.add(unit)
        if not observed:return []
        allowed=set(observed);mapping=self.c.get('web_context_units',{})
        if isinstance(mapping,dict):
            for unit in observed:
                values=mapping.get(unit,[])
                if isinstance(values,list):allowed.update(value for value in values[:16] if isinstance(value,str) and re.fullmatch(r'[A-Za-z0-9_.@:-]{1,120}\.service',value))
        start=min(e['event_time'] for e in lineage)-30
        rows=self.db.execute("SELECT event_id,event_time,kind,subject,details_json FROM correlation_events WHERE kind IN ('http_request','http_sqli_signature','http_attack_signature') AND event_time BETWEEN ? AND ? AND json_extract(details_json,'$.boot_id')=? AND json_extract(details_json,'$.unit') IN ("+','.join('?' for _ in allowed)+") ORDER BY CASE WHEN json_extract(details_json,'$.unit') IN ("+','.join('?' for _ in observed)+") THEN 0 ELSE 1 END,abs(event_time-?) LIMIT 64",(start,until,self.boot_id,*allowed,*observed,until)).fetchall()
        result=[]
        for r in rows:
            details=json.loads(r[4])
            if details.get('boot_id')==self.boot_id and details.get('unit') in allowed:
                result.append(self.normalize(r[2],r[3],details,r[0],r[1]))
        return result
    def http_request_context(self,source):
        d=source['details'];request_id=d.get('request_id')
        if not isinstance(request_id,str) or not re.fullmatch(r'[a-f0-9]{32}',request_id):return []
        rows=self.db.execute("SELECT event_id,event_time,kind,subject,details_json FROM correlation_events WHERE kind IN ('http_request','http_sqli_signature','http_attack_signature') AND event_time BETWEEN ? AND ? ORDER BY abs(event_time-?) LIMIT 128",(source['event_time']-2,source['event_time']+2,source['event_time'])).fetchall()
        path={'app_login':'/login','app_account_job':'/accounts','app_persistence_job':'/persistence'}.get(source['kind'])
        result=[]
        for r in rows:
            details=json.loads(r[4])
            exact=details.get('request_id')==request_id
            proxy=(details.get('unit')!='aegis-target.service' and details.get('ip')==d.get('ip') and details.get('path')==path)
            if details.get('boot_id')==self.boot_id and (exact or proxy):
                result.append(self.normalize(r[2],r[3],details,r[0],r[1]))
        return result
    def enrich_app_cases(self):
        rows=self.db.execute("SELECT id,kind,subject FROM cases WHERE kind IN ('app_sql_login','app_sql_account','app_sql_persistence') AND status NOT IN ('defended','recognized','superseded','defense_error','review_closed') AND created_at>?",(time.time()-600,)).fetchall()
        for identifier,kind,subject in rows:
            for source in self.events(identifier):
                if source['kind'] not in ('app_login','app_account_job','app_persistence_job'):continue
                for context in self.http_request_context(source):self.create_or_append(kind,subject,context)
    def journal_ssh(self,event):
        from journal_sources import normalize_boot_id
        if normalize_boot_id(event.get('_BOOT_ID'))!=self.boot_id:return
        if event.get('_COMM') not in ('sshd','sshd-session') or str(event.get('_UID'))!='0':return
        message=event.get('MESSAGE','')
        m=re.search(r'^Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?\S+ from ([0-9a-fA-F:.]+) port \d+',message)
        if not m:m=re.search(r'^Invalid user \S+ from ([0-9a-fA-F:.]+) port \d+',message)
        event_id=event.get('__CURSOR',str(event['__REALTIME_TIMESTAMP']))
        timestamp=int(event['__REALTIME_TIMESTAMP'])/1e6
        if not -5<=time.time()-timestamp<=600:return
        accepted=re.search(r'^Accepted (?:publickey|password|keyboard-interactive/pam) for (\S+) from ([0-9a-fA-F:.]+) port \d+',message)
        if m:self.store.observe('sshd','ssh_auth_failure',m[1],'Authentication failed / unknown account.',event_id,timestamp)
        elif accepted:self.store.observe('sshd','ssh_login_success',accepted[2],'Successful sign-in for account '+accepted[1][:50]+'.',event_id,timestamp)
        else:self.store.observe('sshd','ssh_activity','sshd','SSH connection or session event.',event_id,timestamp)
        if m:
            user_match=re.search(r'^(?:Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?|Invalid user )(\S+)',message)
            self.failure('ssh',m[1],timestamp,event_id,user=user_match[1] if user_match else None)
        elif accepted:self.ssh_success(accepted[2],accepted[1],timestamp,event_id,event.get('_PID'))
    def journal_context(self,raw):
        from journal_sources import parse
        from system_sources import journal,ingest
        if (raw.get('SYSLOG_IDENTIFIER') or raw.get('_COMM')) in ('sshd','sshd-session'):return
        counts=getattr(self,'system_log_counts',{'read':0,'parsed':0,'unrecognized':0});self.system_log_counts=counts;counts['read']+=1
        system=journal(raw) if self.c.get('system_logs_enabled',True) and (raw.get('SYSLOG_IDENTIFIER') or raw.get('_COMM')) not in ('sudo','su','su-l') else None
        candidate=parse(raw,self.boot_id,self.c) if system and system['kind']=='system_warning' else None
        if candidate and candidate['kind'] in ('http_request','http_sqli_signature','http_attack_signature'):system=None
        if system:
            counts['parsed']+=1
            ingest(self,system)
            return
        event=candidate or parse(raw,self.boot_id,self.c)
        if not event:
            extra=journal(raw) if self.c.get('system_logs_enabled',True) else None
            if extra:
                counts['parsed']+=1;ingest(self,extra);return
            counts['unrecognized']+=1;return
        counts['unrecognized' if event['kind']=='service_event' and event['details'].get('category')=='service log' else 'parsed']+=1
        if event['kind'] in ('sudo_command','sudo_auth_failure','su_session_open','su_auth_failure') and self.c.get('system_logs_enabled',True):
            event['details'].update(program=raw.get('SYSLOG_IDENTIFIER') or raw.get('_COMM'),review_signal=event['kind'].endswith('auth_failure'),category='auth')
            ingest(self,event);return
        if not -5<=time.time()-event['event_time']<=600:return
        description=event['description']
        event=self.normalize(event['kind'],event['subject'],event['details'],event['event_id'],event['event_time'])
        if not self.remember(event):return
        self.store.observe('journald',event['kind'],event['subject'],description,event['event_id'],event['event_time'])
        if event['details']['boot_id']!=self.boot_id:return
        if event['kind'] in ('http_request','http_sqli_signature','http_attack_signature'):self.http_activity(event)
    def http_activity(self,event):
        d=event['details'];unit=d.get('unit');ip=d.get('ip')
        if not unit or not ip:return
        subject=self.boot_id+'|'+unit+'|'+ip;stamp=event['event_time']
        if event['kind'] in ('http_sqli_signature','http_attack_signature'):
            rows=self.db.execute("SELECT event_id,event_time,kind,subject,details_json FROM correlation_events WHERE kind IN ('http_request','http_sqli_signature','http_attack_signature') AND subject=? AND event_time BETWEEN ? AND ? AND json_extract(details_json,'$.boot_id')=? AND json_extract(details_json,'$.unit')=? ORDER BY event_time DESC LIMIT 13",(ip,stamp-60,stamp,self.boot_id,unit)).fetchall()
            nearby=[self.normalize(r[2],r[3],json.loads(r[4]),r[0],r[1]) for r in rows if r[0]!=event['event_id']][:12]
            self.create_or_append('waf_threshold',subject,event,nearby)
            return
        row=self.db.execute("SELECT id FROM cases WHERE kind='waf_threshold' AND subject=? AND created_at>? AND status IN ('collecting','awaiting_analysis') ORDER BY created_at DESC LIMIT 1",(subject,time.time()-120)).fetchone()
        if not row:return
        last,count=self.db.execute("SELECT max(CASE WHEN kind IN ('http_sqli_signature','http_attack_signature') THEN event_time END),count(*) FROM case_events WHERE case_id=?",(row[0],)).fetchone()
        if count<24 and last is not None and abs(stamp-last)<=60:self.create_or_append('waf_threshold',subject,event,case_id=row[0])
    def enrich_ssh_accounts(self):
        for r in self.db.execute("SELECT event_id,event_time,kind,subject,details_json FROM correlation_events WHERE kind='account_created' AND event_time>?",(time.time()-60,)).fetchall():
            self.correlate_ssh_account(dict(event_id=r[0],event_time=r[1],kind=r[2],subject=r[3],details=json.loads(r[4])))
    def correlate_ssh_account(self,account):
        chain=self.session_chain(account)
        if chain:
            login=next(e for e in chain if e['kind']=='ssh_session_open')
            # Separate each created account: a later account must not replace the
            # containment target of an earlier change in the same SSH session.
            context=self.session_context_events(login,account['event_time'])
            self.create_or_append('ssh_session_account',login['subject']+':'+account['event_id'],account,[*chain[:-1],*context])
    def audit_snapshot(self,pid):
        return self.audit_snapshots.get(str(pid)) if self.audit_snapshots is not None else process_snapshot(pid)
    def audit_line(self,line):
        match=re.match(r'^(?:node=\S+ )?type=(\w+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s*(.*)',line)
        if not match:return
        kind,stamp,serial,content=match.groups();timestamp=float(stamp)
        if not -5<=time.time()-timestamp<=600:return
        if self.c.get('persistence_enabled',False):
            from persistence import audit
            audit(self,kind,stamp,serial,content)
        event_id=self.boot_id+':'+stamp+':'+serial
        header=content.split('msg=',1)[0]
        fields=dict(re.findall(r'(\w+)=("[^"]*"|\S+)',header));fields={k:v.strip('"') for k,v in fields.items()}
        from telemetry import management
        management(self,kind,content,event_id,timestamp,fields)
        if kind in ('USER_START','1105','USER_END','1106'):
            self.session_record(kind,fields,content,event_id,timestamp)
        elif kind in ('SYSCALL','1300'):
            if fields.get('success')!='yes' or fields.get('key') not in self.c.get('audit_exec_keys',['lab_root_exec','aegis_app_exec','aegis_session_exec']):return
            try:pid=int(fields['pid']);ppid=int(fields['ppid'])
            except (KeyError,ValueError):return
            snap=self.audit_snapshot(pid);parent=self.audit_snapshot(ppid)
            # Only kernel audit metadata and process identity enter model evidence.
            details={'pid':pid,'ppid':ppid,'exe':fields.get('exe','')[:200],'boot_id':self.boot_id,'uid':fields.get('uid'),'euid':fields.get('euid'),'auid':fields.get('auid'),'session':fields.get('ses'),'start_ticks':snap.get('start_ticks') if snap else None,'parent_start_ticks':parent.get('start_ticks') if parent else None,'cgroup':snap.get('cgroup') if snap else parent.get('cgroup') if parent else None}
            event=self.normalize('process_exec',str(pid),details,event_id+':exec',timestamp)
            if self.remember(event):
                self.store.observe('auditd','process_exec',details['exe'],'Process execution; PID '+str(pid)+', parent '+str(ppid)+'.',event['event_id'],timestamp)
                self.enrich_accounts(event);self.enrich_ssh_accounts()
                executable=pathlib.PurePosixPath(details['exe'])
                if executable.name in ('insmod','rmmod','modprobe','setcap','nsenter','unshare') or str(executable).startswith(('/tmp/','/var/tmp/','/dev/shm/')):
                    from telemetry import identity
                    self.create_or_append('host_change',':'.join(identity(details) or (self.boot_id,'unattributed')),event)
                if pathlib.PurePath(details['exe']).name in ('sh','dash','bash') and any(unit in line.rsplit(':',1)[-1].split('/') for unit in self.c.get('application_units',[]) for line in (details.get('cgroup') or '').splitlines()):
                    self.create_or_append('application_shell',event['event_id'],event)
        elif kind in ('ADD_USER','1114'):
            if fields.get('uid')!='0':return
            payload=content.split('msg=',1)[-1]
            if not re.search(r'\bres=success\b',payload):return
            account=re.search(r'\bacct="?([a-z_][a-z0-9_-]{0,31})"?(?:\s|\x27|$)',payload);name=account[1] if account else None
            numeric_target=re.search(r'\bop=adding user id=(\d+)(?:\s|\x27|$)',payload)
            if name is None and numeric_target is None:return
            try:pid=int(fields['pid'])
            except (ValueError,KeyError):return
            details={'requested_name':name,'target_uid':int(numeric_target[1]) if numeric_target else None,'pid':pid,'producer_uid':0,'auid':fields.get('auid'),'session':fields.get('ses'),'boot_id':self.boot_id}
            pending_id=event_id+':account'
            self.db.execute('INSERT OR IGNORE INTO pending_account_resolution VALUES (?,?,?,?)',(pending_id,timestamp,canonical(details),time.time()+5));self.db.commit()
            self.resolve_account(pending_id,timestamp,details)
        # EXECVE/PROCTITLE/PATH are deliberately not persisted: arguments may contain secrets.
    def resolve_account(self,event_id,timestamp,details):
        name=details.get('requested_name');target_uid=details.get('target_uid')
        try:
            if name is None:name=pwd.getpwuid(target_uid).pw_name
            account_uid=pwd.getpwnam(name).pw_uid
        except (KeyError,TypeError):return False
        if target_uid is not None and account_uid!=target_uid:return False
        event=self.normalize('account_created',name,{k:v for k,v in details.items() if k not in ('requested_name','target_uid')},event_id,timestamp)
        event['details']['account_uid']=account_uid
        if self.remember(event):
            self.store.observe('auditd','account_created',name,'Account created; awaiting correlation and assessment before response.',event_id,timestamp)
            if self.session_chain(event):self.correlate_ssh_account(event)
            else:
                lineage=self.lineage(event)
                self.create_or_append('web_shell_account',name,event,[*lineage,*self.web_context_events(lineage,timestamp)])
        self.db.execute('DELETE FROM pending_account_resolution WHERE event_id=?',(event_id,));self.db.commit();return True
    def resolve_pending(self,now):
        for event_id,timestamp,details,deadline in self.db.execute('SELECT * FROM pending_account_resolution LIMIT 256').fetchall():
            if self.resolve_account(event_id,timestamp,json.loads(details)):continue
            if now>deadline:
                self.store.observe('auditd','account_resolution_failed',str(json.loads(details).get('target_uid')),'Account event retained; UID resolution timed out. No response executed.',event_id,timestamp)
                self.store.state('last_unresolved_account',{'event_id':event_id,'time':timestamp,'details':json.loads(details)})
                self.db.execute('DELETE FROM pending_account_resolution WHERE event_id=?',(event_id,));self.db.commit()
    def account(self,line):self.audit_line(line)
    def recent_exec(self,pid,timestamp):
        rows=self.db.execute("SELECT event_id,event_time,kind,subject,details_json FROM correlation_events WHERE kind='process_exec' AND subject=? AND event_time BETWEEN ? AND ? ORDER BY event_time DESC LIMIT 1",(str(pid),timestamp-15,timestamp+.01)).fetchone()
        if not rows:return None
        return dict(event_id=rows[0],event_time=rows[1],kind=rows[2],subject=rows[3],details=json.loads(rows[4]))
    def lineage(self,account):
        d=account['details'];producer=self.recent_exec(d['pid'],account['event_time'])
        if not producer:return []
        p=producer['details']
        if p.get('boot_id')!=d.get('boot_id') or p.get('auid')!=d.get('auid') or p.get('session')!=d.get('session') or pathlib.PurePath(p.get('exe','')).name not in ('useradd','adduser'):return []
        chain=[producer];current=producer
        for _ in range(8):
            cd=current['details'];parent=self.recent_exec(cd.get('ppid'),current['event_time'])
            if not parent:break
            pd=parent['details']
            if pd.get('boot_id')!=cd.get('boot_id'):break
            # Snapshot parent start time must match recorded parent identity. No time-only edge.
            if cd.get('parent_start_ticks') is None or pd.get('start_ticks')!=cd['parent_start_ticks']:break
            chain.insert(0,parent)
            unit=next((u for u in self.c.get('web_units',['defense-lab-gateway.service','defense-lab-workload.service']) if any(u in line.strip().rsplit(':',1)[-1].split('/') for line in (pd.get('cgroup') or '').splitlines())),None)
            if pathlib.PurePath(pd.get('exe','')).name in ('sh','dash','bash') and unit:
                app=self.recent_exec(pd.get('ppid'),parent['event_time'])
                if app:
                    ad=app['details']
                    same_unit=any(unit in line.strip().rsplit(':',1)[-1].split('/') for line in (ad.get('cgroup') or '').splitlines())
                    if ad.get('boot_id')==pd.get('boot_id') and pd.get('parent_start_ticks') is not None and ad.get('start_ticks')==pd['parent_start_ticks'] and same_unit:
                        chain.insert(0,app)
                return chain
            current=parent
        return []
    def enrich_accounts(self,event):
        rows=self.db.execute("SELECT id FROM cases WHERE kind='web_shell_account' AND status NOT IN ('defended','recognized','defense_error','review_closed') AND created_at>?",(time.time()-60,)).fetchall()
        for row in rows:
            for account in self.events(row[0]):
                if account['kind']=='account_created':
                    lineage=self.lineage(account)
                    if lineage:self.create_or_append('web_shell_account',account['subject'],account,[*lineage,*self.web_context_events(lineage,account['event_time'])])
    def enrich_web_accounts(self):
        rows=self.db.execute("SELECT id FROM cases WHERE kind='web_shell_account' AND status NOT IN ('defended','recognized','defense_error','review_closed') AND created_at>?",(time.time()-60,)).fetchall()
        for row in rows:
            for account in self.events(row[0]):
                if account['kind']=='account_created':
                    lineage=self.lineage(account)
                    if lineage:self.create_or_append('web_shell_account',account['subject'],account,[*lineage,*self.web_context_events(lineage,account['event_time'])])
    def snapshot(self,identifier,kind,subject,version):
        events=self.events(identifier);allowed=[];required=[];edges=[]
        signals=(ssh_spray_signal(events,subject)+ssh_success_after_failures(events,subject)) if kind=='ssh_threshold' else []
        if kind=='system_activity' and subject.startswith('system-auth:'):
            from system_sources import file_auth_signal
            signals=file_auth_signal(events)
        if kind=='application_activity':
            from application_sources import auth_signals
            signals=auth_signals(events)
        if kind=='app_sql_persistence':
            from persistence import plan
            allowed,required,edges=plan(events,self.c,self.boot_id)
        elif kind=='app_sql_account':
            from app_correlation import plan
            allowed,required,edges=plan(events,self.c,self.boot_id)
        elif kind=='ssh_threshold':
            # Failures, signatures, or a later login alone cannot justify containment.
            # IP response requires a trusted session->behavior link, not implemented
            # by these aggregate collectors. Keep evidence, offer no IP action.
            pass
        elif kind=='waf_threshold':
            anchor=next((e for e in events if e['kind'] in ('http_sqli_signature','http_attack_signature')),None)
            if anchor:
                for e in events:
                    if e['event_id']==anchor['event_id'] or abs(e['event_time']-anchor['event_time'])>60:continue
                    if any(e['details'].get(k)!=anchor['details'].get(k) for k in ('boot_id','unit','ip')):continue
                    before,after=(e,anchor) if e['event_time']<=anchor['event_time'] else (anchor,e)
                    edges.append({'from':before['event_id'],'to':after['event_id'],'relation':'same_reported_ip_service_and_nearby_time_not_causal'})
        elif kind=='ssh_session_account':
            account=next((e for e in reversed(events) if e['kind']=='account_created'),None)
            chain=self.session_chain(account) if account else []
            login=next((e for e in chain if e['kind']=='ssh_session_open'),None)
            recorded={e['event_id'] for e in events}
            if login and all(e['event_id'] in recorded for e in chain):
                ld=login['details'];actor=ld['user'];failures=[e for e in chain if e['kind']=='ssh_failure']
                producer=next(e for e in chain if e['kind']=='process_exec')
                edges=[{'from':login['event_id'],'to':producer['event_id'],'relation':'same_boot_audit_session_and_loginuid'}, {'from':producer['event_id'],'to':account['event_id'],'relation':'same_boot_producer_pid_auid_session'}]
                edges.extend({'from':e['event_id'],'to':login['event_id'],'relation':'same_source_and_account_prior_failure_not_causal'} for e in failures)
                edges.extend({'from':e['event_id'],'to':login['event_id'],'relation':'same_audit_session_context_not_causal'} for e in events if e['kind'] in ('sudo_command','sudo_auth_failure','su_session_open','su_auth_failure','service_event'))
                try:uid=pwd.getpwnam(account['subject']).pw_uid;actor_uid=pwd.getpwnam(actor).pw_uid
                except KeyError:uid=actor_uid=0
                scoped=ssh_response_user(actor,self.c) and actor not in self.c['protected_users'] and actor not in self.c.get('ssh_account_creator_allowlist',[]) and actor_uid==int(ld['auid'])
                target_ok=account_allowed(account['subject'],self.c) and uid>=1000 and uid!=65534 and uid==account['details'].get('account_uid')
                if scoped and target_ok:
                    allowed=[dict(action='quarantine_account',user=account['subject']),dict(action='terminate_session',boot_id=ld['boot_id'],session=int(ld['session']),auid=actor_uid,user=actor)]
                    # Blocking a shared source is never inferred from the model verdict.
                    if len(failures)>=self.c['ssh_threshold'] and ld['ip'] in self.c.get('ssh_dedicated_source_ips',[]) and safe_ip(ld['ip'],self.c):allowed.append(dict(action='block_ip',ip=ld['ip']))
                    required=[e['event_id'] for e in chain]
        elif kind=='web_shell_account':
            account=next((e for e in reversed(events) if e['kind']=='account_created'),None)
            if account:
                chain=self.lineage(account);recorded={e['event_id'] for e in events}
                if chain and all(e['event_id'] in recorded for e in chain) and account_allowed(subject,self.c):
                    try:uid=pwd.getpwnam(subject).pw_uid
                    except KeyError:uid=0
                    if uid>=1000 and uid!=65534 and account['details'].get('account_uid')==uid:
                        allowed=[dict(action='quarantine_account',user=subject)];required=[e['event_id'] for e in chain]+[account['event_id']]
                        for parent,child in zip(chain,chain[1:]):edges.append({'from':parent['event_id'],'to':child['event_id'],'relation':'kernel_ppid_and_matching_parent_start_ticks'})
                        edges.append({'from':chain[-1]['event_id'],'to':account['event_id'],'relation':'same_boot_producer_pid_auid_session'})
                if chain:edges.extend({'from':e['event_id'],'to':chain[0]['event_id'],'relation':'nearby_http_time_context_not_causal'} for e in events if e['kind'] in ('http_request','http_sqli_signature','http_attack_signature'))
        for request in (e for e in events if e['kind']=='http_request' and e['details'].get('request_id')):
            match=next((e for e in events if e['kind'] in ('app_login','app_account_job','app_persistence_job') and e['details'].get('request_id')==request['details']['request_id']),None)
            if match:edges.append({'from':request['event_id'],'to':match['event_id'],'relation':'shared_server_generated_request_id'})
        if kind in ('app_sql_login','app_sql_account','app_sql_persistence'):
            for request in (e for e in events if e['kind'] in ('http_request','http_sqli_signature','http_attack_signature')):
                if request['details'].get('request_id'):continue
                app_kind={'/login':'app_login','/accounts':'app_account_job','/persistence':'app_persistence_job'}.get(request['details'].get('path'))
                match=next((e for e in events if e['kind']==app_kind and e['details'].get('ip')==request['details'].get('ip') and abs(e['event_time']-request['event_time'])<=2),None) if app_kind else None
                if match:edges.append({'from':request['event_id'],'to':match['event_id'],'relation':'same_ip_and_path_nearby_time_context_not_causal'})
        from application_sources import links as application_links
        edges.extend(application_links(events))
        from telemetry import links
        edges.extend(edge for edge in links(events) if edge not in edges)
        actor=next((e['details']['user'] for e in events if e['kind']=='ssh_session_open'),None);authorization='not_established'
        account=next((e for e in reversed(events) if e['kind']=='account_created'),None)
        if kind=='persistence_change':
            try:actor=pwd.getpwuid(int(events[-1]['details'].get('auid'))).pw_name
            except (KeyError,ValueError,TypeError):pass
            if self.c.get('trust_account_creators',False) and actor in self.c.get('ssh_account_creator_allowlist',[]):authorization='approved'
        if account:
            try:
                if actor is None:actor=pwd.getpwuid(int(account['details'].get('auid'))).pw_name
            except (KeyError,ValueError,TypeError):pass
            if self.c.get('trust_account_creators',False) and actor in self.c.get('ssh_account_creator_allowlist',[]) and not allowed:authorization='approved'
            elif actor and actor not in self.c.get('ssh_account_creator_allowlist',[]):authorization='unapproved'
        part=self.db.execute('SELECT root_id,parent_id,part FROM case_parts WHERE case_id=?',(identifier,)).fetchone()
        from history_context import summarize
        history=summarize(self.db,identifier) if part else None
        return {'history_context':history,'continuation':dict(root_id=part[0],parent_id=part[1],part=part[2]) if part else None,'version':version,'events':events,'edges':edges,'signals':signals,'allowed_actions':allowed,'required_evidence_ids':required,'policy':{'mode':'correlated','minimum_confidence':.85,'response_mode':self.c.get('response_mode','observe'),'account_scope':'explicit local account scope; audited SSH policy, web shell lineage, or broker SQL session plus kernel account audit required','model_cannot_authorize_new_actions':True,'ip_scope':'confirmed_session_compromise_and_explicit_dedicated_source_only','ssh_response_users':self.c.get('ssh_response_users',[]),'ssh_lab_users_enabled':self.c.get('ssh_lab_users_enabled',False),'account_creator_allowlist':self.c.get('ssh_account_creator_allowlist',[]),'actor':actor,'actor_authorization':authorization,'session_rule':'audited SSH session + root useradd + unapproved scoped local account creation; prior failures additionally required for dedicated IP block'}}
    def validate_result(self,row,result):
        identifier,version,evidence=row;data=json.loads(evidence)
        if not isinstance(result,dict) or result.get('case_id')!=identifier or type(result.get('version')) is not int or result['version']!=version or result.get('snapshot_hash')!=hashlib.sha256(evidence.encode()).hexdigest():raise ValueError('stale version or snapshot hash')
        completed=result.get('completed_at')
        if not isinstance(completed,(float,int)) or isinstance(completed,bool) or not -5<=time.time()-completed<=30 or result.get('status')!='complete':raise ValueError('expired/incomplete analysis')
        analysis=result.get('analysis')
        if not isinstance(analysis,dict) or not isinstance(analysis.get('summary'),str) or not analysis['summary'].strip() or len(analysis['summary'])>12000:raise ValueError('missing summary')
        if data.get('policy',{}).get('actor_authorization')=='approved' and analysis.get('attack') is True:raise ValueError('assessment contradicts approved account creator')
        if type(analysis.get('attack')) is not bool or type(analysis.get('confidence')) not in (int,float) or not 0<=analysis['confidence']<=1 or not isinstance(analysis.get('uncertainty'),str):raise ValueError('invalid assessment')
        references=analysis.get('evidence_ids');actions=analysis.get('proposed_actions')
        ids={e['event_id'] for e in data['events']}
        if not isinstance(references,list) or not all(isinstance(x,str) and x in ids for x in references) or not isinstance(actions,list) or len(actions)>8:raise ValueError('invalid evidence references')
        if any(not isinstance(action,dict) or action not in data['allowed_actions'] for action in actions):raise ValueError('proposal outside root policy')
        if len({canonical(action) for action in actions})!=len(actions):raise ValueError('duplicate action')
        minimum_confidence=data.get('policy',{}).get('minimum_confidence',.85)
        if analysis['attack'] and analysis['confidence']>=minimum_confidence and data['allowed_actions']:
            if not set(data['required_evidence_ids']).issubset(references):raise ValueError('missing causal/threshold evidence')
            # The model classifies the case; local policy owns the complete, ordered response plan.
            analysis['proposed_actions']=data['allowed_actions']
        else:analysis['proposed_actions']=[]
        return analysis
    def apply_analysis(self,identifier,version,evidence,result):
        current=self.db.execute('SELECT version,status,evidence_json,kind,subject FROM cases WHERE id=?',(identifier,)).fetchone()
        if not current or current[0]!=version or current[1]!='awaiting_analysis' or current[2]!=evidence:return
        try:analysis=self.validate_result((identifier,version,evidence),result)
        except (ValueError,TypeError,KeyError) as e:self.status(identifier,'analysis_error',{'error':str(e)});return
        from monitoring import case_timing
        case_timing(self,identifier,result)
        analysis['origin']=str(result.get('model','unknown'))[:100]
        import response
        data=json.loads(evidence);fresh=self.snapshot(identifier,current[3],current[4],version)
        self.db.execute('UPDATE cases SET analysis_json=? WHERE id=?',(canonical(analysis),identifier))
        if not data['allowed_actions']:
            if self.c.get('response_mode','observe')=='review' and analysis.get('attack'):
                self.status(identifier,'review_required',{'error':'Suspicious assessment requires investigation; no locally authorized containment plan'})
            else:self.status(identifier,'authorized' if data.get('policy',{}).get('actor_authorization')=='approved' else 'insufficient_evidence')
            return
        if not analysis['proposed_actions']:self.status(identifier,'observing');return
        queued=self.db.execute('SELECT queued_at,boot_id FROM analysis_queue WHERE case_id=? AND version=?',(identifier,version)).fetchone()
        queued_at=queued[0] if queued else None
        age=time.time()-queued_at if type(queued_at) in (int,float) and math.isfinite(queued_at) else None
        if age is None or not 0<=age<=self.c.get('analysis_timeout_seconds',90) or queued[1]!=self.boot_id:
            analysis['proposed_actions']=[]
            self.db.execute('UPDATE cases SET analysis_json=? WHERE id=?',(canonical(analysis),identifier))
            self.status(identifier,'analysis_error',{'error':'Historical assessment recorded; response timing or host identity is invalid or expired; manual review required'})
            return
        if fresh['allowed_actions']!=data['allowed_actions'] or fresh['required_evidence_ids']!=data['required_evidence_ids']:
            self.status(identifier,'analysis_error',{'error':'root prerequisites changed'});return
        mode=self.c.get('response_mode','observe')
        if mode!='enforce':
            self.status(identifier,'review_required' if mode=='review' else 'observing',{'error':'Assessment recorded; '+mode+' policy prohibits automatic containment'})
            return
        # The plan and description become durable together, before the first action.
        try:
            response.prepare(self,identifier,data)
        except Exception:
            self.db.rollback()
            raise
        self.status(identifier,'recognized',{'version':version})
        if self.execute is not None:response.advance(self,identifier)
    def tick(self,now=None):
        health_now=now
        now=time.time() if now is None else now
        import response
        if self.execute is not None:response.resume(self,now)
        self.reconcile_sessions(now)
        self.resolve_pending(now)
        from telemetry import enrich
        enrich(self,now)
        for identifier,created,updated,kind,subject,version in self.db.execute("SELECT id,created_at,updated_at,kind,subject,version FROM cases WHERE status='collecting'").fetchall():
            if now-updated>=self.c.get('correlation_quiet_seconds',2) or now-created>=self.c.get('correlation_max_seconds',5):
                evidence=canonical(self.snapshot(identifier,kind,subject,version));self.db.execute('UPDATE cases SET evidence_json=? WHERE id=?',(evidence,identifier));self.status(identifier,'awaiting_analysis',{'version':version,'snapshot_hash':hashlib.sha256(evidence.encode()).hexdigest()})
        from monitoring import model_health
        health=model_health(self.c.get('ai_results_dir','/var/lib/defense-agent-ai'),health_now)
        for identifier,version,evidence,updated in self.db.execute("SELECT id,version,evidence_json,updated_at FROM cases WHERE status='awaiting_analysis'").fetchall():
            reason=health['status']
            if health.get('cap',0)>0 and health['status']!='CLOCK SKEW':
                if health['hourly_calls']>=health['cap']:reason='BUDGET EXHAUSTED'
                elif not json.loads(evidence).get('allowed_actions') and health['hourly_calls']>=health['cap']-health.get('reserve',0):reason='RESPONSE BUDGET RESERVED'
            self.db.execute('INSERT INTO analysis_queue VALUES (?,?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET version=excluded.version,queued_at=CASE WHEN analysis_queue.version=excluded.version THEN analysis_queue.queued_at ELSE excluded.queued_at END,boot_id=CASE WHEN analysis_queue.version=excluded.version THEN analysis_queue.boot_id ELSE excluded.boot_id END,reason=excluded.reason WHERE analysis_queue.version!=excluded.version OR analysis_queue.reason!=excluded.reason',(identifier,version,updated,self.boot_id,reason))
            queued=self.db.execute('SELECT queued_at FROM analysis_queue WHERE case_id=?',(identifier,)).fetchone()[0]
            self.db.commit()
            if type(queued) not in (int,float) or not math.isfinite(queued):
                self.status(identifier,'analysis_error',{'error':'Invalid analysis queue timestamp; manual review required; no defense performed'})
                continue
            if now-queued>max(90,min(86400,self.c.get('analysis_queue_max_age_seconds',7200))):
                self.status(identifier,'analysis_error',{'error':'Deferred analysis expired; manual review required; no defense performed'})
                continue
            path=pathlib.Path(self.c.get('ai_results_dir','/var/lib/defense-agent-ai'))/f'{identifier}-v{version}.json'
            try:
                fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                with os.fdopen(fd,'r') as f:
                    info=os.fstat(f.fileno())
                    try:expected_uid=pwd.getpwnam('defense-ai').pw_uid
                    except KeyError:expected_uid=os.getuid()
                    if not stat.S_ISREG(info.st_mode) or info.st_size>131072 or info.st_uid not in (0,expected_uid) or info.st_mode & 0o022:raise ValueError('invalid result file')
                    result=json.load(f)
                self.apply_analysis(identifier,version,evidence,result)
            except FileNotFoundError:
                pass
            except (OSError,ValueError,TypeError) as e:self.status(identifier,'analysis_error',{'error':str(e)[:300]})
        if now-self.last_cleanup>30:
            self.last_cleanup=now;self.db.execute('DELETE FROM correlation_events WHERE event_time<?',(now-600,));self.db.execute('DELETE FROM ssh_sessions WHERE event_time<?',(now-86400,));self.db.execute('DELETE FROM correlation_events WHERE rowid NOT IN (SELECT rowid FROM correlation_events ORDER BY event_time DESC LIMIT 20000)');self.db.commit()

def write_json_atomic(path,payload,mode=0o640):
    target=pathlib.Path(path)
    if target.is_symlink():raise ValueError('Refusing symlink target: '+str(target))
    temp=target.parent/('.'+target.name+'.'+os.urandom(6).hex()+'.tmp')
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as stream:
            os.fchmod(stream.fileno(),mode)
            stream.write(json.dumps(payload));stream.flush()
        os.replace(temp,target)
    except BaseException:
        try:os.unlink(temp)
        except OSError:pass
        raise

def credential_socket(path,typ):
    try:os.unlink(path)
    except FileNotFoundError:pass
    s=socket.socket(socket.AF_UNIX,typ);s.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
    old_mask=os.umask(0o177)
    try:s.bind(path)
    finally:os.umask(old_mask)
    os.chmod(path,0o600);return s

def receive(s):
    data,ancillary,flags,address=s.recvmsg(65536,socket.CMSG_SPACE(struct.calcsize('3i')))
    uid=None
    for level,kind,value in ancillary:
        if level==socket.SOL_SOCKET and kind==socket.SCM_CREDENTIALS: uid=struct.unpack('3i',value)[1]
    if uid!=0 or flags & socket.MSG_TRUNC:raise ValueError('untrusted or truncated message')
    return data

def serve_executor(c):
    from rollback import Journal
    from response import authorize_step
    stop=shutdown_flag()
    journal=Journal(c)
    for receipt in journal.entries():journal.publish(receipt)
    executor=Executor(c);s=credential_socket(c['executor_socket'],socket.SOCK_SEQPACKET);s.listen(8);s.settimeout(1.0)
    try:
        while not stop.is_set():
            try:client,_=s.accept()
            except socket.timeout:continue
            with client:
                client.settimeout(3)
                try:
                    executor.c=load_config(c.get('_config_path','/etc/defense-agent/config.json'))
                    journal.config=executor.c
                    require_enforce(executor.c)
                    context=json.loads(receive(client))
                    request=authorize_step(executor.c,context,revalidate=False)
                    result=journal.recover(context,request)
                    if result is None:
                        request=authorize_step(executor.c,context)
                        if request['action']=='block_ip':executor.firewall_init()
                        result=journal.record(executor,request,context=context)
                    reply={'ok':True,'result':result}
                except Exception as e:reply={'ok':False,'error':str(e)[:500]}
                try:client.send(json.dumps(reply).encode())
                except OSError:pass  # The caller may restart after the action already completed.
    finally:
        s.close()

def request_executor(c,request):
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as s:
        s.settimeout(30);s.connect(c['executor_socket']);s.send(json.dumps(request).encode());reply=json.loads(s.recv(65536))
    if not reply['ok']:raise RuntimeError(reply['error'])
    return reply['result']

def audit_plugin(c):
    import sys
    from audit_spool import forward
    forward(c,sys.stdin)

def serve_core(c):
    import queue
    from journal_stream import Checkpoints,reader,persist_loss,bootstrap_loss,restore_health
    from audit_spool import Spool,consume
    from monitoring import Meter
    if c.get('mode','correlated')!='correlated':raise ValueError('Only correlated analyze-before-defense mode is permitted')
    stop=shutdown_flag()
    store=Store(c);engine=CorrelatedEngine(c,store,None);spool=Spool(c);meter=Meter()
    from system_sources import discover,family,IDENTIFIERS
    from file_logs import Files
    from application_sources import Applications
    applications=Applications(engine)
    from coverage_check import Probe
    coverage_probe=Probe(dict(c,application_sources=list(applications.config.values())))
    mode,paths,journal_available=discover(c)
    files=Files(engine,paths) if c.get('system_logs_enabled',True) and mode=='files' else None
    reader_config=dict(c,_system_source_mode=mode)
    events=queue.Queue(maxsize=4096)
    checkpoints=Checkpoints(store)
    previous=store.state('sensor_health') or {}
    for key,source,target in (('journal','ssh',JOURNAL_HEALTH),('journal_context','journal_context',JOURNAL_CONTEXT_HEALTH)):
        bootstrap_loss(store,source,previous.get(key,{}))
        target.update(restore_health(store,source,previous.get(key,{})))
    threading.Thread(target=reader,args=(events,'ssh',reader_config,checkpoints,JOURNAL_HEALTH,stop),daemon=True).start()
    threading.Thread(target=reader,args=(events,'journal_context',reader_config,checkpoints,JOURNAL_CONTEXT_HEALTH,stop),daemon=True).start()
    last_health=0;last_audit_health=0;audit_health={}
    try:
        while not stop.is_set():
            loop_start=time.monotonic()
            consumed=consume(engine,spool)
            with store.atomic():
                context_batch=False;processed={}
                for _ in range(100):
                    try:kind,event=events.get_nowait()
                    except queue.Empty:break
                    if kind=='health':store.state('journal_health',{'time':time.time(),'error':event});continue
                    if kind=='journal_loss':persist_loss(store,event['source'],event['reason'],event['time']);continue
                    try:
                        if kind=='journal_context':
                            program=event.get('SYSLOG_IDENTIFIER') or event.get('_COMM','')
                            if not files or (program not in IDENTIFIERS and event.get('_TRANSPORT')!='kernel'):
                                engine.journal_context(event);context_batch=True
                        elif kind=='ssh':engine.journal_ssh(event)
                    except (ValueError,TypeError,KeyError) as exc:
                        store.state('journal_parse_error',{'time':time.time(),'source':kind,'error':type(exc).__name__})
                        if kind in ('ssh','journal_context'):
                            persist_loss(store,kind,'invalid_record',time.time())
                            target=JOURNAL_HEALTH if kind=='ssh' else JOURNAL_CONTEXT_HEALTH
                            target['invalid_records']=target.get('invalid_records',0)+1
                    processed[kind]=event
                    consumed+=1
                if context_batch:
                    engine.enrich_ssh_accounts();engine.enrich_web_accounts()
                checkpoints.commit(store,processed)
            if c.get('application_enabled',False):
                try:
                    from app_correlation import ingest
                    ingest(engine)
                    engine.enrich_app_cases()
                except Exception as e:
                    engine.app_health=dict(getattr(engine,'app_health',{}),connected=False,checked_at=time.time())
                    store.state('app_sensor_error',{'time':time.time(),'error':str(e)[:150]})
            if files:consumed+=files.poll()
            consumed+=applications.poll()
            engine.tick()
            meter.add(consumed,time.monotonic()-loop_start)
            if time.time()-last_health>5:
                last_health=time.time();store.state('heartbeat',{'time':last_health,'pid':os.getpid(),'boot_id':engine.boot_id,'analysis_window':c.get('analysis_timeout_seconds',90),'response_mode':c.get('response_mode','observe'),'queue_window':max(90,min(86400,c.get('analysis_queue_max_age_seconds',7200)))})
                if last_health-last_audit_health>30:
                    last_audit_health=last_health
                    try:
                        status=run(['auditctl','-s']);audit_health={x.split()[0]:' '.join(x.split()[1:]) for x in status.splitlines() if x.split()}
                    except Exception as e:audit_health={'error':str(e)[:200]}
                with events.mutex:
                    pending_sources={}
                    for source,record in events.queue:
                        try:age=max(0,last_health-int(record['__REALTIME_TIMESTAMP'])/1e6)
                        except (KeyError,ValueError,TypeError):age=0
                        count,oldest=pending_sources.get(source,(0,0));pending_sources[source]=(count+1,max(oldest,age))
                    first=events.queue[0][1] if events.queue else {}
                    try:journal_age=max(0,last_health-int(first['__REALTIME_TIMESTAMP'])/1e6)
                    except (KeyError,ValueError,TypeError):journal_age=0
                response_pending=store.db.execute("SELECT count(*) FROM cases WHERE status='recognized'").fetchone()[0]
                health={'time':last_health,'pid':os.getpid(),'journal':dict(JOURNAL_HEALTH),'journal_context':dict(JOURNAL_CONTEXT_HEALTH),'journal_queue_depth':events.qsize(),'journal_oldest_seconds':journal_age,'response_pending':response_pending,'audit':audit_health,'audit_spool':spool.health(),**meter.snapshot()}
                from monitoring import source_states,model_health
                store.state('model_health',model_health(c.get('ai_results_dir','/var/lib/defense-agent-ai')))
                health['sources']=source_states(engine,spool,{'ssh':dict(JOURNAL_HEALTH),'journal_context':dict(JOURNAL_CONTEXT_HEALTH)},pending_sources,last_health,audit_health)
                if files:
                    health['sources']=[dict(source,status='DISABLED',reason='System log files selected; journal authentication is not consumed') if source['name']=='SSH journal' else source for source in health['sources']]
                    health['sources'].extend(files.sources())
                health['sources'].extend(applications.sources())
                health['application_coverage']=[dict(name=s['name'],application=s['application'],format=s['format'],path=s['path']) for s in applications.config.values()]
                health['system_log_coverage']={'mode':mode,'journal_available_at_start':journal_available,'paths':paths,
                    'categories':['Authentication / PAM','Accounts / groups','Sudo / su','Cron / timers','Service transitions','AppArmor / SELinux denials','Kernel OOM / process faults'],
                    'limitations':'Selected formats only; file records cannot prove kernel session/process identity. Process execution remains scoped to configured audit rules.',
                    'enabled':c.get('system_logs_enabled',True),'journal_counts':getattr(engine,'system_log_counts',{})}
                health['coverage_check']=coverage_probe.poll(health,last_health)
                store.state('sensor_health',health)
                write_json_atomic(pathlib.Path(c['data_dir'],'health.json'),health,mode=0o640)
            if consumed==0:time.sleep(.02)
    finally:
        try:
            if files:files.close()
            applications.close()
        finally:
            try:spool.db.close()
            finally:store.db.close()

def load_config(path='/etc/defense-agent/config.json'):
    loaded=json.loads(pathlib.Path(path).read_text())
    if not isinstance(loaded,dict):raise ValueError('Configuration must be an object')
    c=DEFAULTS.copy();c.update(loaded)
    from policy import validate
    c['_config_path']=str(path)
    return validate(c)

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('mode',choices=['core','executor','audit-plugin']);parser.add_argument('--config',default='/etc/defense-agent/config.json');a=parser.parse_args()
    c=load_config(a.config)
    pathlib.Path(c['runtime_dir']).mkdir(mode=0o700,parents=True,exist_ok=True)
    {'core':serve_core,'executor':serve_executor,'audit-plugin':audit_plugin}[a.mode](c)
