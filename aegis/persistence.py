"""Bounded audit assembly, persistence observation and scoped containment."""
import hashlib,json,os,pathlib,posixpath,re,stat,time

QUARANTINE = pathlib.Path('/var/lib/defense-agent/quarantine')
LOG_CONFIG_FILES=('/etc/audit/auditd.conf','/etc/audit/audit.rules','/etc/systemd/journald.conf','/etc/rsyslog.conf')
LOG_CONFIG_DIRS=('/etc/audit/rules.d','/etc/audit/plugins.d','/etc/systemd/journald.conf.d','/etc/rsyslog.d')
GLOBAL_STARTUP_FILES=('/etc/environment','/etc/profile','/etc/bash.bashrc','/etc/zsh/zshenv','/etc/zsh/zprofile','/etc/zsh/zshrc','/etc/zsh/zlogin','/etc/zsh/zlogout','/etc/fish/config.fish')
GLOBAL_STARTUP_DIRS=('/etc/profile.d','/etc/fish/conf.d')
USER_STARTUP_FILES=('.bashrc','.bash_profile','.bash_login','.bash_logout','.profile','.zshenv','.zprofile','.zshrc','.zlogin','.zlogout')

def scope(path):
    p=pathlib.PurePosixPath(path)
    if not p.is_absolute() or '..' in p.parts:return None
    p=pathlib.PurePosixPath('/'+path.lstrip('/'))
    if p.name=='authorized_keys' and p.parent.name=='.ssh':return 'ssh_key'
    if p.name=='rc' and p.parent.name=='.ssh':return 'ssh_user_rc'
    if str(p) in GLOBAL_STARTUP_FILES or (str(p.parent)=='/etc/profile.d' and p.suffix=='.sh') or (str(p.parent)=='/etc/fish/conf.d' and p.suffix=='.fish'):return 'shell_startup'
    parts=None
    if len(p.parts)>1 and p.parts[1]=='root':parts=p.parts[2:]
    elif len(p.parts)>2 and p.parts[1]=='home':parts=p.parts[3:]
    if parts is not None:
        if len(parts)==1 and parts[0] in USER_STARTUP_FILES:return 'shell_startup'
        if parts==('.config','fish','config.fish') or (parts[:3]==('.config','fish','conf.d') and len(parts)==4 and p.suffix=='.fish'):return 'shell_startup'
        if parts[:3]==('.config','systemd','user') and 4<=len(parts)<=6 and p.suffix in ('.service','.timer','.conf'):return 'systemd_user'
    if str(p)=='/etc/crontab' or str(p.parent) in ('/etc/cron.d','/etc/cron.hourly','/etc/cron.daily','/etc/cron.weekly','/etc/cron.monthly','/var/spool/cron/crontabs'):return 'cron'
    if '/'.join(p.parts[1:4])=='etc/systemd/system' and len(p.parts)<=6 and p.suffix in ('.service','.timer','.conf'):return 'systemd'

def lab_path(path):
    return bool(re.fullmatch(r'/etc/cron.d/lab_aegis_[a-z0-9_]{1,20}|/etc/systemd/system/lab-aegis-[a-z0-9-]{1,20}\.service',path))

def fingerprint(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022 or info.st_size>65536:raise ValueError('Untrusted persistence file')
        return hashlib.sha256(f.read()).hexdigest(),(info.st_dev,info.st_ino)

def inactive(path):
    import subprocess
    code=subprocess.run(['systemctl','is-active','--quiet',pathlib.Path(path).name],timeout=10).returncode
    if code not in (3,4):raise RuntimeError('Service inactivity not verified')

def move_to_quarantine(path,target,digest,identity):
    import errno
    try:
        os.rename(path,target)
        return
    except OSError as exc:
        if exc.errno!=errno.EXDEV:raise
    fd_in=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd_in,'rb') as src:
        info=os.fstat(src.fileno())
        if (info.st_dev,info.st_ino)!=identity or not stat.S_ISREG(info.st_mode) or info.st_size>65536:
            raise ValueError('Persistence identity changed')
        payload=src.read(65537)
    if len(payload)>65536 or hashlib.sha256(payload).hexdigest()!=digest:
        raise ValueError('Persistence file changed during quarantine')
    temp=target.parent/('.'+target.name+'.'+os.urandom(6).hex()+'.tmp')
    fd_out=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd_out,'wb') as dst:
            os.fchmod(dst.fileno(),0o600);dst.write(payload);dst.flush();os.fsync(dst.fileno())
        os.replace(temp,target)
        dfd=os.open(target.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    except BaseException:
        try:os.unlink(temp)
        except OSError:pass
        raise
    os.unlink(path)

def quarantine(request):
    from agent import run
    if set(request)!={'action','path','sha256'} or not lab_path(request['path']):raise ValueError('Persistence target outside training scope')
    path=request['path'];digest=request['sha256']
    backup=QUARANTINE
    if backup.is_symlink():raise ValueError('Unsafe quarantine directory')
    backup.mkdir(mode=0o700,exist_ok=True)
    binfo=backup.lstat()
    if not stat.S_ISDIR(binfo.st_mode) or binfo.st_uid!=os.geteuid() or binfo.st_mode&0o077:
        raise ValueError('Unsafe quarantine directory')
    target=backup/(pathlib.Path(path).name+'.'+digest)
    if not os.path.lexists(path):
        if fingerprint(target)[0]!=digest:raise ValueError('Quarantine backup does not match')
        if scope(path)=='systemd':
            run(['systemctl','stop',pathlib.Path(path).name],ok=(0,5))
            run(['systemctl','daemon-reload'])
            inactive(path)
        return {'verified':True,'path':path,'sha256':digest,'backup':str(target),'removed_from_active_path':True,'already_quarantined':True}
    current_digest,identity=fingerprint(path)
    if current_digest!=digest:raise ValueError('Persistence file changed after assessment')
    if scope(path)=='systemd':
        run(['systemctl','disable','--now',pathlib.Path(path).name])
    current=os.lstat(path)
    if (current.st_dev,current.st_ino)!=identity or fingerprint(path)[0]!=digest:raise ValueError('Persistence identity changed')
    # Preserve the evidence, do not delete it; fall back safely if /etc and quarantine differ by filesystem.
    move_to_quarantine(path,target,digest,identity)
    if scope(path)=='systemd':run(['systemctl','daemon-reload'])
    if os.path.lexists(path) or fingerprint(target)[0]!=digest:raise RuntimeError('Persistence quarantine not verified')
    if scope(path)=='systemd':inactive(path)
    return {'verified':True,'path':path,'sha256':digest,'backup':str(target),'removed_from_active_path':True}

def watched_path(path):
    p=pathlib.PurePosixPath(path)
    if not p.is_absolute() or '..' in p.parts:return None
    p=pathlib.PurePosixPath('/'+path.lstrip('/'));path=str(p)
    if path in ('/etc/passwd','/etc/shadow','/etc/group','/etc/gshadow','/etc/sudoers') or str(p.parent)=='/etc/sudoers.d':return 'identity_permissions'
    if path in ('/etc/ssh/sshd_config','/etc/security/access.conf') or any(p==root or root in p.parents for root in (pathlib.PurePosixPath('/etc/ssh/sshd_config.d'),pathlib.PurePosixPath('/etc/pam.d'))):return 'authentication_configuration'
    if path in LOG_CONFIG_FILES or any(p==root or root in p.parents for root in map(pathlib.PurePosixPath,LOG_CONFIG_DIRS)):return 'security_logging_configuration'
    return scope(path)


def audit_text(value):
    try:return value[1:-1] if value.startswith('"') and value.endswith('"') else bytes.fromhex(value).decode()
    except (ValueError,UnicodeError):return None


def assembly_gap(engine,kind,count=1):
    state=engine.store.state('audit_assembly_gap') or {}
    state[kind]=state.get(kind,0)+count;state['time']=time.time()
    engine.store.state('audit_assembly_gap',state)


def audit(engine,kind,stamp,serial,content):
    if kind not in ('SYSCALL','1300','PATH','1302','CWD','1307','EOE','1320'):return
    now=time.time();pending=getattr(engine,'persistence_pending',{});engine.persistence_pending=pending
    expired=[k for k,v in pending.items() if now-v['received']>600]
    for key in expired:pending.pop(key)
    if expired:assembly_gap(engine,'expired_groups',len(expired))
    key=engine.boot_id+':'+stamp+':'+serial
    fields=dict(re.findall(r'(\w+)=("[^"]*"|\S+)',content))
    if kind in ('SYSCALL','1300'):
        fields={k:v.strip('"') for k,v in fields.items()}
        if fields.get('key') not in ('aegis_persistence','aegis_identity') or fields.get('success')!='yes':return
        if len(pending)>=512:assembly_gap(engine,'rejected_groups');return
        pid=int(fields['pid']);snap=engine.audit_snapshot(pid) or {}
        pending[key]={'received':now,'paths':[],'details':{'pid':pid,'boot_id':engine.boot_id,'uid':fields.get('uid'),'auid':fields.get('auid'),'session':fields.get('ses'),'exe':fields.get('exe'),'syscall':fields.get('syscall'),'source':'auditd','start_ticks':snap.get('start_ticks'),'cgroup':snap.get('cgroup')}}
    elif kind in ('CWD','1307') and key in pending:
        cwd=audit_text(fields.get('cwd',''))
        if cwd and cwd.startswith('/'):pending[key]['cwd']=cwd
    elif kind in ('PATH','1302') and key in pending:
        path=audit_text(fields.get('name',''))
        if not path:return
        if len(pending[key]['paths'])>=16:assembly_gap(engine,'excess_paths');return
        # Resolve relative names only when the same audit event supplies a CWD.
        metadata={k:fields[k].strip('"') for k in ('mode','ouid','ogid') if k in fields}
        pending[key]['paths'].append([path,fields.get('nametype','UNKNOWN'),metadata])
    elif kind in ('EOE','1320') and key in pending:
        group=pending.pop(key);seen=set()
        for item in group['paths']:
            path,operation=item[:2];metadata=item[2] if len(item)>2 else {}
            if not path.startswith('/'):
                if not group.get('cwd'):continue
                path=posixpath.normpath(posixpath.join(group['cwd'],path))
            mechanism=watched_path(path)
            if not mechanism or (path,operation) in seen:continue
            seen.add((path,operation))
            details=dict(group['details'],path=path,operation=operation,mechanism=mechanism,audited_inode=metadata)
            event_kind='security_file_change' if mechanism in ('identity_permissions','authentication_configuration','security_logging_configuration') else 'persistence_change'
            event=engine.normalize(event_kind,path,details,key+':file:'+hashlib.sha256((path+':'+operation).encode()).hexdigest()[:12],float(stamp))
            if engine.remember(event):
                engine.store.observe('auditd',event_kind,path,'Security-related file changed; correlating actor/session metadata, not file contents.',event['event_id'],event['event_time'])
                if event_kind=='security_file_change':
                    from telemetry import identity
                    subject=':'.join(identity(details) or (engine.boot_id,'unattributed'))
                    engine.create_or_append('host_change',subject,event)
                else:engine.create_or_append('persistence_change',path,event)

def chain(engine,job):
    d=job['details'];row=engine.db.execute('SELECT event_id,event_time,kind,subject,details_json FROM correlation_events WHERE event_id=?',('app:'+d['login_id'],)).fetchone()
    if not row:return
    login=engine.normalize(row[2],row[3],json.loads(row[4]),row[0],row[1]);ld=login['details']
    if not ld.get('bypass') or not ld.get('success') or ld.get('session')!=d.get('session') or ld.get('ip')!=d.get('ip'):return
    for r in engine.db.execute("SELECT event_id,event_time,kind,subject,details_json FROM correlation_events WHERE kind='persistence_change' AND subject=? AND event_time BETWEEN ? AND ?",(d['path'],job['event_time']-5,job['event_time']+.1)):
        mutation=engine.normalize(r[2],r[3],json.loads(r[4]),r[0],r[1])
        if plan([login,mutation,job],engine.c,engine.boot_id)[0]:
            case_id=engine.create_or_append('app_sql_persistence',job['event_id'],job,[login,mutation])
            generic=engine.db.execute("SELECT id FROM cases WHERE kind='persistence_change' AND subject=? AND status NOT IN ('superseded','defended') ORDER BY created_at DESC LIMIT 1",(d['path'],)).fetchone()
            if case_id and generic:engine.status(generic[0],'superseded',{'linked_case':case_id})
            return

def plan(events,config,boot_id):
    login=next((e for e in events if e['kind']=='app_login'),None);mutation=next((e for e in events if e['kind']=='persistence_change' and e['details'].get('operation') not in ('DELETE','DELETED')),None);job=next((e for e in events if e['kind']=='app_persistence_job'),None)
    if not all((login,mutation,job)):return [],[],[]
    ld,md,jd=[e['details'] for e in (login,mutation,job)]
    if not ld.get('bypass') or not ld.get('success') or ld.get('session')!=jd.get('session') or ld.get('ip')!=jd.get('ip') or jd.get('login_id')!=ld.get('event_id') or not re.fullmatch('[a-f0-9]{32}',ld.get('session','')):return [],[],[]
    if jd.get('boot_id')!=boot_id or md.get('boot_id')!=boot_id or md.get('pid')!=jd.get('broker_pid') or md.get('start_ticks')!=jd.get('broker_start_ticks') or md.get('uid')!='0' or 'aegis-target-broker.service' not in (md.get('cgroup') or '').split('/')[-1].strip():return [],[],[]
    path=jd.get('path','')
    if md.get('path')!=path or not lab_path(path) or not login['event_time']<=mutation['event_time']<=job['event_time']+.1 or not 0<=job['event_time']-mutation['event_time']<=5 or job['event_time']-login['event_time']>600:return [],[],[]
    try:digest,_=fingerprint(path)
    except (OSError,ValueError):return [],[],[]
    if digest!=jd.get('sha256'):return [],[],[]
    actions=[{'action':'quarantine_persistence','path':path,'sha256':digest},{'action':'revoke_app_session','session':ld['session']}]
    edges=[{'from':login['event_id'],'to':job['event_id'],'relation':'broker_session_and_login_reference'},{'from':mutation['event_id'],'to':job['event_id'],'relation':'kernel_writer_pid_boot_start_ticks_and_exact_path'}]
    return actions,[e['event_id'] for e in (login,mutation,job)],edges
