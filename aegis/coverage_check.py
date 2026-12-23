"""Bounded metadata-only coverage inventory. Never enables sources or reads log contents."""
import os,pathlib,re,shlex,stat,subprocess,threading,time

AUTH_WATCHES=('/etc/ssh/sshd_config','/etc/ssh/sshd_config.d','/etc/pam.d','/etc/security/access.conf')
from persistence import LOG_CONFIG_FILES,LOG_CONFIG_DIRS,GLOBAL_STARTUP_FILES,GLOBAL_STARTUP_DIRS
LOG_WATCHES=LOG_CONFIG_FILES+LOG_CONFIG_DIRS
SHELL_WATCHES=GLOBAL_STARTUP_FILES+GLOBAL_STARTUP_DIRS

CATALOG=(
 ('Nginx',('nginx.service',),('/var/log/nginx/access.log','/var/log/nginx/error.log'),'Access logs can use the access adapter; error logs need a supported structured export.'),
 ('Apache',('apache2.service','httpd.service'),('/var/log/apache2/access.log','/var/log/httpd/access_log'),'Configure access files explicitly; custom virtual-host paths are not discovered.'),
 ('PostgreSQL',('postgresql.service',),('/var/log/postgresql',),'Auth/error logs can use the postgres adapter; full database audit/query logs need a supported JSONL export.'),
 ('MySQL / MariaDB',('mysql.service','mysqld.service','mariadb.service'),('/var/log/mysql/error.log','/var/log/mysqld.log'),'Auth/error logs can use the mysql adapter; full database audit/query logs need a supported JSONL export.'),
 ('Redis',('redis.service','redis-server.service'),('/var/log/redis/redis-server.log',),'Auth/ACL errors can use the redis adapter; full Redis command auditing needs a supported JSONL export.'),
 ('Container runtime',('docker.service','containerd.service','podman.service'),(), 'Container stdout, application audit and runtime events need explicit adapters/exports; host logs do not cover every container.'),
)
GAPS={'GAP','LAGGING','STALE','NEEDS CONFIG','PARTIAL','MISSING','UNSAFE','FORMAT REVIEW','DOWN','DISABLED','UNKNOWN','RULES MISSING'}

def command(args):
    try:
        result=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=3)
        return result.stdout if result.returncode==0 and len(result.stdout)<=65536 else None
    except (OSError,subprocess.TimeoutExpired):return None

def metadata(path):
    try:
        info=os.lstat(path)
        return dict(kind='file' if stat.S_ISREG(info.st_mode) else 'directory' if stat.S_ISDIR(info.st_mode) else 'unsafe',uid=info.st_uid,mode=info.st_mode)
    except FileNotFoundError:return {'kind':'missing'}
    except OSError:return {'kind':'unknown'}

def parse_watch_rule(line):
    args=shlex.split(line)
    path=perms=key=None
    if '-w' in args:path=args[args.index('-w')+1]
    if '-p' in args:perms=args[args.index('-p')+1]
    if '-k' in args:key=args[args.index('-k')+1]
    i=0
    while i<len(args):
        if args[i]=='-F' and i+1<len(args):
            field=args[i+1]
            if field.startswith('path=') or field.startswith('dir='):path=field.split('=',1)[1]
            elif field.startswith('perm='):perms=field.split('=',1)[1]
            elif field.startswith('key='):key=field.split('=',1)[1]
            i+=2;continue
        i+=1
    return (path,perms,key) if path and perms and key else None

def inventory():
    units=tuple(dict.fromkeys(u for _,names,_,_ in CATALOG for u in names))
    raw=command(['systemctl','show','--no-pager','--property=Id,LoadState,ActiveState',*units])
    services={}
    if raw is not None:
        for block in raw.strip().split('\n\n'):
            fields=dict(line.split('=',1) for line in block.splitlines() if '=' in line)
            if fields.get('Id') in units:services[fields['Id']]=fields
    rules=command(['auditctl','-l'])
    keys=None if rules is None else sorted(set(re.findall(r'(?:-k\s+|key=)"?([A-Za-z0-9_-]+)',rules)))
    watches=None;shell_watches=None
    if rules is not None:
        watches={path:False for path in (*AUTH_WATCHES,*LOG_WATCHES)}
        shell_watches={path:False for path in SHELL_WATCHES}
        try:
            for line in rules.splitlines():
                parsed=parse_watch_rule(line)
                if not parsed:continue
                path,perms,key=parsed
                if path in watches and key=='aegis_identity' and set('wa')<=set(perms):watches[path]=True
                if path in shell_watches and key=='aegis_persistence' and set('wa')<=set(perms):shell_watches[path]=True
        except (ValueError,IndexError):watches=None;shell_watches=None
    return dict(services=services,services_available=raw is not None and bool(services),rules=keys,identity_watches=watches,shell_watches=shell_watches)

def assess(config,health,facts,inspect=metadata,now=None):
    now=time.time() if now is None else now;rows=[]
    sources={s['name']:s for s in health.get('sources',[])}
    def add(name,status,evidence,next_step):rows.append(dict(name=name,status=status,evidence=evidence,next_step=next_step))
    for name in ('Kernel audit','SSH journal','Service journal'):
        source=sources.get(name,{})
        status=source.get('status','UNKNOWN')
        # File-mode SSH collection is checked separately below; a disabled journal is expected.
        if name=='SSH journal' and health.get('system_log_coverage',{}).get('mode')=='files':continue
        add(name+' collector','READY' if status in ('LIVE','QUIET') else status,source.get('reason','Collector health unavailable'),'Liveness covers selected streams only; it does not prove parser or application completeness.')
    system=health.get('system_log_coverage',{})
    if not system.get('enabled',True):add('System security parsers','DISABLED','system_logs_enabled is false','Enable supported system sources after reviewing the configuration.')
    if system.get('mode')=='files':
        for category,path in system.get('paths',{}).items():
            source=next((s for s in sources.values() if s.get('path')==path),{})
            add(category+' system file',source.get('status','UNKNOWN'),path,source.get('reason','Check that this selected source is readable and emits supported records.'))
    required=['lab_root_exec','aegis_session_exec','aegis_identity']+(['aegis_persistence'] if config.get('persistence_enabled',False) else [])
    keys=facts.get('rules')
    missing=[key for key in required if keys is not None and key not in keys]
    add('Selected audit rules','UNKNOWN' if keys is None else 'RULES MISSING' if missing else 'KEYS PRESENT',
        'Audit rules could not be inspected' if keys is None else 'Missing keys: '+', '.join(missing) if missing else ', '.join(required),
        'Verify the actual rule filters and watched paths; key presence alone does not establish full syscall/file coverage.')
    if not config.get('persistence_enabled',False):
        add('Authentication configuration watches','DISABLED','persistence_enabled is false','Enable the file-change sensor after reviewing its scope.')
        add('Logging configuration watches','DISABLED','persistence_enabled is false','Enable the file-change sensor after reviewing its scope.')
        add('Global shell startup watches','DISABLED','persistence_enabled is false','Enable the file-change sensor after reviewing its scope.')
    else:
        watches=facts.get('identity_watches')
        for path in (*AUTH_WATCHES,*LOG_WATCHES):
            kind=inspect(path).get('kind','unknown')
            status=('MISSING' if kind=='missing' else 'UNSAFE' if kind=='unsafe' else 'UNKNOWN' if kind not in ('file','directory') or watches is None else 'WATCH PRESENT' if watches.get(path) else 'RULES MISSING')
            add(('Auth watch ' if path in AUTH_WATCHES else 'Log watch ')+path,status,path,'Only the expected write/attribute watch and key are checked; audit health and actual event delivery must also be verified.' if status=='WATCH PRESENT' else 'Inspect this path and its audit rules; absent paths need a watch after they are created. Other rule forms require manual verification.')
        shell=facts.get('shell_watches')
        for path in SHELL_WATCHES:
            kind=inspect(path).get('kind','unknown')
            status=('MISSING' if kind=='missing' else 'UNSAFE' if kind=='unsafe' else 'UNKNOWN' if kind not in ('file','directory') or shell is None else 'WATCH PRESENT' if shell.get(path) else 'RULES MISSING')
            add('Shell watch '+path,status,path,'Rule presence does not prove event delivery; absent or replaced paths can require a rule reload.')
    configured=[]
    for item in config.get('application_sources',[])[:8]:
        path=item['path'];info=inspect(path);source=sources.get('App '+item['name'],{})
        kind=info['kind'];status='CONFIGURED'
        if kind=='missing':status='MISSING'
        elif kind=='unknown':status='UNKNOWN'
        elif kind!='file' or info.get('uid')!=item.get('owner_uid',0) or info.get('mode',0)&0o022:status='UNSAFE'
        elif source.get('status') in ('DOWN','MISSING','GAP','LAGGING'):status='FORMAT REVIEW' if source.get('invalid') or source.get('unrecognized') else source['status']
        elif source.get('invalid') or source.get('unrecognized'):status='FORMAT REVIEW'
        elif source.get('parsed',0)>0:status='OBSERVED'
        configured.append((path,status))
        add('App '+item['name'],status,path+' / '+item['format'],
            'Selected records parsed in this collector session; other events may still be absent.' if status=='OBSERVED' else 'Check owner, permissions, parser mapping and producer output. A quiet file is not proof that all security events are logged.')
    for label,units,paths,note in CATALOG:
        detected=[u+':'+facts['services'][u].get('ActiveState','unknown') for u in units if facts.get('services',{}).get(u,{}).get('LoadState')=='loaded']
        found=[(p,inspect(p)) for p in paths]
        present=[(p,i) for p,i in found if i['kind']!='missing']
        if not detected and not present:continue
        linked=[(p,state) for p,state in configured if any(p==hint or (info['kind']=='directory' and pathlib.PurePosixPath(hint) in pathlib.PurePosixPath(p).parents) for hint,info in present)]
        # A matching file cannot prove coverage of all virtual hosts, databases or containers.
        add(label,'UNKNOWN' if not detected and present and all(i['kind']=='unknown' for _,i in present) else 'PARTIAL' if linked else 'NEEDS CONFIG',', '.join(detected+[p for p,_ in present]),note+(' Explicit adapters: '+', '.join(p for p,_ in linked)+'.' if linked else ' No matching explicit file adapter found.'))
    if not facts.get('services_available'):add('Service discovery','UNKNOWN','systemctl inventory unavailable','Inspect custom services manually; missing inventory must not be treated as complete coverage.')
    return dict(time=now,rows=rows,gaps=sum(r['status'] in GAPS for r in rows),
                scope='Fixed service/path hints and up to eight configured application files; no log contents, config contents, directory scans or automatic enrollment. Custom paths, containers and unknown applications require manual review.')

class Probe:
    """One background probe at most; slow discovery never blocks collection."""
    def __init__(self,config):self.config=config;self.result={};self.thread=None;self.started=None
    def poll(self,health,now):
        if (self.thread is None or not self.thread.is_alive()) and (self.started is None or now-self.started>=60):
            self.started=now
            def work():
                try:self.result=assess(self.config,health,inventory())
                except Exception:self.result=dict(time=time.time(),rows=[],gaps=1,error='Coverage inventory failed')
            self.thread=threading.Thread(target=work,daemon=True);self.thread.start()
        return self.result

def lines(report,width,now,core_fresh=True):
    from console import wrapped
    out=[]
    def add(text,level='neutral'):out.extend(wrapped(text,width,level))
    add('COVERAGE CHECK / METADATA ONLY')
    if not report or not core_fresh or not 0<=now-report.get('time',0)<120:
        add('Coverage inventory unavailable or stale; completeness is unknown.','warning');return out
    if report.get('error'):add(report['error']+'; completeness is unknown.','warning');return out
    add('Review items: '+str(report.get('gaps',0))+' / checked every 60s. No sources are enabled automatically.','warning')
    for row in report.get('rows',[]):
        level='warning' if row['status'] in GAPS else 'neutral'
        add('['+row['status']+'] '+row['name'],level)
        add('  '+row['evidence']);add('  '+row['next_step'],level)
    add(report.get('scope',''),'warning');return out
