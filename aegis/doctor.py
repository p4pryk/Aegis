#!/usr/bin/env python3
"""Read-only local AEGIS diagnostics. No network calls or raw log output."""
import argparse
import json
import os
import pathlib
import re
import sqlite3
import stat
import time

import agent
import ai_worker
import application_sources
import monitoring
import system_sources


def diagnose(config_path,model_path,database_path,now=None,config_only=False):
    checks=[]
    config=None
    def add(name,status,detail):checks.append({'name':name,'status':status,'detail':detail})
    try:
        config=agent.load_config(config_path)
        application_sources.sources(config);system_sources.discover(config)
        add('Configuration','OK','Policy and source settings checked; response mode: '+config['response_mode'].upper()+'.')
    except (OSError,ValueError,TypeError,KeyError):
        add('Configuration','UNKNOWN','Configuration unavailable or invalid; check local permissions and settings.')
    try:
        raw=pathlib.Path(model_path).read_text();model=json.loads(raw)
        if not isinstance(model,dict):raise ValueError('invalid')
        ai_worker.model_endpoint(model)
        auth_mode=ai_worker.model_auth(model)
        ai_worker.limits(model)
        model_db=ai_worker.model_database(model)
        token_issue=None
        if auth_mode=='bearer_file':
            try:
                tinfo=os.lstat(model['token_file'])
                if not stat.S_ISREG(tinfo.st_mode) or tinfo.st_size>4096 or tinfo.st_mode&0o027:
                    token_issue='Bearer token file has unsafe type, size or permissions (expected regular file, mode 0600/0640).'
            except FileNotFoundError:
                if not config_only:
                    token_issue='Bearer token file is missing; model assessments will fail until provisioned.'
            except OSError:
                token_issue='Bearer token file metadata could not be verified.'
        if config is not None and pathlib.PurePosixPath(model_db)!=pathlib.PurePosixPath(config['data_dir'])/'incidents.db':
            add('Model configuration','WARN','Model and collector database paths differ; assessments will not follow the collector.')
        elif token_issue is not None:
            add('Model configuration','WARN',f'Configured ({auth_mode}): {token_issue}')
        else:add('Model configuration','OK',f'Configured ({auth_mode}); connectivity and model access were not tested.')
    except FileNotFoundError:
        add('Model configuration','WARN','Not configured; collection can continue without model assessments.')
    except (OSError,ValueError,TypeError,KeyError):
        add('Model configuration','UNKNOWN','Configuration unavailable or invalid; model access was not tested.')
    if config_only:
        return {'checks':checks,'healthy':all(check['status']=='OK' for check in checks),'scope':'Configuration files only; database, services and network were not checked.'}
    try:
        uri=pathlib.Path(database_path).resolve().as_uri()+'?mode=ro'
        with sqlite3.connect(uri,uri=True,timeout=2) as db:
            db.execute('PRAGMA query_only=ON')
            states={k:json.loads(v) for k,v in db.execute("SELECT key,value FROM state WHERE key IN ('heartbeat','sensor_health','model_health','response_worker','storage_health','correlation_overload','audit_parse_error','audit_parse_ack','journal_parse_error','journal_loss_ack_ssh','journal_loss_ack_journal_context')")}
            try:
                review_count=db.execute("SELECT count(*) FROM cases WHERE status IN ('analysis_error','defense_error','review_required')").fetchone()[0]
            except sqlite3.OperationalError:
                review_count=0
        now=time.time() if now is None else now
        heartbeat=states.get('heartbeat',{});stamp=heartbeat.get('time',0)
        if type(stamp) not in (int,float) or not 0<=now-stamp<15:
            add('Collector','UNKNOWN','Core heartbeat missing or stale; current state is unknown.')
        else:
            health=states.get('sensor_health',{});health_time=health.get('time',0)
            sources=monitoring.visible_sources(states,now)
            if type(health_time) not in (int,float) or not 0<=now-health_time<15 or not health.get('sources'):
                add('Collector','UNKNOWN','Source health missing or stale; current state is unknown.')
            else:
                valid=('LIVE','QUIET','DISABLED','DOWN','MISSING','GAP','LAGGING','STALE','UNKNOWN')
                seen=set();unhealthy=[];audit=None
                for source in sources:
                    name=source.get('name');status=source.get('status')
                    if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_. /@:-]{1,128}',name) or name in seen or status not in valid:raise ValueError('invalid source')
                    seen.add(name)
                    if name=='Kernel audit':audit=status
                    if status not in ('LIVE','QUIET','DISABLED') or name=='Kernel audit' and status=='DISABLED':unhealthy.append(name+': '+status)
                if audit is None:raise ValueError('missing audit')
                spool=health.get('audit_spool',{})
                if isinstance(spool,dict) and (spool.get('dropped',0) or monitoring.audit_stream_counts(spool)[2] or spool.get('io_error_at') or spool.get('io_error_pending')):
                    if 'Kernel audit: GAP' not in unhealthy:unhealthy.append('Kernel audit: GAP')
                for jkey,ack_key,label in (('journal','journal_loss_ack_ssh','SSH journal'),('journal_context','journal_loss_ack_journal_context','Journal context')):
                    jstate=health.get(jkey,{})
                    if monitoring.journal_gap_status(jstate,states.get(ack_key))[1]:
                        marker=label+': GAP'
                        if marker not in unhealthy:unhealthy.append(marker)
                if unhealthy:add('Collector','WARN','Review source health: '+', '.join(unhealthy)+'.')
                else:add('Collector','OK','Enabled collectors report LIVE or QUIET. QUIET does not prove logs are emitted.')
                cov=health.get('coverage_check')
                if isinstance(cov,dict) and type(cov.get('time')) in (int,float) and 0<=now-cov['time']<120:
                    if cov.get('error'):
                        add('Coverage','WARN','Coverage inventory probe reported an error; inspect source coverage.')
                    elif isinstance(cov.get('gaps'),int) and cov['gaps']>0:
                        add('Coverage','WARN',f"{cov['gaps']} coverage review item(s) reported; inspect Source Health.")
        model=states.get('model_health',{});model_stamp=model.get('time',0);status=model.get('status')
        allowed=('ANALYZING','IDLE','WAITING FOR MODEL','BUDGET EXHAUSTED','RESPONSE BUDGET RESERVED','MODEL UNAVAILABLE','CLOCK SKEW')
        if type(model_stamp) in (int,float) and 0<=now-model_stamp<45 and status in allowed:add('Model worker','OK' if status in ('ANALYZING','IDLE') else 'WARN',status+'.')
        else:add('Model worker','UNKNOWN','Current worker state unavailable.')
        if 'response_worker' in states:
            worker=states.get('response_worker');wtime=worker.get('time',0) if isinstance(worker,dict) else None
            if isinstance(worker,dict) and type(wtime) in (int,float) and 0<=now-wtime<40 and worker.get('status')!='stopped':
                add('Response worker','OK','Response worker reporting.')
            else:
                add('Response worker','WARN','Response worker stopped or heartbeat stale.')
        if 'storage_health' in states:
            storage=states.get('storage_health')
            if isinstance(storage,dict) and isinstance(storage.get('pressure'),bool):
                add('Storage','WARN' if storage['pressure'] else 'OK','Database or disk headroom is low; inspect storage health.' if storage['pressure'] else 'Within configured retention and disk headroom.')
            else:add('Storage','UNKNOWN','Storage health state invalid.')
        if states.get('correlation_overload'):
            add('Case enrollment','WARN','Historical case enrollment refusal recorded; inspect queue and retention.')
        parse_sources=[]
        if monitoring.audit_parse_counts(states.get('audit_parse_error'),states.get('audit_parse_ack'))[2]:
            parse_sources.append('audit')
        if isinstance(states.get('journal_parse_error'),dict) and states.get('journal_parse_error'):
            parse_sources.append('journal')
        if parse_sources:
            add('Parse errors','WARN','Collector parse errors recorded ('+', '.join(parse_sources)+'); inspect collector health.')
        if isinstance(review_count,int) and review_count>0:
            add('Review queue','WARN',f'{review_count} case(s) require manual review.')
    except (OSError,ValueError,TypeError,KeyError,AttributeError,sqlite3.Error):
        add('Collector','UNKNOWN','Incident database or source status unavailable.')
        add('Model worker','UNKNOWN','Current worker state unavailable.')
    return {'checks':checks,'healthy':all(check['status']=='OK' for check in checks),'scope':'Local metadata only; no network or model connectivity check.'}


def redact_value(value):
    if isinstance(value,str):return re.sub(r'\b[0-9a-f]{32,}\b','[redacted]',value,flags=re.I)
    if isinstance(value,list):return [redact_value(v) for v in value]
    if isinstance(value,dict):return {str(k):redact_value(v) for k,v in value.items()}
    return value


def diff_defaults(config_path):
    """Compare validated config.json against built-in agent.DEFAULTS without reading the database."""
    config=agent.load_config(config_path)
    differences=[]
    for key in sorted(k for k in config if not k.startswith('_')):
        default=agent.DEFAULTS.get(key)
        if key not in agent.DEFAULTS or config[key]!=default:
            differences.append({'key':key,'default':redact_value(default) if key in agent.DEFAULTS else None,'configured':redact_value(config[key]),'in_defaults':key in agent.DEFAULTS})
    elevated=[]
    if config.get('response_mode')=='enforce':elevated.append('response_mode=enforce (automatic containment enabled)')
    for flag in ('lab_response_enabled','ssh_lab_users_enabled','trust_account_creators'):
        if config.get(flag) is True:elevated.append(flag+'=true')
    return {'config':str(config_path),'differences':differences,'elevated':elevated,'scope':'Local config.json compared against built-in agent.DEFAULTS.'}


def main():
    parser=argparse.ArgumentParser(description='AEGIS local read-only diagnostics')
    parser.add_argument('--config',default='/etc/defense-agent/config.json')
    parser.add_argument('--model-config',default='/etc/defense-agent/ai.json')
    parser.add_argument('--database',default='/var/lib/defense-agent/incidents.db')
    parser.add_argument('--config-only',action='store_true',help='Validate configuration and model config without reading the incident database')
    parser.add_argument('--diff-defaults',action='store_true',help='Show validated config.json settings that differ from built-in safe defaults')
    parser.add_argument('--json',action='store_true');args=parser.parse_args()
    if args.diff_defaults:
        try:diff=diff_defaults(args.config)
        except (OSError,ValueError,TypeError,KeyError):
            payload={'error':'Configuration unavailable or invalid; check local permissions and settings.'}
            print(json.dumps(payload) if args.json else payload['error'])
            return 1
        if args.json:print(json.dumps(diff,indent=2))
        else:
            print('AEGIS / CONFIGURATION DIFF VS DEFAULTS')
            if diff['elevated']:
                print('Elevated settings: '+', '.join(diff['elevated']))
            if not diff['differences']:
                print('All configured settings match built-in defaults.')
            else:
                for row in diff['differences']:
                    base=json.dumps(row['default']) if row['in_defaults'] else '(unset)'
                    print(f"  {row['key']}: {base} -> {json.dumps(row['configured'])}")
            print(diff['scope'])
        return 0
    result=diagnose(args.config,args.model_config,args.database,config_only=args.config_only)
    if args.json:print(json.dumps(result))
    else:
        print('AEGIS / LOCAL DIAGNOSTICS')
        for check in result['checks']:print('['+check['status']+'] '+check['name']+' — '+check['detail'])
        print(result['scope'])
    return 0 if result['healthy'] else 1

if __name__=='__main__':raise SystemExit(main())
