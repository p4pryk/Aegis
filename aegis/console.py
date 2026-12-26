#!/usr/bin/env python3
"""Read-only terminal dashboard. Standard library; no impact on defense services."""
import argparse, collections, json, os, re, select, shutil, signal, sys, time, sqlite3

from presentation import case_display, event_display, action_display
from queue_view import lines as queue_lines, read as read_queue
from tui import (mark, GLYPHS, GRADIENT_STEPS, MARKERS, THEME_NAMES, Line, bar, cells, clip, color_depth, decoded, decorate, fit, hstack, number,
                 paint, panel, parts_of, pill, plain, rule, safe, seg, sparkline, stacked, stamp, wrap_parts, wrapped)

NAME = 'A E G I S'
STATES = {'review_required':'REVIEW REQUIRED', 'authorized':'AUTHORIZED', 'collecting':'COLLECTING', 'awaiting_analysis':'ANALYZING', 'recognized':'ASSESSED', 'defended':'DEFENDED', 'observing':'MONITORING', 'insufficient_evidence':'INSUFFICIENT EVIDENCE', 'analysis_error':'ANALYSIS ERROR', 'defense_error':'RESPONSE ERROR'}
STATES['review_closed'] = 'REVIEW CLOSED'
VIEWS = (('both','Overview'),('events','Events'),('cases','Cases'),('chain','Chain'),('sources','Sources'),('responses','Responses'),('review','Review'),('queue','Queue'),('insights','Insights'),('entities','Entities'))
TITLES = {'sources':'SOURCE HEALTH','responses':'RESPONSE HISTORY','review':'REVIEW REQUIRED','queue':'ANALYSIS QUEUE','chain':'INCIDENT CHAIN','events':'EVENTS','cases':'ASSESSMENT / RESPONSE','insights':'INSIGHTS','entities':'ENTITIES'}
SEVERITIES = (None,'warning','critical')
SORTS = ('recent','severity','evidence')
ENTITY_TYPES = (None,'address','account','path','service','application')
RANK = {'critical':0,'warning':1,'defended':2,'neutral':3,'healthy':3}
WORDMARK = ('▄▀█ █▀▀ █▀▀ █ █▀','█▀█ ██▄ █▄█ █ ▄█')
DOT = (' · ','border')
HOLD = 'a missing assessment always holds containment'

def item_at(frame,row):
    """Index of the selectable item drawn on a screen row, or None."""
    if getattr(frame,'origin',None) is None or row<frame.origin or row>=len(frame)-3:return None
    line=row-frame.origin+frame.offset
    return next((n for n,span in enumerate(frame.spans) if span and span[0]<=line<span[1]),None)

class Frame(list):
    """Rendered rows plus the scroll position that was actually applied."""
    offset = 0;extent = 0;items = 0;cursor = 0;picked = None;tabs = ();tab_row = -1

def painted(line,theme='aegis',depth='256',ascii_only=False):
    return paint(line,theme,depth,ascii_only)

def logo(width):
    if width<46:return [seg([(' ◆ ','accent-b'),('AEGIS','g0'),(' DEFENSE AGENT','muted')],width)]
    rows=[]
    for n,(mark,word) in enumerate(zip(('▟▙','▜▛'),WORDMARK)):
        parts=[(' ','neutral'),(mark,'accent-b'),('  ','neutral')]
        parts+=[(c,'g'+str(min(GRADIENT_STEPS-1,i*GRADIENT_STEPS//len(word)))) for i,c in enumerate(word)]
        parts+=[('   ','neutral'),('DEFENSE AGENT','strong') if n==0 else ('linux vm sentinel · read-only console','dim')]
        rows.append(seg(parts,width))
    return rows

def spread(left,right,width):
    """One row with ``left`` clipped as needed and ``right`` flush against the edge."""
    size=sum(cells(safe(t)) for t,_ in right)
    if size+2>width:return seg(left,width)
    return seg(parts_of(seg(left,width-size-1))+[(' ','neutral')]+right,width)

def facts(pairs):
    """[(label, value, style)] → dim labels, styled values, dotted separators."""
    parts=[]
    for label,value,style in pairs:
        if parts:parts.append(DOT)
        parts+=[(label+'\xa0','dim'),(str(value).replace(' ','\xa0'),style)]
    return parts

def source_heading(width,title="SOURCE HEALTH"):
    return [rule(width),seg([('▍','accent'),(title,'heading')],width),rule(width)]

def agent_state(data,now,paused=False,error=None):
    heartbeat=data.get('heartbeat',{});healthy=0<=now-heartbeat.get('time',0)<15
    if error:return 'DATA UNAVAILABLE','critical'
    if paused:return 'DISPLAY PAUSED','warning'
    return ('AGENT ONLINE','healthy') if healthy else ('CHECK AGENT','critical')

def tab_layout(width,mode):
    """Tab texts for the available width: padded, tight, then numbers only."""
    roomy=[(key,f' {n%10} {label} ') for n,(key,label) in enumerate(VIEWS,1)]
    if sum(len(t) for _,t in roomy)+len(roomy)<=width:return roomy,1
    if sum(len(t) for _,t in roomy)<=width:return roomy,0
    tight=[(key,text if key==mode else text[:-1]) for key,text in roomy]
    if sum(len(t) for _,t in tight)<=width:return tight,0
    return [(key,text if key==mode else f' {n%10} ') for n,(key,text) in enumerate(roomy,1)],0

def tab_spans(width,mode):
    labels,gap=tab_layout(width,mode);spans=[];position=0
    for key,text in labels:spans.append((position,position+len(text),key));position+=len(text)+gap
    return spans

def header(data,width,mode,now,paused=False,error=None,roomy=False):
    rows=logo(width);status,level=agent_state(data,now,paused,error)
    policy=str(data.get('heartbeat',{}).get('response_mode','unknown')).upper()
    right=[('● ',level+'-b'),(status,level+'-b'),('  ','neutral'),pill(policy,'accent' if policy=='ENFORCE' else 'neutral'),('  ','neutral'),(stamp(now),'strong'),(' ','neutral')]
    if len(rows)==2:
        rows[0]=spread(parts_of(rows[0]),right,width)
        rows[1]=spread(parts_of(rows[1]),[('audit · SSH · application · journald ','dim')],width)
    else:rows.append(seg([(' ','neutral')]+right,width))
    labels,gap=tab_layout(width,mode)
    parts=[];under=[];position=0
    for key,text in labels:
        parts.append((text,'tab-active' if key==mode else 'tab'));under.append(('━'*len(text),'accent') if key==mode else ('─'*len(text),'border'))
        if gap:parts.append((' ','neutral'));under.append(('─','border'))
        position+=len(text)+gap
    under.append(('─'*max(0,width-position),'border'))
    return rows+([Line(' '*width)] if roomy and len(rows)==2 else [])+[seg(parts,width),seg(under,width)]

def alerts(data,width,now,error=None):
    health=data.get('sensor_health',{});spool=health.get('audit_spool',{});storage=data.get('storage_health',{});rows=[]
    from monitoring import audit_stream_counts
    def add(label,text):rows.append(seg([(' ','neutral'),pill(label,'critical'),(' '+text,'critical')],width,'critical'))
    if error:add('DATA','Event store unavailable. Showing the last received state.')
    if storage.get('pressure'):add('STORAGE PRESSURE','Database or disk headroom is low; check storage health.')
    if spool.get('dropped',0) or audit_stream_counts(spool)[2] or spool.get('io_error_at') or spool.get('io_error_pending'):add('AUDIT LOSS','Audit records were rejected, interrupted or not written; [5] sources.')
    if data.get('correlation_overload'):add('ENROLLMENT','CASE ENROLLMENT REFUSED — historical coverage gap; [8] queue details')
    return rows

def health_check_details(data,now,error=None):
    """(exit code, one line, reasons): 0 ok, 1 attention, 2 state unavailable."""
    from monitoring import visible_sources,audit_stream_counts
    if error:return 2,'AEGIS UNAVAILABLE: event store could not be read',['event store could not be read']
    if agent_state(data,now)[1]!='healthy':return 2,'AEGIS UNAVAILABLE: agent heartbeat is missing or stale',['agent heartbeat is missing or stale']
    reasons=[];health=data.get('sensor_health',{});spool=health.get('audit_spool',{});audit=health.get('audit',{})
    review=len(data.get('review_cases',[]))
    if review:reasons.append(f'{review} item{"s" if review!=1 else ""} requiring review')
    receipts=sum(r.get('state') in ('prepared','forward_uncertain','undo_running','undo_uncertain') or (r.get('last_state')=='refused' and r.get('state')!='restored') for r in data.get('responses',[]))
    if receipts:reasons.append(f'{receipts} response receipt{"s" if receipts!=1 else ""} in an unconfirmed state')
    bad=[s['name']+' '+s['status'] for s in visible_sources(data,now) if s['status'] in ('DOWN','STALE','MISSING','GAP','LAGGING','UNKNOWN')]
    if bad:reasons.append('collectors: '+', '.join(bad))
    if data.get('model_health'):
        _,mstatus,_=model_state(data,now)
        if mstatus not in ('IDLE','ANALYZING','WAITING FOR MODEL'):reasons.append('model worker: '+str(mstatus))
    if worker_state(data,now)[1]!='healthy':reasons.append('response worker not reporting')
    if data.get('storage_health',{}).get('pressure'):reasons.append('storage pressure')
    try:audit_lost=int(audit.get('lost',0))>0
    except (TypeError,ValueError):audit_lost=False
    if audit_lost or spool.get('dropped',0) or audit_stream_counts(spool)[2] or spool.get('io_error_at') or spool.get('io_error_pending'):reasons.append('audit records lost or rejected')
    from monitoring import journal_gap_status
    journal_drops=sum(health[k]['dropped_events'] for k,ack in (('journal','journal_loss_ack_ssh'),('journal_context','journal_loss_ack_journal_context'))
                      if isinstance(health.get(k),dict) and type(health[k].get('dropped_events')) is int and health[k]['dropped_events']>0 and journal_gap_status(health[k],data.get(ack))[1])
    if journal_drops:reasons.append(f'{journal_drops} journal event{"s" if journal_drops!=1 else ""} dropped')
    if data.get('correlation_overload'):reasons.append('case enrollment refused')
    if reasons:
        clean=[safe(r) for r in reasons]
        return 1,'AEGIS ATTENTION: '+'; '.join(clean),clean
    return 0,f"AEGIS OK: agent online, {len(data.get('cases',[]))} cases loaded, no recorded item needs attention",[]

def health_check(data,now,error=None):
    """(exit code, one line): 0 nothing recorded needs attention, 1 attention, 2 state unavailable."""
    code,text,_=health_check_details(data,now,error)
    return code,text

def find_matches(data,query):
    """Structured matches across cases, entities, events and response receipts in the loaded snapshot."""
    from entities_view import extract
    query=str(query).strip()
    if not query:return {'cases':[],'entities':[],'events':[],'responses':[]},0
    found=narrowed(data,query)
    seen_ids={c.get('id') for c in data.get('cases',[]) if isinstance(c,dict)}
    extra_reviews=[c for c in data.get('review_cases',[]) if isinstance(c,dict) and c.get('id') not in seen_ids and matches(case_text(c),query)]
    cases=ordered_cases(found)+sorted(extra_reviews,key=lambda c:c.get('updated_at',0),reverse=True)
    entities=[e for e in extract(data) if query.lower() in e['value'].lower()]
    events=ordered_events(found)
    receipts=[r for r in data.get('responses',[]) if isinstance(r,dict) and query.lower() in ' '.join(str(r.get(k,'')) for k in ('action','target','state','id')).lower()]
    return {'cases':cases,'entities':entities,'events':events,'responses':receipts},len(cases)+len(entities)+len(events)+len(receipts)

def find_payload(data,query):
    """JSON-ready result for ``--find --json``."""
    matched,hits=find_matches(data,query)
    redact=lambda value:re.sub(r'\b[0-9a-f]{32,}\b','[identifier redacted]',safe(value),flags=re.I)
    return {
        'query':str(query).strip(),'hits':hits,
        'cases':[{'id':c.get('id'),'kind':c.get('kind'),'kind_label':case_display(c)['kind_label'],'label':case_display(c)['label'],'level':case_display(c)['level'],'status':c.get('status'),'updated_at':c.get('updated_at')} for c in matched['cases']],
        'entities':[{'type':e['type'],'value':redact(e['value']),'events':e['events'],'cases':e['cases'],'level':e['level'],'last':e['last']} for e in matched['entities']],
        'events':[{'id':e.get('id'),'time':e.get('time'),'source':safe(e.get('source','--')),'kind':safe(e.get('kind','unknown')),'subject':redact(e.get('subject','--')),'level':event_display(e)['level'],'message':event_display(e)['message']} for e in matched['events']],
        'responses':[{'id':r.get('id'),'action':safe(r.get('action','action')),'target':redact(r.get('target') or 'restricted target'),'state':safe(r.get('state','unknown')),'updated_at':r.get('updated_at',r.get('time'))} for r in matched['responses']],
        'scope':'Searched the loaded, bounded snapshot only. No match here is not evidence of absence on the host.',
    }

def find_lines(data,query,width):
    """(lines, hit count): everything in the loaded snapshot that mentions the text."""
    matched,hits=find_matches(data,query);lines=[]
    def section(title,rows,total):
        lines.extend(wrap_parts([('▍','accent'),(title,'heading'),(f' — {total}','dim')],width))
        lines.extend(rows if total else wrap_parts([('none','dim')],width,indent=2));lines.append(Line(' '*width))
    rows=[]
    for case in matched['cases']:
        view=case_display(case);rows+=wrap_parts([pill(view['label'],view['level']),('  '+view['kind_label'],'strong'),('  '+stamp(case.get('updated_at',0)),'dim'),('  '+str(case.get('id','')),'dim')],width,indent=4)
    section('CASES',rows,len(matched['cases']))
    rows=[]
    for entity in matched['entities'][:20]:
        rows+=wrap_parts([('\xa0\xa0'+entity['type'].ljust(12).replace(' ','\xa0'),'accent2'),(safe(entity['value']),'strong'),(f"  observed {entity['events']} · cases {entity['cases']} · worst {entity['level']}",'dim')],width,indent=14)
    section('ENTITIES',rows,len(matched['entities']))
    rows=[]
    for event in matched['events'][:10]:
        view=event_display(event);level=view['level']
        rows+=wrap_parts([('\xa0\xa0'+stamp(event.get('time'))+'\xa0','dim'),(safe(event.get('source','--'))+' ','accent2'),(safe(event.get('subject','--'))+' ','strong'),(view['message'],level if level!='neutral' else 'muted')],width,indent=11,level=level)
    if len(matched['events'])>10:rows+=wrap_parts([(f"{len(matched['events'])-10} more matching events not listed.",'dim')],width,indent=2)
    section('EVENTS',rows,len(matched['events']))
    rows=[]
    for receipt in matched['responses'][:20]:
        rows+=wrap_parts([('\xa0\xa0'+stamp(receipt.get('updated_at',receipt.get('time')))+'\xa0','dim'),(safe(receipt.get('action','action'))+' ','accent2'),(safe(receipt.get('target') or 'restricted target')+' ','strong'),('recorded state '+safe(receipt.get('state','unknown')),'muted')],width,indent=11)
    section('RESPONSE RECEIPTS',rows,len(matched['responses']))
    lines.extend(wrap_parts([('Searched the loaded, bounded snapshot only. No match here is not evidence of absence on the host.','dim')],width))
    return lines,hits

def change_record(row,now):
    """One compare_view change as a single log line and as a JSON-ready dict."""
    import datetime
    when=datetime.datetime.fromtimestamp(now,datetime.timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')
    record={'time':when,'change':row['tag'].lower().replace(' ','_'),'level':row['level'],'text':safe(row['text'])}
    if row.get('case'):record['case']=str(row['case'])
    return when+' '+row['tag'].ljust(10)+' ['+row['level']+'] '+record['text']+(' case='+record['case'] if row.get('case') else ''),record

def model_state(data,now):
    model=data.get('model_health',{});status=model.get('status','MODEL UNAVAILABLE') if 0<=now-model.get('time',0)<45 else 'MODEL UNAVAILABLE'
    return model,status,'healthy' if status in ('IDLE','ANALYZING') else 'warning'

def worker_state(data,now):
    worker=data.get('response_worker',{})
    return ('WORKER ONLINE','healthy') if worker.get('status')!='stopped' and 0<=now-worker.get('time',0)<40 else ('CHECK WORKER','critical')

def source_strip(data,width,now,hint=True):
    from monitoring import visible_sources
    parts=[('Sources ','dim')]
    for source in visible_sources(data,now):
        status=source['status'];level='critical' if status in ('DOWN','STALE','MISSING') else 'warning' if status in ('GAP','LAGGING','UNKNOWN') else 'healthy' if status in ('LIVE','QUIET') else 'dim'
        parts+=[('● ' if status!='DISABLED' else '○ ',level),(source['name'].split()[0]+' ','neutral'),(status,level),('   ','neutral')]
    return spread([(' ','neutral')]+parts,[('[5] details ','dim')] if hint else [],width)

def model_strip(data,width,now):
    model,status,level=model_state(data,now)
    return seg([('Model ','dim'),(status,level)]+[DOT]+facts([('Pending',model.get('pending','--'),'neutral'),('Oldest',f"{model.get('oldest_seconds',0):.0f}s",'neutral'),('Calls',f"{model.get('hourly_calls','--')}/{model.get('cap','--')}",'neutral'),('Reserve',model.get('reserve','--'),'neutral')]),width,level)

def tiles(data,width,now,history=None):
    """KPI row: totals, intake, model budget, response worker and storage."""
    count=min(6,width//19)
    if count<3:return []
    size=(width-(count-1))//count;inner=size-4
    health=data.get('sensor_health',{});storage=data.get('storage_health',{});cases=data.get('cases',[])
    total=sum(m.get('total',0) for m in data.get('metrics',[]))
    from insights_view import activity
    pending=sum(c.get('status') in ('collecting','awaiting_analysis') for c in cases)
    levels=collections.Counter(case_display(c)['level'] for c in cases)
    model,status,model_level=model_state(data,now);cap=model.get('cap') or 0;calls=model.get('hourly_calls') or 0
    worker,worker_level=worker_state(data,now)
    rate=health.get('records_per_second',0)
    series=list(history)[-inner:] if history and len(history)>2 else None
    built=[
        ('EVENTS',[seg([(number(total),'strong'),(' total','dim')],inner),seg([(sparkline(activity(data,now,inner)[0],inner),'accent')],inner)],None),
        ('CASES',[seg([(number(len(cases)),'strong'),(' · ','border'),(str(pending)+' pending','warning' if pending else 'dim')],inner),
                  seg(stacked([(levels['critical'],'critical'),(levels['warning'],'warning'),(levels['defended'],'defended'),(levels['neutral']+levels['healthy'],'muted')],inner),inner)],None),
        ('INTAKE',[seg([(f'{rate}','strong'),(' rec/s','dim')],inner),
                   seg([(sparkline(series,inner),'accent2')],inner) if series else seg([('core p95 ','dim'),(f"{health.get('loop_p95_ms',0):.1f}ms",'neutral')],inner)],None),
        ('MODEL',[seg([({'MODEL UNAVAILABLE':'UNAVAILABLE','RESPONSE BUDGET RESERVED':'BUDGET RESERVED','WAITING FOR MODEL':'WAITING'}.get(status,status),model_level)],inner,model_level),
                  seg(bar(calls/cap if cap else 0,max(3,inner-len(f" {model.get('hourly_calls','--')}/{model.get('cap','--')}")),'warning' if cap and calls>=cap-(model.get('reserve') or 0) else 'healthy')+[(f" {model.get('hourly_calls','--')}/{model.get('cap','--')}",'neutral')],inner)],None if model_level=='healthy' else 'warning'),
        ('RESPONSE',[seg([(worker,worker_level)],inner,worker_level),seg([(str(health.get('response_pending',0)),'neutral'),(' queued','dim')],inner)],None if worker_level=='healthy' else 'critical'),
        ('STORAGE',[seg([(f"{storage.get('database_used_bytes',0)/1048576:.1f}",'strong'),(' MiB','dim')],inner),seg([('pressure ','dim'),('YES','critical') if storage.get('pressure') else ('none','healthy')],inner)],'critical' if storage.get('pressure') else None),
    ]
    order=[0,1,2,3,4,5][:count] if count>=5 else [0,1,3,4][:count]
    blocks=[]
    for position,index in enumerate(order):
        title,rows,level=built[index]
        blocks.append(panel(title,rows,size if position<len(order)-1 else width-(size+1)*(len(order)-1),4,level=level,title_style='muted'))
    return hstack(blocks)

def telemetry(data,width,now,compact=False):
    """Loss counters, replay state and the latest case timings."""
    health=data.get('sensor_health',{});journal=health.get('journal');context=health.get('journal_context');spool=health.get('audit_spool',{})
    drops='--' if not isinstance(journal,dict) or not isinstance(context,dict) else str(journal.get('dropped_events',0)+context.get('dropped_events',0))
    sources=[source for source in (journal,context) if isinstance(source,dict)]
    gaps=sum(bool(source.get('cursor_gap_at')) for source in sources);pressure=sum(source.get('backpressure_count',0) for source in sources)
    replay=('GAP REPORTED — CHECK JOURNAL RETENTION','critical') if gaps else ('CHECKPOINTED','healthy') if len(sources)==2 else ('UNAVAILABLE','warning')
    lost=health.get('audit',{}).get('lost','--');bad=lambda value:'critical' if str(value) not in ('0','--') else 'neutral'
    width=max(1,width-1);rows=[]
    if compact:
        cases=data.get('cases',[]);model,status,level=model_state(data,now);worker,worker_level=worker_state(data,now)
        rows+=wrap_parts(facts([('Events',number(sum(m.get('total',0) for m in data.get('metrics',[]))),'strong'),('Cases',len(cases),'strong'),('Pending',sum(c.get('status') in ('collecting','awaiting_analysis') for c in cases),'neutral'),
            ('Intake',f"{health.get('records_per_second',0)} rec/s",'neutral'),('Model',f"{status} {model.get('hourly_calls','--')}/{model.get('cap','--')}",level),('Response',worker,worker_level),('DB',f"{data.get('storage_health',{}).get('database_used_bytes',0)/1048576:.1f} MiB",'neutral')]),width)[:2]
    rows+=wrap_parts(facts([('Audit lost',lost,bad(lost)),('Journal drops',drops,bad(drops)),('Rejected',spool.get('dropped','--'),bad(spool.get('dropped','--'))),('Backpressure',pressure,'neutral'),('Replay',)+replay,
        ('Audit queue',f"{spool.get('rows','--')} ({spool.get('oldest_seconds',0):.1f}s)",'neutral'),('Journal queue',f"{health.get('journal_queue_depth',0)} ({health.get('journal_oldest_seconds',0):.1f}s)",'neutral')]),width)[:2]
    timing=data.get('latest_timing') or {};parts=[('Last case ','dim')]
    for n,(key,label) in enumerate((('collection_ms','collect'),('model_queue_ms','model queue'),('model_ms','model'),('result_wait_ms','result wait'),('response_ms','response'))):
        if n:parts.append((' ▸ ','border'))
        parts+=[(label+' ','dim'),(str(round(timing[key]))+'ms' if timing.get(key) is not None else '--','neutral')]
    if not compact:rows+=wrap_parts(parts,width)[:2]
    return [seg([(' ','neutral')]+parts_of(row),width) for row in rows]

def matches(text,query):
    return not query or query.lower() in str(text).lower()

def case_text(case):
    """Searchable text of a case: its identity, summary, plus the entities and details its evidence names."""
    view=case_display(case)
    summary=re.sub(r'\b[0-9a-f]{32,}\b','[redacted]',str(view.get('summary','')),flags=re.I)
    words=[str(case.get(k,'')) for k in ('id','kind','subject','status')]+[view['label'],view['kind_label'],summary]
    evidence=decoded(case.get('evidence_json'),{}) or {}
    for event in evidence.get('events',[]) if isinstance(evidence,dict) else []:
        if not isinstance(event,dict):continue
        details=event.get('details') or {}
        if not isinstance(details,dict):continue
        words+=[str(event.get('subject','')),str(event.get('kind',''))]+[str(details[k]) for k in ('ip','user','actor','target_user','acct','path','application','command','unit','exe','grp','operation','mechanism','method','request_id') if details.get(k)]
    return ' '.join(words)

def ordered_cases(data,sort='recent',pins=()):
    cases=sorted(data.get('cases',[]),key=lambda c:c.get('updated_at',0),reverse=True)
    if sort=='severity':cases.sort(key=lambda c:RANK[case_display(c)['level']])
    if sort=='evidence':cases.sort(key=lambda c:-len((decoded(c.get('evidence_json'),{}) or {}).get('events',[])))
    if pins:cases.sort(key=lambda c:c.get('id') not in pins)
    return cases

CASE_STATUSES=('collecting','awaiting_analysis','recognized','defended','observing','review_required','analysis_error','defense_error','insufficient_evidence','authorized','superseded','review_closed')

def narrowed(data,query='',severity=None,status=None):
    """Display filter for the event and case panels; evidence and responses are untouched."""
    if not query and not severity and not status:return data
    allowed={'warning':('warning','critical'),'critical':('critical',)}.get(severity)
    events=[e for e in data.get('observations',[]) if (not allowed or event_display(e)['level'] in allowed) and matches(' '.join(str(e.get(k,'')) for k in ('source','kind','subject','description'))+' '+event_display(e)['message'],query)]
    cases=[c for c in data.get('cases',[]) if (not allowed or case_display(c)['level'] in allowed) and (not status or c.get('status')==status) and matches(case_text(c),query)]
    return dict(data,observations=events,cases=cases)

def case_lines(data,width,selected=None,sort='recent',pins=(),filtered=False):
    from entities_view import Rows
    lines=Rows();lines.spans={}
    for case in ordered_cases(data,sort,pins):
        start=len(lines)
        evidence=decoded(case.get('evidence_json'),{}) or {};actions=decoded(case.get('result_json'),[]) or []
        login=next((e for e in evidence.get('events',[]) if e.get('kind')=='ssh_session_open'),None)
        account=next((e.get('subject') for e in evidence.get('events',[]) if e.get('kind')=='account_created'),None)
        view=case_display(case);level=view['level']
        path=next((e.get('details',{}).get('path') for e in evidence.get('events',[]) if e.get('kind')=='persistence_change'),None)
        focus=account or path
        title=view['kind_label']+((': '+str(focus)) if focus else '')
        picked=selected is not None and case.get('id')==selected
        edge=[('█ ' if picked else '▌ ',level if level!='neutral' else 'accent' if picked else 'border')]
        def add(parts,tone='neutral'):lines.extend(wrap_parts(parts,width,level=tone,first=edge,rest=edge))
        add(([('▶ ','accent-b')] if picked else [])+([('★ ','warning-b')] if case.get('id') in pins else [])+[pill(view['label'],level),(' '+str(title),'strong')],level)
        lines.append(spread(edge+[(view['status_label'],level if level!='neutral' else 'muted')],[(stamp(case.get('updated_at')),'dim')],width))
        for signal in evidence.get('signals',[]):
            if isinstance(signal,dict) and signal.get('kind')=='possible_ssh_password_spray' and type(signal.get('distinct_accounts')) is int and 5<=signal['distinct_accounts']<=256:
                add([('▲ ','warning-b'),('Possible SSH password spraying: '+str(signal['distinct_accounts'])+' accounts in 120s; investigate.','warning')],'warning')
            if isinstance(signal,dict) and signal.get('kind')=='ssh_success_after_failures' and type(signal.get('failure_count')) is int and 5<=signal['failure_count']<=256:
                add([('▲ ','warning-b'),('SSH login after '+str(signal['failure_count'])+' failed attempts from the same IP within 300s; investigate.','warning')],'warning')
            if isinstance(signal,dict) and signal.get('kind')=='reported_ssh_success_after_failures' and type(signal.get('failure_count')) is int and 5<=signal['failure_count']<=256:
                add([('▲ ','warning-b'),('File reports SSH login after '+str(signal['failure_count'])+' failures for the same account and IP; verify the source.','warning')],'warning')
            if isinstance(signal,dict) and signal.get('kind')=='reported_app_success_after_failures' and type(signal.get('failure_count')) is int and 5<=signal['failure_count']<=32:
                add([('▲ ','warning-b'),('Application reports success after at least '+str(signal['failure_count'])+' failures for the same account and IP; verify the source.','warning')],'warning')
        if login:
            d=login.get('details',{});add([('SSH ','dim'),(str(d.get('user','--')),'neutral'),(' @ ','dim'),(str(d.get('ip','--')),'accent2'),(' / session ','dim'),(str(d.get('session','--')),'neutral')])
        add([('Case ','dim'),(str(case.get('id','--')),'muted'),(' · ','border'),('Evidence ','dim'),(str(len(evidence.get('events',[]))),'neutral'),(' · ','border'),('Links ','dim'),(str(len(evidence.get('edges',[]))),'neutral')])
        # The model may include an application session token in its narrative.
        summary=re.sub(r'\b[0-9a-f]{32}\b','[session redacted]',view['summary'],flags=re.I)
        add([(summary,'neutral')])
        if isinstance(actions,list):
            for action in actions:
                if not isinstance(action,dict):continue
                av=action_display(action)
                add([(GLYPHS[av['level']]+' ',av['level']+'-b'),(av['message'],av['level']),(' ','neutral'),pill(av['label'],av['level'])],av['level'])
        lines.spans[case.get('id')]=(start,len(lines));lines.append(Line(' '*width))
    return lines or wrapped('No cases match the active filter (Esc clears).' if filtered else 'Waiting for the first incident.',width)

EVENT_ROW=re.compile(r'^#(\d+) (\S+) \[([^\]]+)\] (\w+): (.*)$')
LINK_ROW=re.compile(r'^#(\d+) -> #(\d+) \[([A-Z ]+)\] (.*)$')
SECTIONS=('RECORDED FACTS','EVIDENCE LINKS','DECISION / RESPONSE GATE','LOCAL ASSESSMENT','MODEL ASSESSMENT')

def find_case(data,case_id=None):
    cases=sorted(data.get('cases',[]),key=lambda c:c.get('updated_at',0),reverse=True)
    if not case_id:return next(iter(cases),None)
    found=next((c for c in cases if c.get('id')==case_id),None)
    if found is not None:return found
    return next((c for c in data.get('review_cases',[]) if isinstance(c,dict) and c.get('id')==case_id),None)

def chain_parts(data,case):
    """(part_number, loaded_parent_id, loaded_next_id) for multi-part continuation chains."""
    if not isinstance(case,dict):return None,None,None
    evidence=decoded(case.get('evidence_json'),{}) or {}
    cont=evidence.get('continuation') if isinstance(evidence,dict) else None
    part=cont.get('part') if isinstance(cont,dict) else None
    parent_id=cont.get('parent_id') if isinstance(cont,dict) else None
    parent=parent_id if parent_id and find_case(data,parent_id) else None
    pool=[];seen=set()
    for group in (data.get('cases',[]),data.get('review_cases',[])):
        for item in group:
            if isinstance(item,dict) and item.get('id') and item.get('id') not in seen:
                seen.add(item['id']);pool.append(item)
    children=[]
    for item in pool:
        ev=decoded(item.get('evidence_json'),{}) or {}
        ic=ev.get('continuation') if isinstance(ev,dict) else None
        if isinstance(ic,dict) and ic.get('parent_id')==case.get('id'):
            children.append((ic.get('part') or 0,item.get('updated_at',0),item['id']))
    children.sort()
    return part,parent,children[0][2] if children else None

def chain_lines(data,width,case_id=None):
    from incident_view import timeline
    case=find_case(data,case_id)
    if not case:return wrapped('Selected case is not available. Use n/p to choose another case.',width)
    lines=[];rail=[('│ ','border')];in_facts=False
    for text,level in timeline(case):
        text=re.sub(r'\b[0-9a-f]{32}\b','[identifier redacted]',safe(text),flags=re.I)
        event=EVENT_ROW.match(text);link=LINK_ROW.match(text)
        section=next((s for s in SECTIONS if text.startswith(s)),None)
        if text.startswith('CASE '):
            view=case_display(case)
            lines+=wrap_parts([('CASE ','dim'),(text[5:],'strong'),('  ','neutral'),pill(view['label'],view['level'])],width)
        elif section:
            in_facts=section=='RECORDED FACTS'
            if lines:lines.append(Line(' '*width))
            lines+=wrap_parts([('▍','accent'),(section,'heading'),(text[len(section):],'dim')],width)
        elif event:
            tone=event_display({'kind':event[4]})['level']
            lines+=wrap_parts([('● ',tone+'-b' if tone!='neutral' else 'accent'),('#'+event[1],'accent-b'),(' '+event[2],'dim'),(' ['+event[3]+']','accent2'),(' '+event[4],tone+'-b' if tone!='neutral' else 'strong'),(' '+event[5],'neutral')],width,rest=rail+[('  ','neutral')])
        elif link:
            strength='healthy' if link[3]=='VERIFIED LINK' else 'warning' if link[3]=='CONTEXT ONLY' else 'neutral'
            lines+=wrap_parts([('#'+link[1],'accent-b'),(' ──▶ ','border'),('#'+link[2],'accent-b'),('  ','neutral'),pill(link[3],strength),(' '+link[4],'muted' if level=='neutral' else level)],width,indent=4,level=level)
        elif text.startswith('  ') and in_facts:
            from tui import highlight
            lines+=wrap_parts(highlight(text.strip(),level),width,level=level,first=rail+[('  ','neutral')],rest=rail+[('  ','neutral')])
        else:
            from tui import highlight
            lines+=wrap_parts(highlight(text,level),width,level=level)
    from entities_view import related
    linked=related(data,case)
    if linked:
        lines+=[Line(' '*width)]+wrap_parts([('▍','accent'),('RELATED CASES','heading'),(' — share a recorded entity; context only, not an evidence link','dim')],width)
        for other,shared in linked[:8]:
            view=case_display(other);names=[(kind+' '+value).replace(' ','\xa0') for kind,value in shared[:4]]
            lines+=wrap_parts([pill(view['label'],view['level']),('  '+view['kind_label'],'strong'),('  '+stamp(other.get('updated_at',0)),'dim'),('  shares ','dim'),(', '.join(names)+(f' +{len(shared)-4}' if len(shared)>4 else ''),'accent2'),('  '+str(other.get('id','')),'dim')],width,indent=4)
        if len(linked)>8:lines+=wrap_parts([(f'{len(linked)-8} more related cases not listed.','dim')],width,indent=4)
    return lines

def ordered_events(data):
    return sorted(data.get('observations',[]),key=lambda e:e.get('time',0),reverse=True)

def event_naming_cases(data,event):
    subject=str((event or {}).get('subject','')).strip()
    if not subject or subject=='--':return []
    return [c for c in ordered_cases(data) if subject.lower() in case_text(c).lower()]

def event_detail(data,event,width):
    """Every recorded field of one observation, plus the loaded cases that name its subject."""
    import datetime
    view=event_display(event);level=view['level'];lines=[]
    lines+=wrap_parts([pill(view['label'],level),('  '+view['message'],level if level!='neutral' else 'strong')],width,level=level)
    lines.append(Line(' '*width))
    try:when=datetime.datetime.fromtimestamp(float(event.get('time')),datetime.timezone.utc).isoformat(timespec='milliseconds')
    except (TypeError,ValueError,OverflowError,OSError):when='--'
    shown=[('time (UTC)',when)]+[(key,event[key]) for key in ('source','kind','subject','description','id') if event.get(key) not in (None,'')]
    shown+=[(key,value) for key,value in sorted(event.items()) if key not in ('time','source','kind','subject','description','id') and isinstance(value,(str,int,float)) and value!='']
    for key,value in shown:
        text=re.sub(r'\b[0-9a-f]{32,}\b','[identifier redacted]',safe(value),flags=re.I)
        lines+=wrap_parts([(str(key).ljust(13).replace(' ','\xa0'),'dim'),(text,'accent2' if key in ('source','kind') else 'strong' if key=='subject' else 'neutral')],width,indent=13)
    naming=event_naming_cases(data,event)
    lines+=[Line(' '*width)]+wrap_parts([('▍','accent'),('CASES NAMING THIS SUBJECT','heading'),(' — context only; the event may not be part of their evidence','dim')],width)
    for case in naming[:8]:
        shown_case=case_display(case)
        lines+=wrap_parts([pill(shown_case['label'],shown_case['level']),('  '+shown_case['kind_label'],'strong'),('  '+stamp(case.get('updated_at',0)),'dim'),('  '+str(case.get('id','')),'dim')],width,indent=4)
    if not naming:lines+=wrap_parts([('No loaded case names this subject.','dim')],width)
    lines+=[Line(' '*width)]+wrap_parts([('One recorded observation from the bounded event stream. It is not a verdict and never authorizes a response.','dim')],width)
    return lines

def event_lines(data,width,cursor=None,filtered=False):
    from entities_view import Rows
    lines=Rows();events=ordered_events(data)
    if width>=96 and events:
        # One scannable row per event when the terminal is wide enough.
        source_width=22;subject_width=max(16,(width-source_width-14)*2//5)
        lines.append(seg([('  TIME      '+'SOURCE'.ljust(source_width+1)+'SUBJECT'.ljust(subject_width+1)+'OBSERVATION','dim')],width))
        for index,event in enumerate(events):
            view=event_display(event);level=view['level'];lines.spans.append((len(lines),len(lines)+1))
            lines.append(seg([('▶ ','accent-b') if index==cursor else (GLYPHS[level]+' ',level+'-b' if level!='neutral' else 'dim'),(stamp(event.get('time'))+'  ','strong' if index==cursor else 'dim'),(fit(event.get('source','--'),source_width)+' ','accent2'),
                              (fit(event.get('subject','--'),subject_width)+' ','strong' if level!='neutral' else 'neutral'),(view['message'],level if level!='neutral' else 'muted')],width,level))
        return lines
    for index,event in enumerate(events):
        view=event_display(event);level=view['level'];start=len(lines);lines.spans.append(None)
        lines.extend(wrap_parts([('▶ ','accent-b') if index==cursor else (GLYPHS[level]+' ',level+'-b' if level!='neutral' else 'dim'),(stamp(event.get('time')),'strong' if index==cursor else 'dim'),(' '+str(event.get('source','--')),'accent2'),(' ›','dim'),(' '+str(event.get('subject','--')),'strong' if level!='neutral' else 'neutral')],width,indent=2,level=level))
        lines.extend(wrap_parts([(view['message'],level if level!='neutral' else 'muted')],width,indent=2,level=level,first=[('  ','neutral')]));lines.spans[-1]=(start,len(lines));lines.append(Line(' '*width))
    return lines or wrapped('No events match the active filter (Esc clears).' if filtered else 'Waiting for events.',width)

def source_lines(data,width,now):
    from monitoring import visible_sources
    from coverage_check import lines as coverage_lines
    health=data.get('sensor_health',{});lines=[seg([('▍','accent'),('COLLECTORS','heading'),(' / liveness and loss per source','dim')],width)]
    table=width>=96;indent=68
    if table:lines.append(seg([('  '+'SOURCE'.ljust(19)+'STATUS'.ljust(11)+'LAST INTAKE'.ljust(13)+'PENDING'.ljust(15)+'DELAY'.ljust(8)+'STATE','dim')],width))
    for source in visible_sources(data,now):
        status=source['status'];level='critical' if status in ('DOWN','STALE','MISSING') else 'warning' if status in ('GAP','LAGGING','UNKNOWN') else 'healthy' if status in ('LIVE','QUIET') else 'neutral'
        tone=level if level!='neutral' else 'dim';cell=lambda value,size:fit(value,size).replace(' ','\xa0')
        last=source.get('last_record_at');age=f"{max(0,now-last):.0f}s ago" if last else 'not seen in this collector session'
        pending=str(source.get('pending',0))+' '+source.get('unit','records');delay=f"{source.get('lag_seconds',0):.1f}s"
        reason=[(source.get('reason',''),level if level in ('warning','critical') else 'muted')]
        notes=[]
        if source.get('name')=='Kernel audit' and source.get('audit_parse_errors'):
            notes.append(f"Historical parse gaps: {source['audit_parse_errors']} | Reviewed: {source.get('audit_parse_reviewed',0)}. Lost records are not recovered.")
        if source.get('name')=='Kernel audit' and source.get('audit_stream_gaps'):
            notes.append(f"Historical stream gaps: {source['audit_stream_gaps']} | Reviewed: {source.get('audit_stream_reviewed',0)} | Inbox: {source.get('audit_stream_identity','unknown')}. Lost records are not recovered.")
        if table:
            label=pill(status,level);pad='\xa0'*max(1,11-len(label[0]))
            lines.extend(wrap_parts([('● ' if status!='DISABLED' else '○ ',tone),(cell(source['name'],18),'strong'),(' ','neutral'),label,(pad,'neutral'),(cell(age if last else 'not seen yet',12),'neutral'),(' ','neutral'),(cell(pending,14),'neutral'),(' ','neutral'),(cell(delay,7),'neutral'),(' ','neutral')]+reason,width,level=level,rest=[(' '*indent,'neutral')]))
        else:
            lines.extend(wrap_parts([('● ' if status!='DISABLED' else '○ ',tone),(cell(source['name'],18),'strong'),(' ','neutral'),pill(status,level)],width,indent=2,level=level))
            lines.extend(wrap_parts(facts([('Last intake:',age,'neutral'),('Pending:',pending,'neutral'),('Delay:',delay,'neutral')]),width,indent=2,first=[('  ','neutral')]))
            lines.extend(wrap_parts(reason,width,indent=2,level=level,first=[('  ','neutral')]))
        for note in notes:lines.extend(wrap_parts([(note,'warning')],width,indent=2,level='warning',first=[('  ','neutral')]))
        if not table:lines.append(Line(' '*width))
    plain_rows=['-'*width]+coverage_lines(health.get('coverage_check',{}),width,now,0<=now-health.get('time',0)<15)
    coverage=data.get('sensor_health',{}).get('system_log_coverage',{})
    if coverage:
        plain_rows.append('-'*width)
        plain_rows.extend(wrapped('SYSTEM LOG COVERAGE / '+('ENABLED' if coverage.get('enabled') else 'DISABLED')+' / '+str(coverage.get('mode','unknown')).upper(),width))
        counters=coverage.get('journal_counts',{})
        if coverage.get('mode')=='journal':plain_rows.extend(wrapped(f"Service journal: read {counters.get('read',0)} / parsed {counters.get('parsed',0)} / unrecognized {counters.get('unrecognized',0)}",width))
        for category in coverage.get('categories',[]):plain_rows.extend(wrapped('  Parser: '+category,width))
        for category,path in coverage.get('paths',{}).items():plain_rows.extend(wrapped('  '+str(category)+': '+str(path)+(' / fallback candidate; not being read' if coverage.get('mode')=='journal' else ''),width))
        plain_rows.extend(wrapped(coverage.get('limitations',''),width,'warning'))
        for source in data.get('sensor_health',{}).get('sources',[]):
            if 'read' in source:plain_rows.extend(wrapped(f"{source.get('name','--')}: read {source['read']} / parsed {source.get('parsed','--')} / unrecognized {source.get('unrecognized','--')} / copies skipped {source.get('duplicates','--')} / stale {source.get('stale','--')} / invalid {source.get('invalid','--')}",width))
    applications=data.get('sensor_health',{}).get('application_coverage',[])
    if applications:
        plain_rows.append('-'*width)
        plain_rows.extend(wrapped('APPLICATION SOURCES / PRODUCER-REPORTED EVIDENCE',width))
        for source in applications:
            plain_rows.extend(wrapped(source['application']+' / '+source['name']+' / '+source['format']+' / '+source['path'],width))
        plain_rows.extend(wrapped('Shared identifiers provide context, not proof of compromise. Generic application sources cannot authorize containment.',width,'warning'))
    plain_rows.append('-'*width)
    for note in ('Checked every 5s / kernel audit probe every 30s','QUIET means the collector is alive, not that the source is disconnected.',
                 'Scope: selected journal streams, kernel audit and configured application logs. Liveness does not prove that every application emits logs. Historical gaps remain warnings after recovery.'):
        plain_rows.extend(Line(str(row),'neutral',[(str(row),'dim')]) for row in wrapped(note,width))
    return lines+decorate(plain_rows,width)

def help_lines(width):
    rows=[seg([('▍','accent'),('KEYS','heading')],width)]
    for keys,text in (('1 – 9, 0','switch view: overview, events, cases, chain, sources, responses, review, queue, insights, entities'),('Tab / Shift-Tab','next / previous view'),
                      ('j k  ↑ ↓','scroll three rows'),('PgUp PgDn  g G','scroll a page / jump to top or bottom'),('n p','next / previous case in chain · next / previous lane in timeline'),('R','chain: cycle through related cases sharing a recorded entity'),
                      ('[ ]','chain: jump to the previous or next loaded continuation part'),
                      ('↑ ↓  Enter','in events, cases, entities, responses, review, queue, changes and timeline: move the selection; Enter inspects the event, opens the chain, filters cases or jumps to the changed view'),
                      ('f  o','in event detail: filter cases by the event subject / open the latest loaded case naming it'),
                      ('Backspace','return to the previous view and selection after drilling down with Enter, R, [, ], f or o'),('x  y','cases: pin the selected case to the top (this session only) / ask the terminal to copy the selected id, entity or subject'),('T','timeline: the evidence of every loaded case on one time axis'),('s','cases: cycle sort (recent, severity, evidence) · entities: cycle type'),('b  m','toggle the terminal bell for new findings / mouse: wheel scrolls, a click switches tab or selects a row, a second click opens it'),('c  C','show what changed since the console opened / take a new baseline now'),('r','rotate through the views automatically (wall display); any view key keeps rotating'),
                      ('/','filter events, cases, entities, responses, review and queue by text; Enter applies, Esc clears'),('f','cycle severity filter (events, cases, entities): all → suspicious and above → errors only'),
                      ('S','cycle case status filter (all → defended → review_required → ...); Esc clears'),
                      ('t','cycle color theme: '+', '.join(THEME_NAMES)),('space','pause the display (collection and response continue)'),('?','toggle this help'),('q','quit the console; services keep running')):
        rows+=wrap_parts([(' '+keys+' ','key'),('  '+text,'neutral')],width,indent=19)
    rows+=[Line(' '*width),seg([('▍','accent'),('LEGEND','heading')],width)]
    for level,text in (('neutral','recorded observation, no finding'),('warning','suspicious activity or uncertainty — review'),('critical','error, failed assessment or item needing an administrator'),('defended','recorded and verified defense or rollback outcome'),('healthy','collector or worker reporting normally')):
        rows+=wrap_parts([(GLYPHS[level]+' ',level if level!='neutral' else 'dim'),pill(level.upper() if level!='neutral' else 'INFO',level),('  '+text,'neutral')],width,indent=4)
    rows+=[Line(' '*width)]+wrap_parts([('This console is read-only. It never changes evidence, policy or host state; rollback remains a separate root-only command.','dim')],width)
    return rows

# Footer hints: the keys that act on the current view first, then general ones that are dropped when the row is too narrow.
VIEW_KEYS={'events':(('↑↓','select'),('↵','fields'),('y','copy')),'cases':(('↑↓','select'),('↵','chain'),('x','pin'),('y','copy'),('s','sort')),
           'entities':(('↑↓','select'),('↵','filter cases'),('s','type'),('y','copy')),'chain':(('n/p','case'),('j/k','scroll'),('y','copy')),
           'responses':(('↑↓','select'),('↵','chain'),('d','detail'),('y','copy')),'review':(('↑↓','select'),('↵','chain'),('y','copy')),
           'queue':(('↑↓','select'),('↵','chain'),('y','copy')),'changes':(('↑↓','select'),('↵','open'),('y','copy'),('C','baseline'),('Esc','close')),
           'timeline':(('n/p','lane'),('↵','chain'),('y','copy'),('j/k','scroll'),('Esc','close')),
           'event':(('j/k','scroll'),('f','filter cases'),('o','open case'),('y','copy'),('Esc','close')),
           'receipt':(('j/k','scroll'),('o','open case'),('y','copy cmd'),('Esc','close')),
           'overlay':(('j/k','scroll'),('Esc','close'))}
EXTRA_KEYS=(('/','filter'),('c','changes'),('T','timeline'),('f','severity'),('t','theme'),('⇥','next'))
KEYS=(('0-9','views'),)+tuple(k for group in VIEW_KEYS.values() for k in group)+EXTRA_KEYS+(('?','help'),('q','quit'))

def footer_keys(width,mode='both',note='',can_back=False,has_related=False,has_parts=False):
    view_keys=list(VIEW_KEYS.get(mode,(('j/k','scroll'),)))
    if mode=='chain' and has_parts:view_keys.insert(1,('[/]','part'))
    if mode=='chain' and has_related:view_keys.insert(1,('R','related'))
    fixed=[('0-9','views')]+([('Bksp','back')] if can_back and mode not in ('overlay','changes','timeline','event','receipt') else [])+view_keys
    tail=[('?','help'),('q','quit')];extras=list(EXTRA_KEYS)
    size=lambda items:sum(cells(key)+cells(label)+5 for key,label in items)
    room=width-(cells(note)+2 if note else 0)
    while extras and size(fixed+extras+tail)>room:extras.pop()
    while len(fixed)>1 and size(fixed+tail)>room:fixed.pop()
    if size(fixed+tail)>room:fixed=[]
    return fixed+extras+tail

def footer(width,prompt=None,note='',mode='both',can_back=False,has_related=False,has_parts=False):
    if prompt is not None:return [rule(width),seg([(' / ','key'),(' '+prompt,'strong'),('▏','accent'),('   Enter apply · Esc clear','dim')],width)]
    parts=[]
    for key,label in footer_keys(width,mode,note,can_back,has_related,has_parts):parts+=[(' '+key+' ','key'),(' '+label+'  ','keytext')]
    return [rule(width),spread(parts,[(note+' ','dim')] if note else [],width)]

def render(data,width=104,height=32,mode='both',paused=False,error=None,now=None,case_id=None,offset=0,query='',severity=None,history=None,overlay=False,prompt=None,theme='',cursor=None,sort='recent',entity_type=None,note='',baseline=None,pins=(),detail=None,can_back=False,status=None):
    width=max(1,width);height=max(1,height);now=time.time() if now is None else now
    if width<32 or height<12:
        compact=[fit('◆ AEGIS / DEFENSE AGENT',width),fit('Enlarge the terminal window.',width)]
        return Frame((compact+[' '*width]*height)[:max(0,height-1)]+[fit('[q] quit',width)])
    lines=header(data,width,mode,now,paused,error,roomy=height>=30)+alerts(data,width,now,error)
    shown=narrowed(data,query,severity,status=status) if mode in ('both','events','cases') else data
    active_filter=bool(query or severity or status)
    filters=([('filter ','dim'),(query,'accent'),('  ','neutral')] if query else [])+([('severity ','dim'),('≥ '+severity,severity),('  ','neutral')] if severity else [])+([('status ','dim'),(status,'accent'),('  ','neutral')] if status else [])
    applied=0;extent=0;items=0;picked=None;origin=None;spans=[];has_related=False;has_parts=False;tab_row=len(lines)-2-len(alerts(data,width,now,error))
    def pane(title,body,context=(),focus=None):
        nonlocal applied,extent,origin
        lines.extend(context)
        rows=max(0,height-len(lines)-2);visible=max(0,rows-2)
        if rows<3:lines.extend(clip(row,width) for row in body[:rows]);return
        extent=max(0,len(body)-visible);applied=min(max(0,offset),extent)
        if focus:
            # Keep the selected item inside the window with the smallest possible move.
            if focus[1]>applied+visible:applied=min(extent,focus[1]-visible)
            if focus[0]<applied:applied=max(0,focus[0])
        hint=f'{applied+1}–{min(len(body),applied+visible)} of {len(body)}' if extent else ''
        origin=len(lines)+1
        lines.extend(panel(title,body[applied:applied+visible],width,rows,hint=hint,scroll=(applied,len(body))))
    inner=max(1,width-4)
    if overlay=='changes':
        from compare_view import lines as change_lines,taken
        since=taken(baseline or {})
        raw=change_lines(baseline,data,inner,now);items=len(raw.items)
        position=min(max(0,cursor),items-1) if cursor is not None and items else None
        body=change_lines(baseline,data,inner,now,position) if position is not None else raw
        picked=body.items[position] if position is not None else None
        pane('CHANGES · since '+(stamp(since) if since else 'no earlier snapshot'),body,
             [seg([(' Recorded differences','dim'),('   ↑↓ select · Enter opens · c closes · C new baseline' if position is not None else '   c closes · C takes a new baseline','dim')],width)],
             focus=body.spans[position] if position is not None else None)
        spans=list(body.spans)
    elif overlay=='timeline':
        from timeline_view import lines as timeline_lines
        raw=timeline_lines(data,inner,now);items=len(raw.items)
        position=min(max(0,cursor),items-1) if cursor is not None and items else None
        body=timeline_lines(data,inner,now,position) if position is not None else raw
        picked=body.items[position] if position is not None else None
        pane('TIMELINE · evidence of every loaded case on one axis',body,
             [seg([(' Recorded evidence times across the loaded cases','dim'),('   n/p lane · Enter opens chain · j/k scroll · T closes' if position is not None else '   T closes','dim')],width)])
        spans=list(body.spans)
    elif overlay=='event':
        naming=event_naming_cases(data,detail or {})
        hint='   f filter cases · o open case · y copy · Esc closes' if naming else '   f filter cases · y copy · Esc closes'
        pane('EVENT · recorded observation',event_detail(data,detail or {},inner),[seg([(' One observation from the event stream','dim'),(hint,'dim')],width)])
    elif overlay=='receipt':
        from response_view import receipt_detail
        pane('RECEIPT · recorded containment outcome',receipt_detail(data,detail or {},inner),
             [seg([(' Public receipt projection (read-only)','dim'),('   o open case · y copy rollback cmd · Esc closes','dim')],width)])
    elif overlay:pane('HELP',help_lines(inner))
    elif mode=='both':
        top=tiles(data,width,now,history) if height>=28 and width>=76 else []
        lines.extend(top);lines.extend(telemetry(data,width,now,compact=not top));lines.append(source_strip(data,width,now))
        if filters:
            counts=facts([('Events',f"{len(shown.get('observations',[]))}/{len(data.get('observations',[]))}",'strong'),('Cases',f"{len(shown.get('cases',[]))}/{len(data.get('cases',[]))}",'strong')])
            lines.append(spread([(' ','neutral')]+filters,counts+[(' ','neutral')],width))
        body_rows=max(0,height-len(lines)-2)
        if width>=100 and body_rows>=3:
            left=max(34,(width-1)*42//100);right=width-1-left
            lines.extend(hstack([panel('EVENTS · latest first',event_lines(shown,left-4,filtered=active_filter),left,body_rows),panel('ASSESSMENT / RESPONSE',case_lines(shown,right-4,filtered=active_filter),right,body_rows,hint=HOLD)]))
        elif body_rows>=6:
            case_rows=body_rows//2;event_rows=body_rows-case_rows
            lines.extend(panel('ASSESSMENT / RESPONSE',case_lines(shown,inner,filtered=active_filter),width,case_rows,hint=HOLD));lines.extend(panel('EVENTS · latest first',event_lines(shown,inner,filtered=active_filter),width,event_rows))
        else:lines.extend(clip(row,width) for row in case_lines(shown,width,filtered=active_filter)[:body_rows])
    elif mode=='insights':
        from insights_view import lines as insight_lines
        top=tiles(data,width,now,history) if height>=34 and width>=76 else []
        lines.extend(top);body=insight_lines(data,width,now)
        rows=max(0,height-len(lines)-2)
        if len(body)>rows and rows>=2:
            rows-=1;extent=max(0,len(body)-rows);applied=min(max(0,offset),extent)
            lines.append(spread([(' ','neutral')]+facts([('Rows',f'{applied+1}–{min(len(body),applied+rows)} of {len(body)}','strong')]),[('j/k scroll · PgUp/PgDn ','dim')],width))
        else:extent=max(0,len(body)-rows);applied=min(max(0,offset),extent)
        lines.extend(clip(row,width) for row in body[applied:applied+rows])
    elif mode=='events':
        listed=ordered_events(shown);items=len(listed)
        position=min(max(0,cursor),items-1) if cursor is not None and items else None
        picked=listed[position] if position is not None else None
        body=event_lines(shown,inner,position,filtered=active_filter)
        pane('EVENTS · latest first',body,[seg([(' ','neutral')]+facts([('Loaded',len(data.get('observations',[])),'neutral'),('Shown',len(shown.get('observations',[])),'strong')])+[('   ','neutral')]+filters+([('↑↓ select · Enter shows the recorded fields','dim')] if position is not None else []),width)],
             focus=getattr(body,'spans',[None])[position] if position is not None and getattr(body,'spans',None) else None)
        spans=list(getattr(body,'spans',[]))
    elif mode=='cases':
        ids=[c.get('id') for c in ordered_cases(shown,sort,pins)];items=len(ids)
        position=min(max(0,cursor),items-1) if cursor is not None and items else None
        picked=ids[position] if position is not None else None
        body=case_lines(shown,inner,picked,sort,pins,filtered=active_filter)
        pane('ASSESSMENT / RESPONSE',body,[seg([(' ','neutral')]+facts([('Loaded',len(data.get('cases',[])),'neutral'),('Shown',len(shown.get('cases',[])),'strong'),('Sort',sort,'accent')]+([('Pinned',sum(i in pins for i in ids),'warning')] if pins else []))+[('   ','neutral')]+filters+([('↑↓ select · Enter opens the chain · x pins','dim')] if items else []),width)],
             focus=getattr(body,'spans',{}).get(picked))
        spans=[getattr(body,'spans',{}).get(i) for i in ids]
    elif mode=='entities':
        from entities_view import lines as entity_lines
        body=entity_lines(data,inner,now,None,entity_type,query=query,severity=severity);items=len(body.entities)
        position=min(max(0,cursor),items-1) if cursor is not None and items else None
        if position is not None:body=entity_lines(data,inner,now,position,entity_type,query=query,severity=severity);picked=body.entities[position]['value']
        row=body.spans[position] if position is not None else None
        stats=[('Shown',f'{items}/{body.total}','strong')] if (active_filter or entity_type) else [('Entities',items,'strong')]
        pane('ENTITIES · addresses, accounts, paths and services that recur',body,[seg([(' ','neutral')]+facts(stats+[('Type',entity_type or 'all','accent')])+[('   ','neutral')]+filters+[('↑↓ select · Enter filters cases · s type','dim')],width)],
             focus=(row,row+1) if row is not None else None)
        spans=[(r,r+1) for r in body.spans]
    elif mode=='chain':
        from entities_view import related
        ordered=sorted(data.get('cases',[]),key=lambda c:c.get('updated_at',0),reverse=True);ids=[c['id'] for c in ordered]
        current=case_id if case_id else (ids[0] if ids else None)
        current_case=find_case(data,current)
        picked=current if current_case else None
        linked=related(data,current_case) if current_case else []
        has_related=bool(linked)
        part_num,parent_part,next_part=chain_parts(data,current_case)
        has_parts=bool(parent_part or next_part)
        position=f'{ids.index(current)+1} of {len(ids)}' if current in ids else ('review' if picked else '-- of '+str(len(ids)))
        info=[('Case',position,'strong'),('Selected',current or 'none','muted')]+([('Part',part_num,'accent')] if part_num else [])+([('Related',len(linked),'accent')] if linked else [])
        actions=['n/p case']+(['R related'] if linked else [])+(['[ prev part'] if parent_part else [])+(['] next part'] if next_part else [])+['recorded evidence, read-only']
        pane('INCIDENT CHAIN',chain_lines(data,inner,case_id),[seg([(' ','neutral')]+facts(info)+[('   '+' · '.join(actions),'dim')],width)])
    elif mode=='sources':pane('SOURCE HEALTH',source_lines(data,inner,now),[source_strip(data,width,now,False)])
    elif mode=='queue':
        raw=queue_lines(data,inner,now,query=query);items=len(raw.items)
        position=min(max(0,cursor),items-1) if cursor is not None and items else None
        body=queue_lines(data,inner,now,position,query=query) if position is not None else raw
        picked=body.items[position] if position is not None else None
        context=[seg([(' ','neutral')]+parts_of(model_strip(data,width-1,now)),width)]
        if query:context.append(seg([(' ','neutral')]+facts([('Shown',f'{items}/{body.total}','strong')])+([('   ','neutral'),('filter ','dim'),(query,'accent')]),width))
        pane('ANALYSIS QUEUE',decorate(body,inner),context,
             focus=body.spans[position] if position is not None else None)
        spans=list(body.spans)
    else:
        from response_view import history_lines
        rows=data.get('responses',[])
        attention=sum(r.get('state') in ('prepared','forward_uncertain','undo_running','undo_uncertain') or (r.get('last_state')=='refused' and r.get('state')!='restored') for r in rows)+len(data.get('review_cases',[]))
        status=data.get('response_history_status','UNAVAILABLE')
        raw=history_lines(data,inner,mode=='review',query=query);items=len(raw.items)
        position=min(max(0,cursor),items-1) if cursor is not None and items else None
        body=history_lines(data,inner,mode=='review',position,query=query) if position is not None else raw
        picked=body.items[position] if position is not None else None
        top_facts=[('Receipts loaded:',len(rows),'neutral'),('Review items:',attention,'critical' if attention else 'healthy'),('History:',status,'healthy' if status=='AVAILABLE' else 'warning')]+([('Shown:',f'{items}/{body.total}','strong')] if query else [])
        context=[seg([(' ','neutral')]+facts(top_facts)+([('   ','neutral'),('filter ','dim'),(query,'accent')] if query else []),width),
                 seg([(' Recorded outcomes / not a live host-state check / read-only','warning')],width,'warning')]
        pane(TITLES[mode],decorate(body,inner),context,focus=body.spans[position] if position is not None else None)
        spans=list(body.spans)
    lines=lines[:max(0,height-2)]
    lines+=[Line(' '*width)]*(max(0,height-2)-len(lines))
    footer_mode=overlay if overlay in ('changes','timeline','event','receipt') else ('overlay' if overlay else mode)
    lines+=footer(width,prompt,note or ('theme '+theme if theme else ''),footer_mode,can_back=can_back,has_related=has_related,has_parts=has_parts)
    frame=Frame(clip(line,width) for line in lines[:height]);frame.offset=applied;frame.extent=extent
    if query and not overlay and mode in ('both','events','cases','entities','queue','responses','review'):
        first=tab_row+2
        for n in range(first,max(first,len(frame)-2)):frame[n]=mark(frame[n],query)
    frame.items=items;frame.cursor=min(max(0,cursor or 0),max(0,items-1));frame.picked=picked;frame.tabs=tuple(tab_spans(width,mode));frame.tab_row=tab_row
    # Screen row of the first body line and each selectable item's body rows, for mouse selection.
    frame.origin=origin;frame.spans=spans if (not overlay or overlay in ('changes','timeline')) and origin is not None else []
    return frame

def read_snapshot(database,case_id=None):
    # Read-only URI and query_only enforce a viewer with no database mutations.
    from pathlib import Path
    uri=Path(database).resolve().as_uri()+'?mode=ro'
    conn=sqlite3.connect(uri,uri=True,timeout=2)
    try:
        conn.execute('PRAGMA query_only=ON');conn.row_factory=sqlite3.Row
        cases=[dict(r) for r in conn.execute('SELECT * FROM cases ORDER BY updated_at DESC LIMIT 40')]
        if case_id and not any(c['id']==case_id for c in cases):
            cases.extend(dict(r) for r in conn.execute('SELECT * FROM cases WHERE id=?',(case_id,)))
        events=[dict(r) for r in conn.execute('SELECT * FROM observations ORDER BY rowid DESC LIMIT 60')]
        metrics=[dict(r) for r in conn.execute('SELECT * FROM sensor_metrics')]
        states={r['key']:json.loads(r['value']) for r in conn.execute("SELECT * FROM state WHERE key IN ('heartbeat','sensor_health','storage_health','response_worker','model_health','correlation_overload','journal_loss_ack_ssh','journal_loss_ack_journal_context')")}
        for case in cases:
            try:
                queued=conn.execute('SELECT reason,queued_at FROM analysis_queue WHERE case_id=? AND version=?',(case['id'],case['version'])).fetchone()
                if queued:case.update(queue_reason=queued[0],queued_at=queued[1])
            except sqlite3.OperationalError:pass  # Older read-only recordings remain viewable.
        timing=conn.execute('SELECT t.* FROM case_timings t JOIN cases c ON c.id=t.case_id ORDER BY c.updated_at DESC LIMIT 1').fetchone()
        states['latest_timing']=dict(timing) if timing else {}
        from response_view import read_receipts
        reviews=[dict(r) for r in conn.execute("SELECT c.*, (SELECT details_json FROM case_status_history h WHERE h.case_id=c.id AND h.status=c.status ORDER BY h.time DESC LIMIT 1) AS review_details FROM cases c WHERE status IN ('analysis_error','defense_error','review_required') ORDER BY updated_at DESC LIMIT 201")]
        steps=[dict(r) for r in conn.execute('SELECT s.* FROM response_steps s JOIN cases c ON c.id=s.case_id ORDER BY c.updated_at DESC,s.position LIMIT 201')]
        return {'response_steps':steps[:200],'response_steps_more':len(steps)>200,'cases':cases,'observations':events,'metrics':metrics,'review_cases':reviews[:200],'review_more':len(reviews)>200,**read_queue(conn),**states,**read_receipts(database)}
    finally:conn.close()

def report(data,width,mode,case_id=None,error=None,now=None,query='',severity=None,entity_type=None):
    """Complete, untruncated text of one detail view for --snapshot."""
    now=time.time() if now is None else now
    if mode=='chain':return logo(width)+chain_lines(data,width,case_id)
    if mode=='sources':return logo(width)+source_heading(width)+source_lines(data,width,now)
    if mode=='insights':
        from insights_view import lines as insight_lines
        return logo(width)+source_heading(width,'INSIGHTS')+insight_lines(data,width,now)
    if mode=='entities':
        from entities_view import lines as entity_lines
        return logo(width)+source_heading(width,'ENTITIES')+entity_lines(data,width,now,kind=entity_type,query=query,severity=severity)
    if mode=='queue':output=logo(width)+source_heading(width,'ANALYSIS QUEUE')+decorate(queue_lines(data,width,now,query=query),width)
    else:
        from response_view import history_lines
        output=logo(width)+source_heading(width,TITLES[mode])+decorate(history_lines(data,width,mode=='review',query=query),width)
    if error:output+=wrapped('Event store unavailable; '+('queue' if mode=='queue' else 'review')+' coverage is incomplete.',width,'critical')
    return output

MOVES=('up','down','pageup','pagedown','top','bottom')
KEYMAP={b'\x1b[A':'up',b'\x1bOA':'up',b'k':'up',b'\x1b[B':'down',b'\x1bOB':'down',b'j':'down',b'\x1b[5~':'pageup',b'\x1b[6~':'pagedown',b'\x1b[H':'top',b'\x1bOH':'top',b'\x1b[1~':'top',b'g':'top',b'\x1b[F':'bottom',b'\x1bOF':'bottom',b'\x1b[4~':'bottom',b'G':'bottom',b'\t':'next',b'\x1b[Z':'previous'}

def split_keys(data):
    """One read can carry several keys (fast typing, a paste, a wheel burst): return them one by one."""
    keys=[];i=0
    while i<len(data):
        if data[i]==0x1b and data[i+1:i+2]==b'[':
            j=i+2
            while j<len(data) and not 0x40<=data[j]<=0x7e:j+=1
            keys.append(data[i:j+1]);i=j+1
        elif data[i]==0x1b and data[i+1:i+2]==b'O' and i+2<len(data):keys.append(data[i:i+3]);i+=3
        elif data[i]>=0xc0:
            size=2 if data[i]<0xe0 else 3 if data[i]<0xf0 else 4;keys.append(data[i:i+size]);i+=size
        else:keys.append(data[i:i+1]);i+=1
    return keys

def read_json_file(path,limit=16*1024*1024):
    import stat
    fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK)
    with os.fdopen(fd,'r',encoding='utf-8') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>limit:
            raise ValueError('Refusing non-regular or oversized snapshot file')
        raw=stream.read(limit+1)
    if len(raw.encode('utf-8'))>limit:raise ValueError('Snapshot file exceeds size bound')
    return json.loads(raw)

def write_private(path,text,quiet=False):
    """Write an export or state file owner-only (0600), atomically and without following symlinks."""
    import stat
    from pathlib import Path
    target=Path(path)
    try:info=os.lstat(target)
    except FileNotFoundError:info=None
    if info is not None and (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)):
        raise OSError('Refusing to overwrite non-regular file: '+str(path))
    temp=target.parent/('.'+target.name+'.'+os.urandom(6).hex()+'.tmp')
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as stream:
            os.fchmod(stream.fileno(),0o600);stream.write(text);stream.flush()
        os.replace(temp,target)
    except BaseException:
        try:os.unlink(temp)
        except OSError:pass
        raise
    if not quiet:print('Wrote '+str(path))

def main():
    parser=argparse.ArgumentParser(description='AEGIS Defense Agent: live terminal interface')
    parser.add_argument('--database',default='/var/lib/defense-agent/incidents.db');parser.add_argument('--snapshot',action='store_true');parser.add_argument('--data-file');parser.add_argument('--width',type=int);parser.add_argument('--height',type=int)
    parser.add_argument('--case',help='Keep a case selected; with --snapshot print its complete chain')
    parser.add_argument('--sources',action='store_true',help='Show collector health and source coverage')
    parser.add_argument('--responses',action='store_true',help='Show recorded response and rollback history')
    parser.add_argument('--review',action='store_true',help='Show incidents and actions requiring manual review')
    parser.add_argument('--queue',action='store_true',help='Show the complete bounded analysis backlog')
    parser.add_argument('--insights',action='store_true',help='Show activity, sensor, latency and model-budget charts')
    parser.add_argument('--entities',action='store_true',help='Show recurring addresses, accounts, paths and services')
    parser.add_argument('--view',choices=[key for key,_ in VIEWS]+['overview'],help='Open (or snapshot one frame of) a specific view')
    parser.add_argument('--theme',choices=THEME_NAMES,default=os.environ.get('AEGIS_THEME') if os.environ.get('AEGIS_THEME') in THEME_NAMES else 'aegis',help='Color theme (also AEGIS_THEME); press t to cycle')
    parser.add_argument('--color',choices=('auto','always','never'),default='auto',help='Color for --snapshot output; the live console honors NO_COLOR')
    parser.add_argument('--ascii',action='store_true',help='Use ASCII instead of box-drawing and block characters')
    parser.add_argument('--demo',action='store_true',help='Render a built-in synthetic dataset; reads no database and no host state')
    parser.add_argument('--export-html',metavar='FILE',help='Write a self-contained HTML rendering of every view and exit')
    parser.add_argument('--export-report',metavar='FILE',help='Write a Markdown incident report (all cases, or --case ID) and exit')
    parser.add_argument('--save-snapshot',metavar='FILE',help='Write the loaded snapshot as JSON for later --data-file viewing and exit')
    parser.add_argument('--export-entities',metavar='FILE',help='Write the entity table as CSV and exit')
    parser.add_argument('--export-cases',metavar='FILE',help='Write loaded cases (filtered by --filter/--severity if set) as CSV and exit')
    parser.add_argument('--export-jsonl',metavar='FILE',help='Write loaded cases (filtered by --filter/--severity if set) as SIEM-friendly NDJSON and exit')
    parser.add_argument('--export-bundle',metavar='DIR',help='Write a private offline incident handoff bundle (JSON, Markdown, CSVs, HTML and SHA-256 manifest) into new directory DIR and exit')
    parser.add_argument('--sign-key',metavar='FILE',help='With --export-bundle, sign manifest.json into manifest.sig using system openssl and private key FILE (0600/0640)')
    parser.add_argument('--verify-bundle',metavar='DIR',help='Verify an exported incident handoff bundle against its SHA-256 manifest.json and exit 0 (valid) or 1 (invalid)')
    parser.add_argument('--verify-key',metavar='FILE',help='With --verify-bundle, require and cryptographically verify manifest.sig using public key FILE')
    parser.add_argument('--merge-bundles',nargs='+',metavar='DIR',help='Verify and correlate multiple exported incident bundles across hosts (supports --json and --export-report FILE)')
    parser.add_argument('--filter',default='',metavar='TEXT',help='Initial text filter for events, cases, entities, responses, review, queue, --snapshot and CSV/HTML exports')
    parser.add_argument('--severity',choices=('warning','critical'),help='Severity filter (warning or critical) for events, cases, entities, --snapshot and CSV/HTML exports')
    parser.add_argument('--status',choices=CASE_STATUSES,help='Case status filter for Cases, --snapshot, --export-cases, --export-jsonl and --export-bundle')
    parser.add_argument('--sort',choices=SORTS,default='recent',help='Sort order for Cases and --export-cases (recent, severity, evidence)')
    parser.add_argument('--entity-type',choices=ENTITY_TYPES[1:],help='Entity type filter for Entities and --export-entities')
    parser.add_argument('--compare',metavar='FILE',help='Print what changed since a snapshot saved with --save-snapshot and exit; in the live console, use it as the baseline for c')
    parser.add_argument('--since-last',metavar='FILE',help='Compare against the snapshot kept in FILE from the previous run, then replace FILE with the current snapshot when the run ends')
    parser.add_argument('--check',action='store_true',help='Print a one-line health summary and exit 0 (ok), 1 (attention) or 2 (state unavailable)')
    parser.add_argument('--rotate',type=int,metavar='SECONDS',help='Switch to the next view every SECONDS (minimum 3; r toggles)')
    parser.add_argument('--find',metavar='TEXT',help='Print the loaded cases, entities, events and response receipts that mention TEXT; exit 0 on a match, 1 on none, 2 if the store is unreadable')
    parser.add_argument('--timeline',action='store_true',help='With --snapshot, print the evidence of every loaded case on one time axis')
    parser.add_argument('--follow',action='store_true',help='No interface: print one line per recorded change (new case, assessment, collector, receipt) until interrupted')
    parser.add_argument('--interval',type=float,default=2.0,metavar='SECONDS',help='Polling interval for --follow (minimum 1)')
    parser.add_argument('--json',action='store_true',help='JSON output for --check, --find, --verify-bundle, --merge-bundles, --compare with --snapshot, and --follow')
    parser.add_argument('--bell',action='store_true',help='Ring the terminal bell when a new suspicious or failed case appears (b toggles)')
    parser.add_argument('--mouse',action='store_true',help='Enable mouse wheel scrolling and tab clicks (m toggles); disables terminal text selection')
    args=parser.parse_args();data={};error=None;query_filter=safe(args.filter).replace('\n',' ').strip()
    if args.verify_bundle:
        from report_export import verify_bundle
        report_data=verify_bundle(args.verify_bundle,verify_key=args.verify_key)
        if args.json:print(json.dumps(report_data,indent=2))
        elif report_data['valid']:
            sig_note=' + signature verified' if report_data.get('signature_verified') else ''
            print(f"BUNDLE VALID: {report_data['bundle']} ({report_data['checked']} files verified against manifest.json{sig_note})")
        else:
            problems=[]
            if report_data['missing']:problems.append('missing: '+', '.join(report_data['missing']))
            if report_data['mismatch']:problems.append('mismatch: '+', '.join(report_data['mismatch']))
            if report_data['unexpected']:problems.append('unexpected: '+', '.join(report_data['unexpected']))
            if report_data['errors']:problems.extend(report_data['errors'])
            print('BUNDLE INVALID: '+'; '.join(problems))
        raise SystemExit(0 if report_data['valid'] else 1)
    if args.merge_bundles:
        from report_export import merge_bundles,merged_jsonl,merged_markdown
        try:merged=merge_bundles(args.merge_bundles,verify_key=args.verify_key)
        except (OSError,ValueError) as exc:raise SystemExit(str(exc))
        if args.export_report:
            write_private(args.export_report,merged_markdown(merged),quiet=args.json)
        if args.export_jsonl:
            write_private(args.export_jsonl,merged_jsonl(merged),quiet=args.json)
        if args.json:print(json.dumps(merged,indent=2))
        elif not args.export_report and not args.export_jsonl:print(merged_markdown(merged))
        return
    def load(selected=None):
        if args.demo:
            from demo_data import snapshot
            return snapshot(time.time())
        if args.data_file:
            # A saved file can be damaged or hand-edited; keep only what has the expected shape.
            from snapshot_schema import normalize
            try:loaded=read_json_file(args.data_file)
            except RecursionError:raise ValueError('snapshot is nested too deeply')
            if not isinstance(loaded,dict):raise ValueError('snapshot is not an object')
            return normalize(loaded)
        return read_snapshot(args.database,selected)
    try:data=load(args.case)
    except (OSError,ValueError,sqlite3.Error):error=True
    # A saved file is shown as it was recorded: liveness is judged at the moment the snapshot was taken.
    frozen=None
    if args.data_file and not error:
        from compare_view import taken
        frozen=taken(data) or None
    def saved_note():
        import datetime
        return 'saved snapshot · '+datetime.datetime.fromtimestamp(frozen,datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC') if frozen else ''
    baseline=None
    if args.compare:
        try:
            from snapshot_schema import normalize
            baseline=read_json_file(args.compare)
            if not isinstance(baseline,dict):raise ValueError
            baseline=normalize(baseline)
        except (OSError,ValueError,RecursionError):raise SystemExit('Comparison snapshot could not be read: '+args.compare)
    elif args.since_last:
        # The first run has no earlier file; a damaged one is reported instead of being silently replaced.
        from snapshot_schema import normalize
        try:
            baseline=read_json_file(args.since_last)
            if not isinstance(baseline,dict):raise ValueError
            baseline=normalize(baseline)
        except FileNotFoundError:baseline=None
        except (OSError,ValueError,RecursionError):raise SystemExit('Earlier snapshot could not be read; it was left unchanged: '+args.since_last)
    elif args.demo:
        from demo_data import earlier
        baseline=earlier(time.time())
    if args.check:
        now_check=frozen or time.time()
        code,text,reasons=health_check_details(data,now_check,error)
        if frozen:text+=' ('+saved_note()+')'
        payload={'code':code,'status':('ok','attention','unavailable')[code],'summary':text,'reasons':reasons,
                 'cases':len(data.get('cases',[])),'review_items':len(data.get('review_cases',[])),
                 'model_status':model_state(data,now_check)[1] if data.get('model_health') and not error else None,
                 'worker_status':worker_state(data,now_check)[0] if not error else 'UNAVAILABLE',
                 'saved_snapshot':saved_note() or None}
        print(json.dumps(payload) if args.json else text);raise SystemExit(code)
    if args.find is not None:
        if error:
            print(json.dumps({'error':'event store unavailable','query':args.find,'hits':0}) if args.json else 'Event store unavailable; nothing was searched.')
            raise SystemExit(2)
        if args.json:
            payload=find_payload(data,args.find)
            print(json.dumps(payload,indent=1));raise SystemExit(0 if payload['hits'] else 1)
        find_width=args.width or shutil.get_terminal_size((104,32)).columns
        found,hits=find_lines(data,args.find,find_width)
        colored=args.color=='always' or (args.color=='auto' and sys.stdout.isatty() and not os.environ.get('NO_COLOR'))
        ascii_text=args.ascii or 'utf' not in (getattr(sys.stdout,'encoding','') or '').lower()
        for line in wrap_parts([('FIND ','dim'),(safe(args.find),'strong'),(f'  {hits} match'+('es' if hits!=1 else ''),'dim')],find_width)+[Line('')]+found:
            print(painted(line,args.theme,'256' if color_depth()=='none' else color_depth(),ascii_text) if colored else plain(line,ascii_text).rstrip())
        raise SystemExit(0 if hits else 1)
    if args.follow:
        # Headless change stream. It reads recorded state only and writes nothing but these lines.
        from compare_view import changes
        signal.signal(signal.SIGTERM,lambda *_:(_ for _ in ()).throw(KeyboardInterrupt()))
        previous=baseline if baseline is not None else (None if error else data);down=bool(error);interval=max(1.0,args.interval)
        def emit(rows):
            if not rows:return
            at=time.time()
            sys.stdout.write(''.join((json.dumps(record) if args.json else line)+'\n' for line,record in (change_record(row,at) for row in rows)));sys.stdout.flush()
        try:
            if down:emit([dict(tag='STORE',level='critical',text='event store unavailable; changes cannot be observed')])
            first=baseline is not None and not error
            while True:
                if not first:
                    time.sleep(interval)
                    try:data=load(args.case);failed=False
                    except (OSError,ValueError,sqlite3.Error):failed=True
                    if failed!=down:emit([dict(tag='STORE',level='critical' if failed else 'healthy',text='event store unavailable; changes cannot be observed' if failed else 'event store readable again')])
                    down=failed
                    if failed:continue
                first=False
                if previous is not None:emit(changes(previous,data))
                previous=data
        except (KeyboardInterrupt,BrokenPipeError):pass
        finally:
            if args.since_last and previous is not None:
                try:write_private(args.since_last,json.dumps(previous,default=str),quiet=True)
                except OSError:print('Could not write '+args.since_last,file=sys.stderr)
        return
    size=shutil.get_terminal_size((104,32));width=args.width or size.columns;height=args.height or size.lines
    ascii_only=args.ascii or 'utf' not in (getattr(sys.stdout,'encoding','') or '').lower()
    mode='queue' if args.queue else 'review' if args.review else 'responses' if args.responses else 'sources' if args.sources else 'insights' if args.insights else 'entities' if args.entities else 'chain' if args.case else 'both'
    if args.view:mode='both' if args.view=='overview' else args.view
    def build_html(now_value):
        from html_export import document
        frames=[]
        for key,label in VIEWS:
            selected=args.case or next((c['id'] for c in sorted(data.get('cases',[]),key=lambda c:c.get('updated_at',0),reverse=True)),None)
            frames.append((key,label,render(data,width,height,key,error=error,now=now_value,case_id=selected if key=='chain' else None,query=query_filter[:48],severity=args.severity,sort=args.sort,entity_type=args.entity_type,cursor=0 if key in ('cases','entities') else None,status=args.status)))
        if baseline is not None:frames.append(('changes','Changes',render(data,width,height,'both',error=error,now=now_value,overlay='changes',baseline=baseline)))
        frames.append(('timeline','Timeline',render(data,width,height,'both',error=error,now=now_value,overlay='timeline')))
        flagged=[e for e in ordered_events(data) if event_display(e)['level']!='neutral']
        noted=next((e for e in flagged if any(str(e.get('subject','')).lower() in case_text(c).lower() for c in data.get('cases',[]))),next(iter(flagged),None))
        if noted:frames.append(('event','Event',render(data,width,height,'events',error=error,now=now_value,overlay='event',detail=noted)))
        return document(frames,args.theme,demo=args.demo,now=now_value)
    if args.export_html:
        write_private(args.export_html,build_html(frozen or time.time()));return
    if args.export_bundle:
        if error:raise SystemExit('Event store unavailable; nothing was written.')
        from report_export import write_bundle
        now_bundle=frozen or time.time()
        try:
            manifest=write_bundle(args.export_bundle,data,now_bundle,build_html(now_bundle),demo=args.demo,case_id=args.case,baseline=baseline if args.compare or args.since_last else None,query=query_filter,severity=args.severity,sort=args.sort,entity_type=args.entity_type,status=args.status,sign_key=args.sign_key)
        except OSError as exc:raise SystemExit(str(exc))
        sig_note=', manifest.sig' if args.sign_key else ''
        print(f"Wrote bundle {args.export_bundle} ({len(manifest['files'])+1+(1 if args.sign_key else 0)} files, manifest.json{sig_note})")
        if args.since_last:write_private(args.since_last,json.dumps(data,default=str),quiet=True)
        return
    if args.export_report or args.save_snapshot or args.export_entities or args.export_cases or args.export_jsonl:
        if error:raise SystemExit('Event store unavailable; nothing was written.')
        if args.export_report:
            from report_export import markdown
            write_private(args.export_report,markdown(data,frozen or time.time(),demo=args.demo,case_id=args.case,baseline=baseline if args.compare or args.since_last else None))
        if args.save_snapshot:write_private(args.save_snapshot,json.dumps(data,default=str))
        if args.export_entities:
            from entities_view import csv_text
            write_private(args.export_entities,csv_text(data,query=query_filter,severity=args.severity,kind=args.entity_type))
        if args.export_cases:
            from report_export import cases_csv
            write_private(args.export_cases,cases_csv(data,query=query_filter,severity=args.severity,sort=args.sort,status=args.status))
        if args.export_jsonl:
            from report_export import cases_jsonl
            write_private(args.export_jsonl,cases_jsonl(data,query=query_filter,severity=args.severity,sort=args.sort,status=args.status))
        if args.since_last and args.export_report:write_private(args.since_last,json.dumps(data,default=str),quiet=True)
        return
    if args.snapshot or not (sys.stdin.isatty() and sys.stdout.isatty()):
        detail=mode!='both' and not args.view
        if args.compare or args.since_last:
            from compare_view import lines as change_lines
            if error:raise SystemExit('Event store unavailable; nothing to compare.')
            if args.json:
                from compare_view import changes
                found=changes(baseline,data) if baseline else []
                print(json.dumps([change_record(row,time.time())[1] for row in found],indent=1))
                if args.since_last:write_private(args.since_last,json.dumps(data,default=str),quiet=True)
                return
            output=logo(width)+source_heading(width,'CHANGES')+change_lines(baseline,data,width)
        elif args.timeline:
            from timeline_view import lines as timeline_lines
            output=logo(width)+source_heading(width,'TIMELINE')+timeline_lines(data,width,frozen)
        else:output=report(data,width,mode,args.case,error,frozen,query=query_filter,severity=args.severity,entity_type=args.entity_type)+(wrapped(saved_note()+'; shown as recorded then, not a live view.',width,'warning') if frozen else []) if detail else render(data,width,height,mode,error=error,case_id=args.case,now=frozen,query=query_filter[:48],severity=args.severity,sort=args.sort,entity_type=args.entity_type,note=saved_note(),status=args.status)
        colored=args.color=='always' or (args.color=='auto' and sys.stdout.isatty() and not os.environ.get('NO_COLOR'))
        depth=color_depth()
        print('\n'.join(painted(line,args.theme,depth if depth!='none' or args.color!='always' else '256',ascii_only) if colored else plain(line,ascii_only).rstrip() for line in output))
        if args.since_last and not error:write_private(args.since_last,json.dumps(data,default=str),quiet=True)
        return
    import termios,tty
    original=termios.tcgetattr(sys.stdin);paused=False;selected=args.case;offset=0;next_poll=time.monotonic()+1;previous=None
    theme=args.theme;depth=color_depth();query=query_filter[:48];severity=args.severity;status_filter=args.status;overlay=False;prompt=None;history=collections.deque(maxlen=240)
    drawn=None;lines=None;pending=collections.deque();modes=[key for key,_ in VIEWS];cursor=0;sort=args.sort;entity_type=args.entity_type;bell=args.bell;mouse=args.mouse;toast='';toast_until=0;known=None
    pins=set();detail=None;pickers=('events','cases','entities','responses','review','queue')
    overlay_offset=0;overlay_cursor=0;back_stack=collections.deque(maxlen=32);related_index={}
    rotate=max(3,args.rotate) if args.rotate else 0;next_rotate=time.monotonic()+rotate
    latest=lambda:next((c['id'] for c in sorted(data.get('cases',[]),key=lambda c:c.get('updated_at',0),reverse=True)),None)
    def push_back():back_stack.append((mode,cursor,offset,query,severity,status_filter,entity_type,sort,selected))
    def notable(snapshot):
        return {c.get('id'):(case_display(c)['label'],case_display(c)['kind_label']) for c in snapshot.get('cases',[]) if case_display(c)['level'] in ('warning','critical','defended')}
    def set_mouse(enabled):sys.stdout.write('\x1b[?1000h\x1b[?1006h' if enabled else '\x1b[?1000l\x1b[?1006l');sys.stdout.flush()
    def stop(signum,frame):raise KeyboardInterrupt
    old_signal=signal.signal(signal.SIGTERM,stop)
    try:
        tty.setcbreak(sys.stdin.fileno());sys.stdout.write('\x1b[?1049h\x1b[?25l');sys.stdout.flush()
        if mouse:set_mouse(True)
        known=notable(data)
        if baseline is None and not error:baseline=data
        while True:
            size=shutil.get_terminal_size((104,32));width=args.width or size.columns;height=args.height or size.lines
            note=toast if time.monotonic()<toast_until else (f'rotate {rotate}s' if rotate else saved_note())
            # Rendering is the expensive part of the loop: skip it when no input to the frame changed this second.
            inputs=(id(data),width,height,mode,paused,error,selected,offset,overlay_offset,query,prompt,severity,status_filter,overlay,theme,cursor,overlay_cursor,sort,entity_type,tuple(sorted(pins)),id(detail),id(baseline),note,int(time.time()),len(history),bool(back_stack))
            # Queued filter text and queued scrolling are drawn once, when the queue is empty: neither needs a fresh frame.
            waiting=bool(pending) and lines is not None and (prompt is not None or KEYMAP.get(pending[0]) in MOVES or re.fullmatch(rb'\x1b\[<6[45];\d+;\d+[Mm]',pending[0]) is not None)
            if inputs!=drawn and not waiting:
                active_cursor=overlay_cursor if overlay in ('changes','timeline') else (cursor if not overlay and mode in pickers else None)
                active_offset=overlay_offset if overlay else offset
                lines=render(data,max(1,width-1),height,mode,paused,error,now=frozen if not error else None,case_id=selected,offset=active_offset,query=query if prompt is None else prompt,severity=severity,history=history,overlay=overlay,prompt=prompt,theme=theme,cursor=active_cursor,sort=sort,pins=pins,detail=detail,entity_type=entity_type,note=note,baseline=baseline,can_back=bool(back_stack),status=status_filter);drawn=inputs
                if overlay:
                    overlay_offset=lines.offset
                    if overlay in ('changes','timeline'):overlay_cursor=lines.cursor
                else:
                    offset=lines.offset
                    if mode in pickers:cursor=lines.cursor
                state=([parts_of(line) for line in lines],theme)
                # Cursor home + erase each row: no appended lines, no scrollback growth.
                if state!=previous:
                    sys.stdout.write(''.join(f'\x1b[{n+1};1H\x1b[2K'+painted(line,theme,depth,ascii_only) for n,line in enumerate(lines)))
                    sys.stdout.flush();previous=state
            ready=bool(pending) or select.select([sys.stdin],[],[],.2)[0]
            if ready:
                if not pending:pending.extend(split_keys(os.read(sys.stdin.fileno(),1024)))
                key=pending.popleft() if pending else b'';next_rotate=time.monotonic()+rotate
                click=re.fullmatch(rb'\x1b\[<(\d+);(\d+);(\d+)([Mm])',key)
                if click:
                    # SGR mouse report: wheel scrolls, a press on the tab row switches view.
                    button,column,row=int(click[1]),int(click[2])-1,int(click[3])-1
                    if button in (64,65):key=b'k' if button==64 else b'j'
                    elif button==0 and click[4]==b'M' and row==lines.tab_row and prompt is None:
                        target=next((name for start,end,name in lines.tabs if start<=column<end),None)
                        if target:mode=target;offset=0;cursor=0;overlay=False
                        continue
                    elif button==0 and click[4]==b'M' and prompt is None and (overlay in ('changes','timeline') or (not overlay and mode in pickers)) and item_at(lines,row) is not None:
                        # A click selects the row; a click on the selected row acts like Enter.
                        hit=item_at(lines,row)
                        if overlay in ('changes','timeline'):
                            if hit!=overlay_cursor:overlay_cursor=hit;continue
                        elif hit!=cursor:cursor=hit;continue
                        key=b'\r'
                    else:continue
                if prompt is not None:
                    # Filter entry: printable text only; nothing typed here is executed.
                    if key in (b'\r',b'\n'):query=prompt.strip();prompt=None;offset=0
                    elif key==b'\x1b':query='';prompt=None
                    elif key in (b'\x7f',b'\x08'):prompt=prompt[:-1]
                    elif key in (b'\x03',b'\x04'):break
                    elif not key.startswith(b'\x1b'):prompt=(prompt+safe(key.decode('utf-8','ignore')).replace('\n',''))[:48]
                    continue
                action=KEYMAP.get(key)
                if key in (b'q',b'Q',b'\x03',b'\x04'):break
                if key==b' ':paused=not paused
                if key==b'?':overlay=overlay is not True;overlay_offset=0
                if key==b'c':overlay=False if overlay=='changes' else 'changes';overlay_offset=0;overlay_cursor=0
                if key==b'C' and not error:baseline=data;overlay_offset=0;overlay_cursor=0;toast='baseline taken';toast_until=time.monotonic()+3;previous=None
                if key==b'r':rotate=0 if rotate else max(3,args.rotate or 10);next_rotate=time.monotonic()+rotate;toast='rotate '+(f'{rotate}s' if rotate else 'off');toast_until=time.monotonic()+3
                if overlay=='event' and key in (b'\r',b'\n',b'\x1b'):overlay=False;continue
                if overlay=='event' and key==b'f':
                    subject=str((detail or {}).get('subject','')).strip()
                    if subject and subject!='--':push_back();query=subject[:48];mode='cases';cursor=0;offset=0;overlay=False
                    else:toast='event has no subject to filter';toast_until=time.monotonic()+3
                    continue
                if overlay=='event' and key==b'o':
                    naming=event_naming_cases(data,detail or {})
                    if naming:push_back();selected=naming[0]['id'];mode='chain';offset=0;overlay=False
                    else:toast='no loaded case names this subject';toast_until=time.monotonic()+3
                    continue
                if overlay=='receipt' and key in (b'\r',b'\n',b'\x1b'):overlay=False;continue
                if overlay=='receipt' and key==b'o':
                    rid=(detail or {}).get('id')
                    linked=next((s.get('case_id') for s in data.get('response_steps',[]) if (decoded(s.get('result_json'),{}) or {}).get('undo_receipt')==rid),None)
                    if linked:push_back();selected=linked;mode='chain';offset=0;overlay=False
                    else:toast='no linked case in loaded snapshot';toast_until=time.monotonic()+3
                    continue
                if key==b'\x1b' and overlay:overlay=False;continue
                if key==b'\x1b':query='';severity=None;status_filter=None
                if key in (b'\x7f',b'\x08') and not overlay and back_stack:
                    mode,cursor,offset,query,severity,status_filter,entity_type,sort,selected=back_stack.pop();continue
                if key==b'T':overlay=False if overlay=='timeline' else 'timeline';overlay_offset=0;overlay_cursor=0
                if key==b'd' and not overlay and mode in ('responses','review') and isinstance(lines.picked,dict) and lines.picked.get('receipt'):
                    detail=lines.picked['receipt'];overlay='receipt';overlay_offset=0;continue
                if key==b'x' and mode=='cases' and not overlay and lines.picked:
                    pins.symmetric_difference_update({lines.picked});toast=('pinned ' if lines.picked in pins else 'unpinned ')+str(lines.picked)[:12];toast_until=time.monotonic()+3
                    # Keep the selection on the case that just moved.
                    order=[c.get('id') for c in ordered_cases(narrowed(data,query,severity,status_filter),sort,pins)]
                    if lines.picked in order:cursor=order.index(lines.picked)
                if key==b'y':
                    value=None
                    if overlay=='event' and isinstance(detail,dict):value=detail.get('subject')
                    elif overlay=='receipt' and isinstance(detail,dict):
                        rid=str(detail.get('id') or '')
                        if re.fullmatch(r'[a-f0-9]{24,32}',rid):
                            op='plan' if detail.get('eligible') and detail.get('state')=='contained' else 'show'
                            value=f'sudo python3 /opt/defense-agent/rollback.py {op} {rid}'
                        else:value=rid
                    elif overlay=='changes' and isinstance(lines.picked,dict):value=lines.picked.get('case') or lines.picked.get('entity')
                    elif overlay=='timeline':value=lines.picked
                    elif not overlay:
                        if mode=='events' and isinstance(lines.picked,dict):value=lines.picked.get('subject')
                        elif mode in ('cases','entities','chain'):value=lines.picked
                        elif mode in ('responses','review','queue') and isinstance(lines.picked,dict):value=lines.picked.get('copy')
                    if value:
                        # OSC 52: asks the terminal to place the text on the clipboard; many terminals ignore it.
                        import base64
                        sys.stdout.write('\x1b]52;c;'+base64.b64encode(str(value).encode()).decode()+'\x07');sys.stdout.flush();toast='copy requested: '+str(value)[:24];toast_until=time.monotonic()+3
                if key==b't':theme=THEME_NAMES[(THEME_NAMES.index(theme)+1)%len(THEME_NAMES)]
                if key==b'/':prompt=query;overlay=False
                if key==b'f' and not overlay:severity=SEVERITIES[(SEVERITIES.index(severity)+1)%len(SEVERITIES)];offset=0
                if key==b'S' and not overlay:
                    statuses=(None,)+CASE_STATUSES
                    status_filter=statuses[(statuses.index(status_filter)+1)%len(statuses)] if status_filter in statuses else statuses[1]
                    cursor=0;offset=0;toast='status '+(status_filter or 'all');toast_until=time.monotonic()+3
                if key in (b'1',b'2',b'3',b'4',b'5',b'6',b'7',b'8',b'9',b'0'):mode=modes[(int(key)-1)%10];offset=0;cursor=0;overlay=False
                if key==b'b':bell=not bell;toast='bell '+('on' if bell else 'off');toast_until=time.monotonic()+3
                if key==b'm':mouse=not mouse;set_mouse(mouse);toast='mouse '+('on' if mouse else 'off');toast_until=time.monotonic()+3
                if not overlay and key==b's' and mode=='entities':entity_type=ENTITY_TYPES[(ENTITY_TYPES.index(entity_type)+1)%len(ENTITY_TYPES)];cursor=0;offset=0
                elif not overlay and key==b's':sort=SORTS[(SORTS.index(sort)+1)%len(SORTS)];cursor=0;offset=0
                if key in (b'\r',b'\n') and lines.picked:
                    if overlay=='changes' and isinstance(lines.picked,dict):
                        row=lines.picked
                        if row.get('case'):push_back();selected=row['case'];mode='chain';offset=0;overlay=False
                        elif row.get('entity'):push_back();query=row['entity'][:48];mode='cases';cursor=0;offset=0;overlay=False
                        else:
                            target={'COLLECTOR':'sources','AUDIT LOSS':'sources','RESPONSE':'responses','WORKER':'responses','REVIEW':'review','MODEL':'queue','STORAGE':'both','POLICY':'both'}.get(row.get('tag'))
                            if target:push_back();mode=target;cursor=0;offset=0;overlay=False
                    elif overlay=='timeline':push_back();selected=lines.picked;mode='chain';offset=0;overlay=False
                    elif not overlay:
                        if mode=='events':detail=lines.picked;overlay='event';overlay_offset=0
                        elif mode=='cases':push_back();selected=lines.picked;mode='chain';offset=0
                        elif mode=='entities':push_back();query=lines.picked[:48];mode='cases';cursor=0;offset=0
                        elif mode in ('responses','review','queue') and isinstance(lines.picked,dict):
                            if lines.picked.get('case_id'):push_back();selected=lines.picked['case_id'];mode='chain';offset=0
                            elif lines.picked.get('receipt'):detail=lines.picked['receipt'];overlay='receipt';overlay_offset=0
                            else:toast='no linked case in loaded snapshot';toast_until=time.monotonic()+3
                if action in ('next','previous'):mode=modes[(modes.index(mode)+(1 if action=='next' else -1))%len(modes)];offset=0;cursor=0;overlay=False
                if mode=='chain' and not selected:selected=latest()
                if overlay=='timeline' and key in (b'n',b'p') and lines.items:
                    overlay_cursor=(overlay_cursor+(1 if key==b'n' else -1))%lines.items;overlay_offset=0
                if not overlay and mode=='chain' and key in (b'n',b'p'):
                    ids=[c['id'] for c in sorted(data.get('cases',[]),key=lambda c:c.get('updated_at',0),reverse=True)]
                    if ids:selected=ids[((ids.index(selected) if selected in ids else 0)+(1 if key==b'n' else -1))%len(ids)];offset=0
                if not overlay and mode=='chain' and key==b'R':
                    from entities_view import related
                    current_case=find_case(data,selected)
                    linked=related(data,current_case) if current_case else []
                    if linked:
                        cid=current_case.get('id')
                        idx=related_index.get(cid,0)%len(linked)
                        related_index[cid]=(idx+1)%len(linked)
                        push_back();selected=linked[idx][0]['id'];offset=0
                        if len(linked)>1:toast=f'related {idx+1} of {len(linked)} (Bksp, R for next)';toast_until=time.monotonic()+4
                    else:toast='no related cases loaded';toast_until=time.monotonic()+3
                if not overlay and mode=='chain' and key in (b'[',b']'):
                    _,parent_part,next_part=chain_parts(data,find_case(data,selected))
                    target_part=parent_part if key==b'[' else next_part
                    if target_part:push_back();selected=target_part;offset=0
                    else:toast=('no earlier loaded part' if key==b'[' else 'no later loaded part');toast_until=time.monotonic()+3
                page=max(3,height-12)
                if action in MOVES:
                    if overlay=='changes':
                        overlay_cursor=max(0,min(lines.items-1,{'up':overlay_cursor-1,'down':overlay_cursor+1,'pageup':overlay_cursor-10,'pagedown':overlay_cursor+10,'top':0,'bottom':lines.items-1}[action]))
                    elif overlay:
                        overlay_offset=max(0,min(lines.extent,{'up':overlay_offset-3,'down':overlay_offset+3,'pageup':overlay_offset-page,'pagedown':overlay_offset+page,'top':0,'bottom':lines.extent}[action]))
                    elif mode in pickers:
                        cursor=max(0,min(lines.items-1,{'up':cursor-1,'down':cursor+1,'pageup':cursor-10,'pagedown':cursor+10,'top':0,'bottom':lines.items-1}[action]))
                    else:
                        offset=max(0,min(lines.extent,{'up':offset-3,'down':offset+3,'pageup':offset-page,'pagedown':offset+page,'top':0,'bottom':lines.extent}[action]))
            if rotate and not paused and prompt is None and not overlay and time.monotonic()>=next_rotate:
                mode=modes[(modes.index(mode)+1)%len(modes)];offset=0;cursor=0;next_rotate=time.monotonic()+rotate
                if mode=='chain' and not selected:selected=latest()
            if not paused and time.monotonic()>=next_poll:
                try:
                    data=load(selected);error=None
                    if baseline is None:baseline=data
                    history.append(data.get('sensor_health',{}).get('records_per_second',0) or 0)
                    current=notable(data);fresh=[current[k] for k in current if known is not None and (k not in known or known[k][0]!=current[k][0])]
                    if fresh:
                        toast='new: '+fresh[0][0]+' — '+fresh[0][1]+(f' (+{len(fresh)-1})' if len(fresh)>1 else '');toast_until=time.monotonic()+8
                        if bell:sys.stdout.write('\a');sys.stdout.flush()
                    known=current
                except (OSError,ValueError,sqlite3.Error):error=True
                next_poll=time.monotonic()+1;previous=None
    except KeyboardInterrupt:pass
    finally:
        termios.tcsetattr(sys.stdin,termios.TCSAFLUSH,original);signal.signal(signal.SIGTERM,old_signal)
        sys.stdout.write('\x1b[?1000l\x1b[?1006l\x1b[0m\x1b[?25h\x1b[?1049l');sys.stdout.flush()
        if args.since_last and data and not error:
            try:write_private(args.since_last,json.dumps(data,default=str),quiet=True)
            except OSError:print('Could not write '+args.since_last,file=sys.stderr)

if __name__=='__main__':main()
