"""Read-only response history, with a deliberately small public receipt schema."""
import datetime, json, os, pathlib, re, stat

LIMIT = 200

def timestamp(value):
    try:return datetime.datetime.fromtimestamp(float(value)).strftime('%Y-%m-%d %H:%M:%S')
    except (TypeError,ValueError,OverflowError,OSError):return 'time unavailable'


def public_receipt(receipt):
    history=receipt.get('history',[])
    last=history[-1] if history else {}
    # No before/after snapshots, account fingerprints, tokens or administrator reasons.
    return {k:v for k,v in dict(id=receipt['id'],time=receipt.get('time',0),action=receipt['action'],
        target=receipt.get('target') if receipt['action'] in ('block_ip','quarantine_account','quarantine_persistence') else None,
        state=receipt['state'],eligible=bool(receipt.get('eligible')),last_state=last.get('state'),
        updated_at=last.get('completed_at',last.get('time',receipt.get('time',0))),
        error=re.sub(r'\b[0-9a-f]{32,}\b','[redacted]',str(last.get('error','')),flags=re.I)[:300]).items()}

def read_receipts(database):
    root=pathlib.Path(database).parent/'response-history'
    try:
        info=root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:raise ValueError('Unsafe history directory')
        with os.scandir(root) as entries:
            paths=[pathlib.Path(entry.path) for entry in entries if re.fullmatch(r'[a-f0-9]{32}\.json',entry.name)]
        paths.sort(key=lambda p:p.lstat().st_mtime,reverse=True)
        rows=[]
        for path in paths[:LIMIT]:
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd) as stream:
                info=os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022 or info.st_size>4096:raise ValueError('Unsafe history record')
                value=json.loads(stream.read(4097))
                if not isinstance(value,dict) or not all(k in value for k in ('id','time','action','state')):raise ValueError('Invalid public receipt')
                rows.append(value)
        return {'responses':rows,'response_history_status':'AVAILABLE','response_history_more':len(paths)>LIMIT}
    except (OSError,ValueError,TypeError,KeyError):
        return {'responses':[],'response_history_status':'UNAVAILABLE'}

def history_lines(data,width,review=False,cursor=None,query=''):
    from console import wrapped,decoded
    from entities_view import Rows
    from presentation import case_display
    lines=Rows();lines.items=[];needle=str(query).strip().lower()
    status=data.get('response_history_status','UNAVAILABLE')
    if status!='AVAILABLE':lines+=wrapped('[!] Response receipt history unavailable. Check the executor and viewer permissions.',width,'warning')
    if data.get('response_history_more'):lines+=wrapped('[!] Showing the latest 200 receipts; older records remain in the root rollback ledger.',width,'warning')
    if review and data.get('review_more'):lines+=wrapped('[!] Showing the latest 200 failed cases; older cases remain in the database.',width,'warning')
    rows=sorted(data.get('responses',[]),key=lambda r:r.get('updated_at',r.get('time',0)),reverse=True)
    count=0;total=0
    for row in rows:
        state=row.get('state');refused=row.get('last_state')=='refused' and state!='restored'
        needs=state in ('prepared','forward_uncertain','undo_running','undo_uncertain') or refused
        if review and not needs:continue
        total+=1
        linked=[s.get('case_id') for s in data.get('response_steps',[]) if (decoded(s.get('result_json'),{}) or {}).get('undo_receipt')==row.get('id')]
        if needle:
            hay=' '.join(str(v) for v in (row.get('id',''),row.get('action',''),row.get('target') or 'restricted target',state or '',row.get('error',''),linked[0] if linked else '')).lower()
            if needle not in hay:continue
        index=count;count+=1;start=len(lines);mark='▶ ' if cursor is not None and index==cursor else ''
        label='REVIEW REQUIRED' if needs else 'RESTORED' if state=='restored' else 'CONTAINED' if state=='contained' else 'UNKNOWN'
        level='critical' if needs else 'defended'
        lines+=wrapped(f"{mark}{'[!]' if needs else '[<>]'} {timestamp(row.get('updated_at',row.get('time')))} [{label}] {row.get('action')} / {row.get('target') or 'restricted target'}",width,level)
        lines+=wrapped('Receipt: '+str(row.get('id')),width)
        if linked:lines+=wrapped('Case: '+str(linked[0]),width)
        lines+=wrapped('Recorded state: '+str(state)+(' / rollback refused' if refused else ''),width,level)
        if needs:
            lines+=wrapped('Reason: '+(row.get('error') or 'Operation was not conclusively completed.'),width,'warning')
            lines+=wrapped('Next: inspect the receipt and current host state as root; do not retry blindly.',width)
        else:lines+=wrapped('Rollback: '+('plan required; eligibility is rechecked' if row.get('eligible') and state=='contained' else 'completed' if state=='restored' else 'not available'),width)
        lines.spans.append((start,len(lines)))
        lines.items.append({'case_id':linked[0] if linked else None,'copy':row.get('id') or (linked[0] if linked else None),'receipt':row})
        lines.append('-'*width)
    if review:
        for case in data.get('review_cases',[]):
            total+=1
            evidence=decoded(case.get('evidence_json'),{}) or {}
            detail=decoded(case.get('review_details'),{}) or {}
            reason=detail.get('error') or 'Response incomplete; inspect the recorded attempts and incident chain.'
            ver=case.get('version');kind_label=case_display(case)['kind_label'] if case.get('kind') else ''
            if needle:
                hay=' '.join(str(v) for v in (case.get('id',''),case.get('status',''),case.get('kind',''),kind_label,case.get('subject',''),reason,ver if ver is not None else '')).lower()
                if needle not in hay:continue
            index=count;count+=1;start=len(lines);mark='▶ ' if cursor is not None and index==cursor else ''
            ver_part=f' / v{ver}' if ver not in (None,'') else ''
            kind_part=f' / {kind_label}' if kind_label else ''
            lines+=wrapped(mark+'[!] '+timestamp(case.get('updated_at'))+' ['+str(case.get('status','')).upper()+'] Case: '+str(case.get('id'))+ver_part+kind_part,width,'critical')
            lines+=wrapped('Evidence: '+str(len(evidence.get('events',[])))+' events / '+str(len(evidence.get('edges',[])))+' links',width)
            lines+=wrapped('Reason: '+re.sub(r'\b[0-9a-f]{32,}\b','[redacted]',str(reason),flags=re.I),width,'warning')
            lines+=wrapped('Next: open the incident with --case '+str(case.get('id'))+'; verify evidence and worker health before intervening.',width)
            lines.spans.append((start,len(lines)))
            lines.items.append({'case_id':case.get('id'),'copy':case.get('id')})
            lines.append('-'*width)
    if not review:
        for step in data.get('response_steps',[]):
            total+=1
            action=decoded(step.get('action_json'),{}) or {};result=decoded(step.get('result_json'),{}) or {}
            state=step.get('status','unknown');level='defended' if state=='executed' else 'critical' if state=='failed' else 'warning'
            if needle:
                hay=' '.join(str(v) for v in (step.get('case_id',''),action.get('action',''),state,result.get('undo_receipt',''))).lower()
                if needle not in hay:continue
            index=count;count+=1;start=len(lines);mark='▶ ' if cursor is not None and index==cursor else ''
            lines+=wrapped(f"{mark}[i] Case: {step.get('case_id')} / {action.get('action','unknown')} / {state.upper()} / attempts: {step.get('attempts',0)}",width,level)
            lines+=wrapped('Receipt: '+str(result.get('undo_receipt','legacy or unavailable; inspect incident chain')),width)
            lines.spans.append((start,len(lines)))
            lines.items.append({'case_id':step.get('case_id'),'copy':result.get('undo_receipt') or step.get('case_id')})
            lines.append('-'*width)
        if data.get('response_steps_more'):lines+=wrapped('[!] Latest 200 response steps shown; older attempts remain in the database.',width,'warning')
    lines.total=total
    if not count:
        if needle and total:lines+=wrapped('No review items match the active filter (Esc clears).' if review else 'No response records match the active filter (Esc clears).',width)
        else:lines+=wrapped('No review items in the loaded records.' if review else 'No response receipts recorded.',width)
    lines+=wrapped('Read-only / recorded outcomes, not a live host-state check. IP expiry is not inferred. Rollback remains a separate root-only command.',width)
    return lines


def receipt_detail(data, receipt, width):
    """Read-only detail view of one public response receipt and its root rollback commands."""
    from console import wrapped, decoded
    if not isinstance(receipt, dict):
        return wrapped('No receipt selected.', width, 'dim')
    rid = str(receipt.get('id') or '--')
    state = str(receipt.get('state') or 'unknown')
    refused = receipt.get('last_state') == 'refused' and state != 'restored'
    needs = state in ('prepared', 'forward_uncertain', 'undo_running', 'undo_uncertain') or refused
    level = 'critical' if needs else 'defended' if state in ('contained', 'restored') else 'warning'
    linked = [s.get('case_id') for s in data.get('response_steps', []) if (decoded(s.get('result_json'), {}) or {}).get('undo_receipt') == receipt.get('id')]
    out = []
    out += wrapped(f"Receipt: {rid}", width, 'strong')
    out += wrapped(f"Action:  {receipt.get('action', 'unknown')} / {receipt.get('target') or 'restricted target'}", width, level)
    out += wrapped(f"State:   {state}" + (' (last rollback refused)' if refused else ''), width, level)
    out += wrapped(f"Created: {timestamp(receipt.get('time'))}   Updated: {timestamp(receipt.get('updated_at', receipt.get('time')))}", width)
    out += wrapped(f"Eligible for rollback: {'yes (rechecked on plan)' if receipt.get('eligible') and state == 'contained' else 'already restored' if state == 'restored' else 'no'}", width)
    if linked:
        out += wrapped(f"Linked case: {linked[0]} (press o to open Incident Chain)", width, 'accent')
    else:
        out += wrapped('Linked case: none in loaded snapshot window', width, 'dim')
    if receipt.get('error'):
        out += wrapped('Recorded note: ' + re.sub(r'\b[0-9a-f]{32,}\b', '[redacted]', str(receipt['error']), flags=re.I), width, 'warning')
    out += wrapped('', width)
    out += wrapped('Root-only rollback commands (read-only console cannot execute them):', width, 'strong')
    if re.fullmatch(r'[a-f0-9]{24,32}', rid):
        out += wrapped(f"  sudo python3 /opt/defense-agent/rollback.py show {rid}", width)
        if receipt.get('eligible') and state == 'contained':
            out += wrapped(f"  sudo python3 /opt/defense-agent/rollback.py plan {rid}", width, 'accent')
    else:
        out += wrapped('  Receipt ID is not a valid hex identifier.', width, 'warning')
    out += wrapped('', width)
    out += wrapped('Public projection only. Private restore metadata and administrator reasons remain root-only.', width, 'dim')
    return out
