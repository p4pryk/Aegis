#!/usr/bin/env python3
"""Summarize recorded local timings; no raw incident evidence leaves the host."""
import argparse
import json
import math
import sqlite3
import time
from pathlib import Path
from urllib.parse import quote

FIELDS=('collection_ms','model_queue_ms','model_ms','result_wait_ms','response_ms')


def stats(values,total):
    ordered=sorted(v for v in values if type(v) in (int,float) and math.isfinite(v) and v>=0)
    percentiles={name:round(ordered[math.ceil(len(ordered)*q)-1],2) if ordered else None
                 for name,q in (('p50',.5),('p95',.95),('p99',.99))}
    return {'samples':len(ordered),'missing_or_invalid':total-len(ordered),**percentiles}


def summarize(db,limit=10000,since_seconds=None,now=None):
    if type(limit) is not int or not 1<=limit<=10000:raise ValueError('Limit must be 1–10000')
    if since_seconds is not None:
        if type(since_seconds) not in (int,float) or not math.isfinite(since_seconds) or not 1<=since_seconds<=365*86400:
            raise ValueError('Window must be 1–31536000 seconds')
        cutoff=(time.time() if now is None else now)-since_seconds
        rows=db.execute('SELECT '+','.join('t.'+f for f in FIELDS)+' FROM case_timings t JOIN cases c ON c.id=t.case_id WHERE c.updated_at>=? ORDER BY t.rowid DESC LIMIT ?',(cutoff,limit)).fetchall()
        steps=db.execute("SELECT s.result_json FROM response_steps s JOIN cases c ON c.id=s.case_id WHERE s.status='executed' AND c.updated_at>=? ORDER BY s.rowid DESC LIMIT ?",(cutoff,limit)).fetchall()
    else:
        rows=db.execute('SELECT '+','.join(FIELDS)+' FROM case_timings ORDER BY rowid DESC LIMIT ?', (limit,)).fetchall()
        steps=db.execute("SELECT result_json FROM response_steps WHERE status='executed' ORDER BY rowid DESC LIMIT ?",(limit,)).fetchall()
    reactions=[]
    for (raw,) in steps:
        try:
            item=json.loads(raw)
            reactions.append(item.get('reaction_ms') if isinstance(item,dict) else None)
        except (ValueError,TypeError):reactions.append(None)
    result={'scope':'Recorded case and executed-step timings, milliseconds; different stages can have different samples. Not an SLA or proof of kernel-to-response latency.',
            'limit_per_table':limit,'case_samples':len(rows),'stages':{name:stats([r[i] for r in rows],len(rows)) for i,name in enumerate(FIELDS)},
            'reaction_from_last_evidence_ms':stats(reactions,len(steps))}
    if since_seconds is not None:result['since_seconds']=since_seconds
    return result


def format_text(report):
    head='AEGIS / RECORDED LATENCY SUMMARY (ms)'+(f" — last {report['since_seconds']:g}s" if report.get('since_seconds') is not None else '')
    lines=[head,f"Case rows: {report['case_samples']} (limit {report['limit_per_table']} per table)",'',f"{'STAGE':<32} {'SAMPLES':>7} {'MISSING':>7} {'P50':>9} {'P95':>9} {'P99':>9}"]
    fmt=lambda v:'--' if v is None else f'{v:.2f}'
    for name,row in list(report['stages'].items())+[('reaction_from_last_evidence_ms',report['reaction_from_last_evidence_ms'])]:
        lines.append(f"{name:<32} {row['samples']:>7} {row['missing_or_invalid']:>7} {fmt(row['p50']):>9} {fmt(row['p95']):>9} {fmt(row['p99']):>9}")
    lines+=['',report['scope']]
    return '\n'.join(lines)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database',default='/var/lib/defense-agent/incidents.db')
    parser.add_argument('--limit',type=int,default=10000)
    parser.add_argument('--since',type=float,metavar='SECONDS',help='Only include cases updated within the last SECONDS')
    parser.add_argument('--text',action='store_true',help='Print a human-readable summary table instead of JSON')
    args=parser.parse_args();uri='file:'+quote(str(Path(args.database).resolve()),safe='/')+'?mode=ro'
    with sqlite3.connect(uri,uri=True,timeout=2) as db:
        db.execute('PRAGMA query_only=ON')
        report=summarize(db,args.limit,since_seconds=args.since)
    print(format_text(report) if args.text else json.dumps(report,indent=2))


if __name__=='__main__':main()
