import json,pathlib,subprocess,sys,tempfile,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import console,demo_data,entities_view,html_export,insights_view,report_export,tui

NOW=1_800_000_000.0
MODES=[key for key,_ in console.VIEWS]

class ConsoleVisuals(unittest.TestCase):
    def setUp(self):self.data=demo_data.snapshot(NOW)

    def test_every_view_fills_the_frame_exactly_without_escape_sequences(self):
        for width,height in ((160,48),(124,40),(104,32),(80,24),(46,20),(32,12)):
            for mode in MODES:
                frame=console.render(self.data,width,height,mode,now=NOW)
                self.assertEqual(len(frame),height,(mode,width,height))
                self.assertTrue(all(tui.cells(line)==width for line in frame),(mode,width,height))
                self.assertNotIn('\x1b','\n'.join(frame))

    def test_empty_snapshot_and_error_state_render(self):
        for mode in MODES:
            frame=console.render({},104,32,mode,now=NOW,error=True)
            self.assertEqual(len(frame),32);self.assertIn('DATA UNAVAILABLE','\n'.join(frame))

    def test_demo_snapshot_is_deterministic_and_uses_documentation_addresses(self):
        self.assertEqual(json.dumps(self.data,sort_keys=True),json.dumps(demo_data.snapshot(NOW),sort_keys=True))
        text=json.dumps(self.data)
        for prefix in ('192.0.2.','198.51.100.','203.0.113.'):self.assertIn(prefix,text)
        self.assertEqual(len(self.data['observations']),60)

    def test_painted_segments_keep_the_plain_text(self):
        for mode in MODES:
            for line in console.render(self.data,124,40,mode,now=NOW):
                for depth in ('truecolor','256','none'):
                    self.assertEqual(tui.ANSI.sub('',tui.paint(line,'aegis',depth)),str(line))
                self.assertEqual(tui.ANSI.sub('',tui.paint(line,'mono')),str(line))

    def test_ascii_fallback_contains_only_ascii_frame_characters(self):
        frame=console.render(self.data,124,40,'insights',now=NOW)
        text='\n'.join(tui.plain(line,True) for line in frame)
        for glyph in '╭╮╰╯─│█░▁▂▃▄▅▆▇●▲◆':self.assertNotIn(glyph,text)
        self.assertTrue(all(len(tui.plain(line,True))==len(str(line)) for line in frame))

    def test_highlight_never_changes_width_and_strips_terminal_controls(self):
        for text in ('[!] 2026-01-01 10:00:00 [REVIEW REQUIRED] block_ip / 203.0.113.7','[OK] Kernel audit        LIVE','#1 -> #2 [CONTEXT ONLY] pid=1 | uid=0','[<>] done','plain'):
            self.assertEqual(sum(tui.cells(t) for t,_ in tui.highlight(text)),tui.cells(text))
        line=tui.wrap_parts([('evil\x1b[2J text','neutral')],40)[0]
        self.assertNotIn('\x1b',line);self.assertEqual(tui.cells(line),40)

    def test_wrap_parts_bounds_rows_and_keeps_pills_together(self):
        rows=tui.wrap_parts([tui.pill('REVIEW REQUIRED','critical'),(' '+'word '*30,'neutral'),('x'*90,'accent')],30,indent=2)
        self.assertTrue(all(tui.cells(row)==30 for row in rows))
        self.assertIn(' REVIEW REQUIRED ',str(rows[0]))

    def test_filter_narrows_events_and_cases_only(self):
        shown=console.narrowed(self.data,'sshd')
        self.assertTrue(shown['observations']);self.assertTrue(all(e['source']=='sshd' for e in shown['observations']))
        critical=console.narrowed(self.data,severity='critical')
        self.assertTrue(all(console.case_display(c)['level']=='critical' for c in critical['cases']))
        self.assertLess(len(critical['cases']),len(self.data['cases']))
        self.assertIs(console.narrowed(self.data),self.data)
        # The chain view always reads the complete case list.
        chain='\n'.join(console.render(self.data,124,40,'chain',now=NOW,query='no-such-text'))
        self.assertIn('RECORDED FACTS',chain)
        self.assertIn('filter',' '.join(console.render(self.data,124,40,'events',now=NOW,query='sshd')))

    def test_scroll_is_clamped_and_reported(self):
        frame=console.render(self.data,124,24,'sources',now=NOW,offset=10**6)
        self.assertEqual(frame.offset,frame.extent);self.assertGreater(frame.extent,0)
        self.assertEqual(console.render(self.data,124,24,'sources',now=NOW,offset=-5).offset,0)

    def test_help_overlay_lists_keys(self):
        text='\n'.join(console.render(self.data,124,40,'both',now=NOW,overlay=True))
        for needle in ('HELP','filter','theme','read-only'):self.assertIn(needle,text)

    def test_activity_buckets_count_only_loaded_observations(self):
        counts,worst,end=insights_view.activity(self.data,NOW,40)
        self.assertEqual(sum(counts),60);self.assertEqual(len(worst),40);self.assertEqual(end,NOW)
        self.assertEqual(insights_view.activity({},NOW,10)[0],[0]*10)
        old=insights_view.activity(self.data,NOW+86400,40)
        self.assertEqual(sum(old[0]),60);self.assertLess(old[2],NOW+1)

    def test_widgets_are_bounded(self):
        for fraction in (-1,0,.01,.5,.999,1,7):
            self.assertEqual(sum(len(t) for t,_ in tui.bar(fraction,13)),13)
        self.assertEqual(sum(len(t) for t,_ in tui.stacked([(1,'a'),(900,'b'),(0,'c'),(3,'d')],10)),10)
        self.assertEqual(len(tui.sparkline([0,1,5,2],9)),9)
        self.assertEqual(len(tui.sparkline([],4)),4)

    def test_html_export_escapes_content_and_has_no_script(self):
        self.data['observations'][0]['subject']='<script>alert(1)</script>'
        frames=[(key,label,console.render(self.data,124,40,key,now=NOW)) for key,label in console.VIEWS]
        for theme in tui.THEME_NAMES:
            page=html_export.document(frames,theme,demo=True,now=NOW)
            self.assertNotIn('<script',page);self.assertIn('&lt;script&gt;',page);self.assertIn('Synthetic demo dataset',page)
            self.assertNotIn('http://',page);self.assertNotIn('https://',page)

    def test_command_line_demo_snapshot_and_export(self):
        script=console.__file__
        text=subprocess.check_output([sys.executable,script,'--demo','--snapshot','--width','124','--height','40'],text=True)
        self.assertIn('DEFENSE AGENT',text);self.assertNotIn('\x1b',text)
        colored=subprocess.check_output([sys.executable,script,'--demo','--snapshot','--view','insights','--color','always','--width','124','--height','40'],text=True)
        self.assertIn('\x1b[',colored);self.assertIn('MODEL BUDGET',tui.ANSI.sub('',colored))
        plain=subprocess.check_output([sys.executable,script,'--demo','--snapshot','--ascii','--width','100','--height','30'],text=True)
        self.assertTrue(plain.isascii())
        with tempfile.TemporaryDirectory() as directory:
            target=pathlib.Path(directory)/'console.html'
            subprocess.check_call([sys.executable,script,'--demo','--export-html',str(target),'--width','124','--height','40'],stdout=subprocess.DEVNULL)
            page=target.read_text()
            for key,_ in console.VIEWS:self.assertIn('id="'+key+'"',page)

    def test_entities_pivot_counts_observations_and_cases_separately(self):
        rows={(r['type'],r['value']):r for r in entities_view.extract(self.data)}
        sprayer=rows[('address',demo_data.SPRAYER)]
        self.assertEqual(sprayer['cases'],2);self.assertEqual(sprayer['level'],'critical')
        self.assertEqual(sprayer['events'],sum(e['subject']==demo_data.SPRAYER for e in self.data['observations']))
        self.assertEqual(rows[('account','svc_backup')]['events'],0)
        self.assertEqual(entities_view.extract({}),[])
        self.assertEqual(entities_view.extract({'cases':[{'id':'x','evidence_json':'not json'},{'id':'y','evidence_json':'[1]'}]}),[])
        only=entities_view.lines(self.data,120,NOW,kind='path')
        self.assertTrue(only.entities);self.assertTrue(all(r['type']=='path' for r in only.entities))

    def test_selection_follows_the_cursor_and_stays_visible(self):
        ordered=[c['id'] for c in console.ordered_cases(self.data)]
        for position in range(len(ordered)):
            frame=console.render(self.data,104,24,'cases',now=NOW,cursor=position)
            self.assertEqual(frame.picked,ordered[position]);self.assertEqual(frame.items,len(ordered))
            text='\n'.join(frame);self.assertIn('▶',text);self.assertIn(ordered[position],text)
        self.assertEqual(console.render(self.data,104,24,'cases',now=NOW,cursor=99).cursor,len(ordered)-1)
        self.assertIsNone(console.render(self.data,104,24,'cases',now=NOW).picked)
        self.assertIsNone(console.render({},104,24,'cases',now=NOW,cursor=3).picked)
        last=len(entities_view.extract(self.data))-1
        frame=console.render(self.data,124,20,'entities',now=NOW,cursor=last)
        self.assertEqual(frame.picked,entities_view.extract(self.data)[last]['value']);self.assertIn('▶','\n'.join(frame))

    def test_case_sort_orders(self):
        severity=[console.case_display(c)['level'] for c in console.ordered_cases(self.data,'severity')]
        self.assertEqual(severity,sorted(severity,key=console.RANK.get))
        sizes=[len(json.loads(c['evidence_json'])['events']) for c in console.ordered_cases(self.data,'evidence')]
        self.assertEqual(sizes,sorted(sizes,reverse=True))

    def test_filter_matches_entities_named_by_evidence_and_marks_hits(self):
        shown=console.narrowed(self.data,demo_data.ATTACKER)
        self.assertEqual([c['kind'] for c in shown['cases']],['app_sql_account'])
        frame=console.render(self.data,124,40,'cases',now=NOW,query='SVC_BACKUP')
        hits=[text for line in frame for text,style in tui.rich(line) if style=='match']
        self.assertTrue(hits);self.assertTrue(all(h.lower()=='svc_backup' for h in hits))
        self.assertTrue(all(tui.cells(line)==124 for line in frame))

    def test_tab_spans_match_the_rendered_tab_row(self):
        for width in (160,124,104,80,46):
            for mode in MODES:
                frame=console.render(self.data,width,32,mode,now=NOW)
                self.assertEqual({key for _,_,key in frame.tabs},set(MODES))
                for start,end,key in frame.tabs:
                    label=dict(console.VIEWS)[key]
                    if end<=width and key==mode:self.assertIn(label,str(frame[frame.tab_row])[start:end])

    def test_tactic_grouping_counts_each_event_once(self):
        counts=dict((label,count) for label,count,_ in insights_view.tactics(self.data))
        self.assertEqual(set(counts),{label for label,_ in insights_view.TACTICS})
        self.assertEqual(insights_view.tactics({}),[(label,0,'accent') for label,_ in insights_view.TACTICS])
        doubled=dict(self.data,observations=self.data['observations']*2)
        self.assertEqual(dict((l,c) for l,c,_ in insights_view.tactics(doubled)),counts)

    def test_markdown_report_escapes_and_redacts(self):
        case=self.data['cases'][0];analysis=json.loads(case['analysis_json'])
        analysis['summary']='<img src=x> | pipe `tick` '+'a'*32+' \x1b[2J';case['analysis_json']=json.dumps(analysis)
        text=report_export.markdown(self.data,NOW,demo=True)
        self.assertIn('Synthetic demo dataset',text);self.assertIn('## Cases (6)',text);self.assertIn('## Recurring entities',text)
        import re
        # Evidence text is reproduced verbatim only inside fenced blocks, which cannot be closed from within.
        prose=re.sub(r'```text\n.*?\n```','',text,flags=re.S)
        self.assertNotIn('<img',prose);self.assertNotIn('```',prose);self.assertNotIn('a'*32,text);self.assertNotIn('\x1b',text);self.assertIn('\\| pipe',text)
        single=report_export.markdown(self.data,NOW,case_id=case['id'])
        self.assertIn('## Cases (1)',single);self.assertNotIn('## Response receipts',single);self.assertIn('not a live host-state check',single)

    def test_command_line_report_and_snapshot_round_trip(self):
        script=console.__file__
        with tempfile.TemporaryDirectory() as directory:
            report=pathlib.Path(directory)/'report.md';saved=pathlib.Path(directory)/'snapshot.json'
            subprocess.check_call([sys.executable,script,'--demo','--export-report',str(report),'--save-snapshot',str(saved)],stdout=subprocess.DEVNULL)
            self.assertIn('# AEGIS incident report',report.read_text())
            self.assertEqual(report.stat().st_mode&0o777,0o600);self.assertEqual(saved.stat().st_mode&0o777,0o600)
            text=subprocess.check_output([sys.executable,script,'--data-file',str(saved),'--snapshot','--entities','--width','120'],text=True)
            self.assertIn('ENTITIES',text);self.assertIn(demo_data.SPRAYER,text)
            missing=subprocess.run([sys.executable,script,'--database',str(pathlib.Path(directory)/'none.db'),'--export-report',str(report)],capture_output=True,text=True)
            self.assertNotEqual(missing.returncode,0);self.assertIn('nothing was written',missing.stderr)

    def test_changes_between_snapshots_are_listed_and_framed(self):
        import compare_view
        old=demo_data.earlier(NOW);found=compare_view.changes(old,self.data)
        tags=[row['tag'] for row in found]
        for tag in ('NEW CASE','ASSESSMENT','COLLECTOR','RESPONSE','REVIEW','EVIDENCE','NEW ENTITY'):self.assertIn(tag,tags)
        self.assertEqual(compare_view.changes(self.data,self.data),[])
        gone=[row for row in compare_view.changes(self.data,old) if row['tag']=='NOT LOADED']
        self.assertEqual(len(gone),2);self.assertIn('not a resolution',gone[0]['text'])
        levels=[compare_view.RANK[row['level']] for row in found];self.assertEqual(levels,sorted(levels))
        for width,height in ((124,40),(80,24),(46,20)):
            frame=console.render(self.data,width,height,'both',now=NOW,overlay='changes',baseline=old)
            self.assertEqual(len(frame),height);self.assertTrue(all(tui.cells(line)==width for line in frame))
        self.assertIn('CHANGES','\n'.join(console.render(self.data,124,40,'both',now=NOW,overlay='changes',baseline=old)))
        self.assertIn('No earlier snapshot','\n'.join(console.render(self.data,124,40,'both',now=NOW,overlay='changes')))
        self.assertIn('No recorded differences','\n'.join(compare_view.lines(self.data,self.data,100)))
        self.assertIsInstance(compare_view.changes({'cases':[{'id':'x'}]},{'sensor_health':{'sources':['bad']},'responses':[None]}),list)

    def test_related_cases_share_an_entity_and_are_context_only(self):
        cases=self.data['cases'];pairs=entities_view.related(self.data,cases[0])
        self.assertEqual([(other['kind'],shared) for other,shared in pairs],[('ssh_threshold',[('account','admin')])])
        self.assertEqual(entities_view.related({'cases':[cases[0]]},cases[0]),[])
        text='\n'.join(console.chain_lines(self.data,110,cases[0]['id']))
        self.assertIn('RELATED CASES',text);self.assertIn('not an evidence link',text);self.assertIn(cases[1]['id'],text)
        self.assertNotIn('RELATED CASES','\n'.join(console.chain_lines({'cases':[cases[0]]},110)))

    def test_entity_csv_neutralises_formula_cells(self):
        import csv,io
        data={'observations':[{'time':NOW,'kind':'ssh_auth_failure','subject':'=cmd|x'},{'time':NOW,'kind':'ssh_auth_failure','subject':'203.0.113.9'}]}
        rows=list(csv.reader(io.StringIO(entities_view.csv_text(data))))
        self.assertEqual(rows[0],['type','entity','observations','cases','worst_level','last_seen_utc'])
        values={row[1] for row in rows[1:]};self.assertIn("'=cmd|x",values);self.assertIn('203.0.113.9',values)
        self.assertEqual(len(list(csv.reader(io.StringIO(entities_view.csv_text(self.data)))))-1,len(entities_view.extract(self.data)))

    def test_health_check_exit_codes(self):
        self.assertEqual(console.health_check({},NOW,True)[0],2)
        self.assertEqual(console.health_check({},NOW)[0],2)
        code,text=console.health_check(self.data,NOW);self.assertEqual(code,1)
        for word in ('requiring review','App backend GAP','unconfirmed'):self.assertIn(word,text)
        quiet=dict(self.data,review_cases=[],responses=[]);quiet['sensor_health']=dict(quiet['sensor_health'],sources=[dict(s,status='LIVE') for s in quiet['sensor_health']['sources']])
        code,text=console.health_check(quiet,NOW);self.assertEqual(code,0);self.assertTrue(text.startswith('AEGIS OK'))
        self.assertEqual(console.health_check(quiet,NOW+60)[0],2)

    def test_cli_check_compare_and_entity_export(self):
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            old=pathlib.Path(folder)/'old.json';old.write_text(json.dumps(demo_data.earlier(NOW)))
            table=pathlib.Path(folder)/'entities.csv'
            done=subprocess.run([sys.executable,script,'--demo','--check'],capture_output=True,text=True)
            self.assertEqual(done.returncode,1);self.assertTrue(done.stdout.startswith('AEGIS ATTENTION'))
            done=subprocess.run([sys.executable,script,'--data-file',str(old)+'.missing','--check'],capture_output=True,text=True)
            self.assertEqual(done.returncode,2)
            done=subprocess.run([sys.executable,script,'--demo','--compare',str(old),'--snapshot','--width','100'],capture_output=True,text=True)
            self.assertEqual(done.returncode,0);self.assertIn('NEW CASE',done.stdout);self.assertNotIn('\x1b',done.stdout)
            done=subprocess.run([sys.executable,script,'--demo','--compare',str(old)+'.missing','--snapshot'],capture_output=True,text=True)
            self.assertNotEqual(done.returncode,0);self.assertNotIn('Traceback',done.stderr)
            done=subprocess.run([sys.executable,script,'--demo','--export-entities',str(table)],capture_output=True,text=True)
            self.assertEqual(done.returncode,0);self.assertEqual(table.stat().st_mode&0o777,0o600);self.assertIn('203.0.113.77',table.read_text())

    def test_timeline_places_every_case_event_in_recorded_order(self):
        import timeline_view
        lanes,merged=timeline_view.gather(self.data)
        self.assertEqual(len(lanes),6);self.assertEqual([lane['tag'] for lane in lanes],list('ABCDEF'))
        self.assertEqual(len(merged),sum(len(json.loads(c['evidence_json'])['events']) for c in self.data['cases']))
        self.assertEqual([row[0] for row in merged],sorted(row[0] for row in merged))
        for width in (60,100,124):
            self.assertTrue(all(tui.cells(line)==width for line in timeline_view.lines(self.data,width)),width)
        text='\n'.join(timeline_view.lines(self.data,110))
        self.assertIn('CASE LANES',text);self.assertIn('not an evidence link',text)
        self.assertIn('No case evidence','\n'.join(timeline_view.lines({},80)))
        self.assertIn('No case evidence','\n'.join(timeline_view.lines({'cases':[{'id':'x','evidence_json':'{"events":[{"event_time":"bad"},7]}'}]},80)))
        for width,height in ((124,40),(46,20)):
            frame=console.render(self.data,width,height,'both',now=NOW,overlay='timeline')
            self.assertEqual(len(frame),height);self.assertTrue(all(tui.cells(line)==width for line in frame))
        self.assertEqual(timeline_view.duration(59),'59s');self.assertEqual(timeline_view.duration(125),'2m 05s');self.assertEqual(timeline_view.duration(7260),'2h 01m')

    def test_event_selection_and_detail_show_recorded_fields(self):
        events=console.ordered_events(self.data)
        for width in (124,60):
            frame=console.render(self.data,width,40,'events',now=NOW,cursor=3)
            self.assertIs(frame.picked,events[3]);self.assertEqual(frame.items,len(events));self.assertIn('▶','\n'.join(frame))
            self.assertEqual(console.render(self.data,width,40,'events',now=NOW,cursor=999).cursor,len(events)-1)
        self.assertIsNone(console.render(self.data,124,40,'events',now=NOW).picked)
        last=console.render(self.data,124,24,'events',now=NOW,cursor=len(events)-1)
        self.assertIn('▶','\n'.join(last));self.assertGreater(last.offset,0)
        event={'time':NOW,'source':'sshd','kind':'ssh_auth_failure','subject':demo_data.SPRAYER,'description':'<b>x</b> '+'a'*40,'id':'e1','extra':5,'nested':{'a':1}}
        text='\n'.join(console.event_detail(self.data,event,100))
        for word in ('time (UTC)','sshd','ssh_auth_failure',demo_data.SPRAYER,'[identifier redacted]','extra','CASES NAMING THIS SUBJECT','SSH authentication activity'):self.assertIn(word,text)
        self.assertNotIn('nested',text)
        self.assertIn('No loaded case names','\n'.join(console.event_detail(self.data,{},100)))
        frame=console.render(self.data,124,40,'events',now=NOW,overlay='event',detail=event)
        self.assertEqual(len(frame),40);self.assertIn('recorded observation','\n'.join(frame))

    def test_pinned_cases_sort_first_and_are_marked(self):
        ids=[c['id'] for c in console.ordered_cases(self.data)]
        self.assertEqual([c['id'] for c in console.ordered_cases(self.data,'recent',{ids[4]})],[ids[4]]+ids[:4]+ids[5:])
        self.assertEqual([c['id'] for c in console.ordered_cases(self.data,'recent',{'unknown'})],ids)
        frame=console.render(self.data,124,40,'cases',now=NOW,cursor=0,pins={ids[4]})
        self.assertEqual(frame.picked,ids[4]);text='\n'.join(frame);self.assertIn('★',text);self.assertIn('Pinned',text)
        self.assertNotIn('★','\n'.join(console.render(self.data,124,40,'cases',now=NOW,cursor=0)))
        self.assertNotIn('★','\n'.join(tui.plain(line,True) for line in frame))

    def test_change_records_are_single_lines_and_json_ready(self):
        import compare_view
        rows=compare_view.changes(demo_data.earlier(NOW),self.data)
        for row in rows:
            line,record=console.change_record(row,NOW)
            self.assertNotIn('\n',line);self.assertTrue(line.startswith('2027-01-15T08:00:00Z '));json.dumps(record)
            self.assertEqual(record['level'],row['level']);self.assertEqual('case' in record,bool(row['case']))
        self.assertIn('new_case',{console.change_record(row,NOW)[1]['change'] for row in rows})

    def test_report_lists_related_cases_and_changes(self):
        text=report_export.markdown(self.data,NOW,baseline=demo_data.earlier(NOW))
        self.assertIn('Related (context only)',text);self.assertIn('## Changes since',text);self.assertIn('**NEW CASE**',text)
        self.assertNotIn('## Changes since',report_export.markdown(self.data,NOW))
        self.assertNotIn('## Changes since',report_export.markdown(self.data,NOW,case_id=self.data['cases'][0]['id'],baseline=demo_data.earlier(NOW)))

    def test_cli_json_timeline_and_follow(self):
        import signal
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            old=pathlib.Path(folder)/'old.json';old.write_text(json.dumps(demo_data.earlier(NOW)))
            done=subprocess.run([sys.executable,script,'--demo','--check','--json'],capture_output=True,text=True)
            self.assertEqual(done.returncode,1);self.assertEqual(json.loads(done.stdout)['status'],'attention')
            done=subprocess.run([sys.executable,script,'--demo','--compare',str(old),'--snapshot','--json'],capture_output=True,text=True)
            self.assertIn('new_case',{row['change'] for row in json.loads(done.stdout)})
            done=subprocess.run([sys.executable,script,'--demo','--snapshot','--timeline','--width','100'],capture_output=True,text=True)
            self.assertEqual(done.returncode,0);self.assertIn('RECORDED ORDER',done.stdout)
            child=subprocess.Popen([sys.executable,script,'--demo','--compare',str(old),'--follow','--json'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                first=json.loads(child.stdout.readline());self.assertIn('change',first);self.assertIn('level',first)
                child.send_signal(signal.SIGTERM);_,errors=child.communicate(timeout=10)
            finally:
                if child.poll() is None:child.kill()
            self.assertEqual(child.returncode,0);self.assertNotIn('Traceback',errors)

    def test_find_reports_every_place_a_text_is_mentioned(self):
        lines,hits=console.find_lines(self.data,demo_data.ATTACKER,100);text='\n'.join(lines)
        self.assertGreaterEqual(hits,3);self.assertTrue(all(tui.cells(line)==100 for line in lines))
        for word in ('CASES','ENTITIES','EVENTS','RESPONSE RECEIPTS','SQL injection account chain','block_ip','not evidence of absence'):self.assertIn(word,text)
        self.assertEqual(console.find_lines(self.data,'no-such-text-anywhere',100)[1],0)
        self.assertEqual(console.find_lines(self.data,'  ',100)[1],0);self.assertEqual(console.find_lines({},'x',100)[1],0)
        script=str(pathlib.Path(console.__file__))
        done=subprocess.run([sys.executable,script,'--demo','--find','svc_backup','--width','100'],capture_output=True,text=True)
        self.assertEqual(done.returncode,0);self.assertIn('quarantine_account',done.stdout);self.assertNotIn('\x1b',done.stdout)
        self.assertEqual(subprocess.run([sys.executable,script,'--demo','--find','no-such-text'],capture_output=True).returncode,1)
        self.assertEqual(subprocess.run([sys.executable,script,'--database','/nonexistent/x.db','--find','a'],capture_output=True).returncode,2)

    def test_snapshot_schema_keeps_well_formed_data_and_drops_the_rest(self):
        import random,snapshot_schema
        def canon(value):
            if isinstance(value,dict):return {k:canon(v) for k,v in value.items() if v is not None}
            if isinstance(value,list):return [canon(v) for v in value]
            if isinstance(value,str) and value[:1] in '{[':
                try:return canon(json.loads(value))
                except ValueError:return value
            return value
        for data in (self.data,demo_data.earlier(NOW),dict(self.data,correlation_overload={'time':NOW-5,'rejections':3})):
            self.assertEqual(canon(snapshot_schema.normalize(data)),canon(data))
        for bad in (None,[],'x',5):self.assertEqual(snapshot_schema.normalize(bad),{})
        cleaned=snapshot_schema.normalize({'cases':[{'id':'a','updated_at':'soon','evidence_json':'{"events":[{"event_id":"e","event_time":1e99,"kind":"k"},{"event_id":"f","event_time":5,"kind":"k","details":[1]}],"edges":"x"}','analysis_json':'not json','result_json':'[3,{"action":"text"}]'},{'kind':'no id'},7],
                                           'observations':[{'time':float('nan'),'subject':{'a':1}},None],'sensor_health':{'sources':[{'name':'S'},{'name':'T','status':'LIVE','pending':'many'}],'time':[]},'heartbeat':'up','model_health':{'cap':'forty','status':7}})
        case=cleaned['cases'][0];evidence=json.loads(case['evidence_json'])
        self.assertEqual(len(cleaned['cases']),1);self.assertEqual(case['updated_at'],0)
        self.assertEqual([e['event_id'] for e in evidence['events']],['f']);self.assertEqual(evidence['events'][0]['details'],{});self.assertEqual(evidence['edges'],[])
        self.assertEqual(json.loads(case['analysis_json']),{});self.assertEqual(json.loads(case['result_json']),[{}])
        self.assertEqual(cleaned['observations'],[{'time':0,'source':'--','kind':'unknown','subject':'--','description':''}])
        self.assertEqual(cleaned['sensor_health'],{'sources':[{'name':'T','status':'LIVE'}]});self.assertNotIn('heartbeat',cleaned)
        self.assertEqual(cleaned['model_health'],{'status':'7'})
        junk=[None,'',0,-1,1e308,float('nan'),'x'*300,[],{},[None],{'a':None},'\x1b[31m\n','{"events":"no"}','[1,2]','not json',True,{'events':[None,5,{'event_time':'x'}]}]
        def mutate(value,rng):
            if rng.random()<.07:return rng.choice(junk)
            if isinstance(value,dict):return {k:mutate(v,rng) for k,v in value.items() if rng.random()>.04}
            if isinstance(value,list):return [mutate(v,rng) for v in value if rng.random()>.04]
            if isinstance(value,str) and value[:1] in ('{','[') and rng.random()<.5:return json.dumps(mutate(json.loads(value),rng))
            return value
        for seed in range(25):
            rng=random.Random(seed);data=snapshot_schema.normalize(mutate(demo_data.snapshot(NOW),rng));old=snapshot_schema.normalize(mutate(demo_data.earlier(NOW),rng))
            for mode in MODES:self.assertEqual(len(console.render(data,100,30,mode,now=NOW,cursor=2,query='a',pins={'x'})),30,(seed,mode))
            for overlay in ('changes','timeline','event',True):self.assertEqual(len(console.render(data,100,30,'both',now=NOW,overlay=overlay,baseline=old,detail={})),30,(seed,overlay))
            for mode in ('chain','sources','insights','entities','queue','responses','review'):console.report(data,100,mode,None,None,NOW)
            report_export.markdown(data,NOW,baseline=old);console.health_check(data,NOW);console.find_lines(data,'a',90);entities_view.csv_text(data)

    def test_cli_survives_a_damaged_snapshot_file(self):
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            damaged=pathlib.Path(folder)/'damaged.json'
            damaged.write_text(json.dumps({'cases':[{'id':5,'evidence_json':'{"events":[1,{"event_id":"e","event_time":"x"}]}'},'x'],'observations':'none','sensor_health':{'sources':[3,{'name':'A','status':None}]},'responses':[{'action':{'a':1},'updated_at':'never'}],'heartbeat':[1]}))
            for extra in (['--snapshot'],['--snapshot','--view','cases'],['--snapshot','--sources'],['--snapshot','--responses'],['--snapshot','--timeline'],['--snapshot','--entities'],['--find','a'],['--check'],['--compare',str(damaged),'--snapshot'],['--export-report',str(pathlib.Path(folder)/'r.md')]):
                done=subprocess.run([sys.executable,script,'--data-file',str(damaged),'--width','100','--height','30']+extra,capture_output=True,text=True)
                self.assertNotIn('Traceback',done.stderr,extra);self.assertIn(done.returncode,(0,1,2),extra)
            listed=pathlib.Path(folder)/'list.json';listed.write_text('[1,2]')
            done=subprocess.run([sys.executable,script,'--data-file',str(listed),'--snapshot','--width','100'],capture_output=True,text=True)
            self.assertEqual(done.returncode,0);self.assertIn('DATA UNAVAILABLE',done.stdout)

    def test_screen_rows_map_back_to_selectable_items(self):
        for mode in ('events','cases','entities'):
            for cursor in (0,4):
                frame=console.render(self.data,124,30,mode,now=NOW,cursor=cursor)
                hits=[console.item_at(frame,row) for row in range(len(frame))]
                marked=next(row for row,line in enumerate(frame) if '▶' in line)
                self.assertEqual(hits[marked],frame.cursor,(mode,cursor))
                found=[hit for hit in hits if hit is not None];self.assertEqual(found,sorted(found));self.assertGreaterEqual(len(set(found)),2)
                self.assertTrue(all(hit is None for hit in hits[:frame.origin]+hits[-3:]))
        last=console.render(self.data,124,24,'events',now=NOW,cursor=59)
        self.assertEqual(console.item_at(last,next(row for row,line in enumerate(last) if '▶' in line)),59)
        for frame in (console.render(self.data,124,30,'both',now=NOW),console.render(self.data,124,30,'cases',now=NOW,cursor=0,overlay=True),console.render(self.data,30,10,'cases',now=NOW,cursor=0)):
            self.assertTrue(all(console.item_at(frame,row) is None for row in range(len(frame))))

    def test_saved_snapshot_is_shown_as_recorded_and_labelled(self):
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            saved=pathlib.Path(folder)/'saved.json';saved.write_text(json.dumps(self.data))
            run=lambda *extra:subprocess.run([sys.executable,script,'--data-file',str(saved),'--width','124','--height','40']+list(extra),capture_output=True,text=True)
            frame=run('--snapshot').stdout
            self.assertIn('AGENT ONLINE',frame);self.assertNotIn('CHECK AGENT',frame);self.assertIn('saved snapshot · 2027-01-15 08:00:00 UTC',frame)
            sources=run('--snapshot','--sources').stdout
            self.assertIn('LAGGING',sources);self.assertNotIn('Core health expired',sources);self.assertIn('not a live view',sources)
            check=run('--check');self.assertEqual(check.returncode,1);self.assertIn('saved snapshot',check.stdout)
            bare=pathlib.Path(folder)/'bare.json';bare.write_text(json.dumps({'cases':self.data['cases']}))
            text=subprocess.run([sys.executable,script,'--data-file',str(bare),'--snapshot','--width','124','--height','40'],capture_output=True,text=True).stdout
            self.assertIn('CHECK AGENT',text);self.assertNotIn('saved snapshot',text)

    def test_footer_shows_view_keys_and_always_keeps_help_and_quit(self):
        for mode in MODES:
            for width in (160,124,100,80,60,46,34):
                keys=console.footer_keys(width,mode)
                self.assertEqual(keys[-2:],[('?','help'),('q','quit')],(mode,width))
                row=str(console.footer(width,mode=mode)[1]);self.assertEqual(tui.cells(row),width)
                self.assertIn(' q  quit',row,(mode,width))
        self.assertIn(('x','pin'),console.footer_keys(124,'cases'));self.assertNotIn(('x','pin'),console.footer_keys(124,'events'))
        self.assertIn(('Esc','close'),console.footer_keys(124,'overlay'))
        self.assertIn('Esc','\n'.join(console.render(self.data,124,40,'cases',now=NOW,overlay='timeline')[-1:]))
        self.assertLess(len(console.footer_keys(124,'cases','a long note in the footer corner')),len(console.footer_keys(200,'cases')))

    def test_since_last_compares_with_the_previous_run_and_then_replaces_the_file(self):
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            kept=pathlib.Path(folder)/'last.json'
            run=lambda *extra:subprocess.run([sys.executable,script,'--demo','--since-last',str(kept),'--snapshot','--width','110']+list(extra),capture_output=True,text=True)
            first=run();self.assertEqual(first.returncode,0);self.assertIn('No earlier snapshot',first.stdout);self.assertNotIn('NEW CASE',first.stdout)
            self.assertEqual(kept.stat().st_mode&0o777,0o600);self.assertEqual(len(json.loads(kept.read_text())['cases']),6)
            kept.write_text(json.dumps(demo_data.earlier(NOW)))
            second=run();self.assertIn('NEW CASE',second.stdout);self.assertEqual(len(json.loads(kept.read_text())['cases']),6)
            self.assertIn('No recorded differences',run().stdout)
            kept.write_text(json.dumps(demo_data.earlier(NOW)));self.assertIn('new_case',{row['change'] for row in json.loads(run('--json').stdout)})
            kept.write_text('{broken');damaged=run()
            self.assertNotEqual(damaged.returncode,0);self.assertIn('left unchanged',damaged.stderr);self.assertEqual(kept.read_text(),'{broken')

    def test_one_read_is_split_into_single_keys(self):
        self.assertEqual(console.split_keys(b'jj\x1b[A\x1b[5~q'),[b'j',b'j',b'\x1b[A',b'\x1b[5~',b'q'])
        self.assertEqual(console.split_keys(b'\x1b[<65;10;10M\x1b[<0;3;4m\x1bOA\x1b'),[b'\x1b[<65;10;10M',b'\x1b[<0;3;4m',b'\x1bOA',b'\x1b'])
        self.assertEqual(console.split_keys('aż€😀\r'.encode()),['a'.encode(),'ż'.encode(),'€'.encode(),'😀'.encode(),b'\r'])
        self.assertEqual(console.split_keys(b''),[]);self.assertEqual(console.split_keys(b'\x1b['),[b'\x1b['])
        for key in console.split_keys(b'\x1b[B\x1bOB\t\x1b[Z\x1bOH\x1bOF\x1b[1~\x1b[4~'):self.assertIn(key,console.KEYMAP)

    def test_write_private_is_atomic_enforces_0600_and_refuses_symlinks(self):
        import os
        with tempfile.TemporaryDirectory() as folder:
            target=pathlib.Path(folder)/'state.json';target.write_text('old');os.chmod(target,0o644)
            console.write_private(target,'{"ok":true}',quiet=True)
            self.assertEqual(target.read_text(),'{"ok":true}')
            self.assertEqual(target.stat().st_mode&0o777,0o600)
            self.assertEqual(list(pathlib.Path(folder).iterdir()),[target])
            victim=pathlib.Path(folder)/'victim.txt';victim.write_text('keep')
            link=pathlib.Path(folder)/'link.json';link.symlink_to(victim)
            with self.assertRaises(OSError):console.write_private(link,'overwrite',quiet=True)
            self.assertEqual(victim.read_text(),'keep')

    def test_since_last_json_first_run_follow_and_report_update(self):
        import signal
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            kept=pathlib.Path(folder)/'last.json';rep=pathlib.Path(folder)/'report.md'
            first=subprocess.run([sys.executable,script,'--demo','--since-last',str(kept),'--snapshot','--json'],capture_output=True,text=True)
            self.assertEqual(first.returncode,0);self.assertEqual(json.loads(first.stdout),[])
            self.assertEqual(kept.stat().st_mode&0o777,0o600)
            kept.write_text(json.dumps(demo_data.earlier(NOW)))
            done=subprocess.run([sys.executable,script,'--demo','--since-last',str(kept),'--export-report',str(rep)],capture_output=True,text=True)
            self.assertEqual(done.returncode,0);self.assertIn('## Changes since',rep.read_text())
            self.assertEqual(len(json.loads(kept.read_text())['cases']),6)
            kept.write_text(json.dumps(demo_data.earlier(NOW)))
            child=subprocess.Popen([sys.executable,script,'--demo','--since-last',str(kept),'--follow','--json'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                first_line=json.loads(child.stdout.readline());self.assertIn('change',first_line)
                child.send_signal(signal.SIGTERM);_,errors=child.communicate(timeout=10)
            finally:
                if child.poll() is None:child.kill()
            self.assertEqual(child.returncode,0);self.assertNotIn('Traceback',errors)
            self.assertEqual(len(json.loads(kept.read_text())['cases']),6)

    def test_operational_changes_cover_policy_model_worker_storage_and_audit_loss(self):
        import compare_view,copy
        old=demo_data.snapshot(NOW);new=copy.deepcopy(old)
        # Normal IDLE <-> ANALYZING transitions do not spam operational alerts.
        new['model_health']['status']='IDLE'
        self.assertEqual(compare_view.changes(old,new),[])
        new['heartbeat']['response_mode']='observe'
        new['model_health']['status']='CLOCK SKEW'
        new['response_worker']['status']='stopped'
        new['storage_health']['pressure']=True
        new['sensor_health']['audit']['lost']=3
        new['sensor_health']['audit_spool']['dropped']=2
        new['sensor_health']['audit_spool']['stream_gaps']=1
        new['sensor_health']['audit_spool']['io_error_pending']=True
        new['correlation_overload']={'time':NOW,'rejections':4}
        found=compare_view.changes(old,new);tags={row['tag'] for row in found}
        for tag in ('POLICY','MODEL','WORKER','STORAGE','AUDIT LOSS'):self.assertIn(tag,tags)
        self.assertGreaterEqual(sum(row['tag']=='AUDIT LOSS' for row in found),4)

    def test_drilldown_selection_in_responses_review_queue_changes_and_review_chain_fallback(self):
        old=demo_data.earlier(NOW)
        for mode in ('responses','review','queue'):
            frame=console.render(self.data,124,30,mode,now=NOW,cursor=0)
            self.assertGreaterEqual(frame.items,1);self.assertIsInstance(frame.picked,dict)
            self.assertIn('▶','\n'.join(frame))
            marked=next(row for row,line in enumerate(frame) if '▶' in line)
            self.assertEqual(console.item_at(frame,marked),0,mode)
            self.assertTrue(all(tui.cells(line)==124 for line in frame))
        changes_frame=console.render(self.data,124,30,'both',now=NOW,overlay='changes',baseline=old,cursor=0)
        self.assertGreaterEqual(changes_frame.items,1);self.assertIsInstance(changes_frame.picked,dict)
        marked=next(row for row,line in enumerate(changes_frame) if '▶' in line)
        self.assertEqual(console.item_at(changes_frame,marked),0)
        # Chain view sets frame.picked immediately and falls back to review_cases when absent from recent cases.
        chain_frame=console.render(self.data,124,30,'chain',now=NOW)
        self.assertEqual(chain_frame.picked,console.ordered_cases(self.data)[0]['id'])
        extra_case=dict(self.data['cases'][0],id='reviewonly1234567890abcd',status='review_required')
        offline=dict(self.data,cases=[],review_cases=[extra_case])
        self.assertIn('RECORDED FACTS','\n'.join(console.chain_lines(offline,100,extra_case['id'])))
        fallback_frame=console.render(offline,124,30,'chain',now=NOW,case_id=extra_case['id'])
        self.assertEqual(fallback_frame.picked,extra_case['id']);self.assertIn('review','\n'.join(fallback_frame))

    def test_health_check_covers_model_state_audit_lost_and_json_reasons(self):
        import copy
        quiet=copy.deepcopy(self.data)
        quiet['review_cases']=[];quiet['responses']=[]
        quiet['sensor_health']['sources']=[dict(s,status='LIVE') for s in quiet['sensor_health']['sources']]
        self.assertEqual(console.health_check(quiet,NOW)[0],0)
        quiet['model_health']['status']='WAITING FOR MODEL'
        self.assertEqual(console.health_check(quiet,NOW)[0],0)
        for bad_state in ('CLOCK SKEW','BUDGET EXHAUSTED','RESPONSE BUDGET RESERVED','MODEL UNAVAILABLE'):
            m=copy.deepcopy(quiet);m['model_health']['status']=bad_state
            code,text=console.health_check(m,NOW);self.assertEqual(code,1,bad_state);self.assertIn(bad_state,text)
        lost=copy.deepcopy(quiet);lost['sensor_health']['audit']['lost']=2
        code,text=console.health_check(lost,NOW);self.assertEqual(code,1);self.assertIn('audit records lost',text)
        script=str(pathlib.Path(console.__file__))
        done=subprocess.run([sys.executable,script,'--demo','--check','--json'],capture_output=True,text=True)
        payload=json.loads(done.stdout);self.assertEqual(done.returncode,1)
        self.assertTrue(payload['reasons']);self.assertEqual(payload['model_status'],'ANALYZING');self.assertEqual(payload['worker_status'],'WORKER ONLINE')

    def test_find_json_and_extended_case_search(self):
        script=str(pathlib.Path(console.__file__))
        done=subprocess.run([sys.executable,script,'--demo','--find',demo_data.ATTACKER,'--json'],capture_output=True,text=True)
        self.assertEqual(done.returncode,0);payload=json.loads(done.stdout)
        self.assertGreaterEqual(payload['hits'],3);self.assertTrue(payload['cases']);self.assertTrue(payload['responses']);self.assertIn('not evidence of absence',payload['scope'])
        miss=subprocess.run([sys.executable,script,'--demo','--find','no-such-value','--json'],capture_output=True,text=True)
        self.assertEqual(miss.returncode,1);self.assertEqual(json.loads(miss.stdout)['hits'],0)
        err=subprocess.run([sys.executable,script,'--database','/nonexistent/x.db','--find','a','--json'],capture_output=True,text=True)
        self.assertEqual(err.returncode,2);self.assertIn('error',json.loads(err.stdout))
        # Extended case_text matches summary and evidence detail fields like crontab and useradd.
        self.assertTrue(console.narrowed(self.data,'crontab')['cases'])
        self.assertTrue(console.narrowed(self.data,'useradd')['cases'])

    def test_insights_scroll_indicator_overview_filter_counts_and_back_footer(self):
        small=console.render(self.data,80,24,'insights',now=NOW)
        self.assertIn('Rows 1–','\n'.join(small));self.assertGreater(small.extent,0)
        self.assertTrue(all(tui.cells(line)==80 for line in small))
        ov=console.render(self.data,124,40,'both',now=NOW,query='sshd')
        ov_text='\n'.join(ov);self.assertIn('Events',ov_text);self.assertIn('/60',ov_text)
        self.assertIn(('Bksp','back'),console.footer_keys(124,'chain',can_back=True))
        self.assertNotIn(('Bksp','back'),console.footer_keys(124,'chain',can_back=False))
        self.assertNotIn(('Bksp','back'),console.footer_keys(124,'overlay',can_back=True))

    def test_live_pty_drilldown_back_navigation_copy_and_overlay_isolation(self):
        import os,pty,select,time
        script=str(pathlib.Path(console.__file__))
        master,slave=pty.openpty()
        try:
            proc=subprocess.Popen([sys.executable,script,'--demo','--width','110','--height','30'],stdin=slave,stdout=slave,stderr=subprocess.PIPE)
            os.close(slave);slave=-1
            def drain(wait=0.35):
                chunks=[];deadline=time.monotonic()+wait
                while time.monotonic()<deadline:
                    ready,_,_=select.select([master],[],[],max(0.02,deadline-time.monotonic()))
                    if not ready:break
                    try:data=os.read(master,65536)
                    except OSError:break
                    if not data:break
                    chunks.append(data)
                return b''.join(chunks)
            def send(keys,wait=0.35):
                os.write(master,keys);return drain(wait)
            first=drain(0.6);self.assertIn(b'DEFENSE AGENT',first)
            # Cases -> Enter -> Chain -> copy -> Backspace returns to Cases.
            out=send(b'3');self.assertIn(b'ASSESSMENT / RESPONSE',out)
            out=send(b'\r');self.assertIn(b'INCIDENT CHAIN',out);self.assertIn(b'Bksp',out)
            out=send(b'y');self.assertIn(b'\x1b]52;c;',out)
            out=send(b'\x7f');self.assertIn(b'ASSESSMENT / RESPONSE',out)
            # Review -> select review case -> Enter -> Chain -> Backspace.
            out=send(b'7');self.assertIn(b'REVIEW REQUIRED',out)
            out=send(b'j\r');self.assertIn(b'INCIDENT CHAIN',out)
            out=send(b'\x7f');self.assertIn(b'REVIEW REQUIRED',out)
            # Queue -> Enter -> Chain -> Backspace.
            out=send(b'8');self.assertIn(b'ANALYSIS QUEUE',out)
            out=send(b'\r');self.assertIn(b'INCIDENT CHAIN',out)
            out=send(b'\x7f');self.assertIn(b'ANALYSIS QUEUE',out)
            # Changes overlay: row 0 is REVIEW (critical) -> Review view; Backspace -> c -> row 1 (NEW CASE) -> Chain.
            out=send(b'c');self.assertIn(b'CHANGES',out)
            out=send(b'\r');self.assertIn(b'REVIEW REQUIRED',out)
            out=send(b'\x7f');self.assertIn(b'ANALYSIS QUEUE',out)
            out=send(b'c');self.assertIn(b'CHANGES',out)
            out=send(b'j\r');self.assertIn(b'INCIDENT CHAIN',out)
            # Help overlay ignores 'n' and closes cleanly on Esc; 'q' exits cleanly.
            out=send(b'?');self.assertIn(b'HELP',out)
            send(b'n\x1b');send(b'q',wait=0.5)
            _,errors=proc.communicate(timeout=5)
            self.assertEqual(proc.returncode,0);self.assertEqual(errors,b'')
        finally:
            if 'proc' in locals() and proc.poll() is None:proc.kill();proc.communicate(timeout=5)
            if slave>=0:os.close(slave)
            os.close(master)

    def test_system_event_kinds_presentation_and_tactics(self):
        import presentation
        expected_levels={
            'system_sensor_failure':'critical',
            'system_auth_failure':'warning','system_authorization_denied':'warning','system_identity':'warning',
            'system_schedule':'warning','system_access_denied':'warning','system_kernel_security':'warning',
            'system_resource_failure':'warning','system_process_fault':'warning','system_warning':'warning',
            'system_auth_success':'neutral','system_privilege':'neutral','system_service':'neutral','system_session':'neutral',
        }
        for kind,level in expected_levels.items():
            shown=presentation.event_display({'kind':kind,'subject':'sshd.service','description':'recorded note'})
            self.assertEqual(shown['level'],level,kind)
            self.assertNotIn(kind+' on',shown['message'],kind)
        obs=[{'kind':'system_sensor_failure','subject':'journald','time':NOW-5},{'kind':'system_kernel_security','subject':'kernel','time':NOW-4},{'kind':'system_schedule','subject':'cron','time':NOW-3}]
        groups={label:(count,tone) for label,count,tone in insights_view.tactics({'observations':obs})}
        self.assertEqual(groups['System & integrity'],(2,'critical'))
        self.assertEqual(groups['Persistence'],(1,'warning'))
        self.assertEqual(sum(count for count,_ in groups.values()),len(obs))

    def test_snapshot_schema_history_context_and_entities_filtering(self):
        import snapshot_schema
        ev={'events':[{'event_id':'e1','event_time':NOW-10,'kind':'system_identity','subject':'svcops','details':{'account':'svcops','unit':'backup.service'}}],
            'edges':[],'signals':[],'history_context':{'parts':['p1','p2'],'unique_events':9,'first_event':NOW-500,'last_event':NOW-100,'event_counts':{'ssh_failed':6,'bad':'drop'},'earlier_parts_omitted':True,'unknown_nested':{'a':1}}}
        raw={'cases':[{'id':'c-hist','kind':'host_change','status':'insufficient_evidence','updated_at':NOW-5,'evidence_json':json.dumps(ev),'analysis_json':'{}','result_json':'[]'}]}
        clean=snapshot_schema.normalize(raw)
        kept=json.loads(clean['cases'][0]['evidence_json'])['history_context']
        self.assertEqual(kept['parts'],['p1','p2']);self.assertEqual(kept['unique_events'],9);self.assertTrue(kept['earlier_parts_omitted'])
        self.assertEqual(kept['event_counts'],{'ssh_failed':6});self.assertNotIn('unknown_nested',kept)
        rows={(r['type'],r['value']):r for r in entities_view.extract(clean)}
        self.assertIn(('account','svcops'),rows);self.assertIn(('service','backup.service'),rows)
        # Non-.service unit values are not misclassified as services.
        ev_non={'events':[{'event_id':'e2','event_time':NOW-5,'kind':'system_service','subject':'cron','details':{'unit':'user-1000.slice'}}]}
        rows_non={(r['type'],r['value']) for r in entities_view.extract({'cases':[{'id':'c-non','evidence_json':json.dumps(ev_non)}]})}
        self.assertNotIn(('service','user-1000.slice'),rows_non)
        # Entities text & severity filtering plus honest empty-filter message.
        narrowed_ent=entities_view.lines(self.data,120,NOW,query='198.51.100.23',severity='warning')
        self.assertTrue(narrowed_ent.entities);self.assertLess(len(narrowed_ent.entities),narrowed_ent.total)
        self.assertTrue(all('198.51.100.23' in r['value'] for r in narrowed_ent.entities))
        empty_ent=entities_view.lines(self.data,120,NOW,query='no-such-entity-xyz')
        self.assertEqual(empty_ent.entities,[]);self.assertIn('No entities match the active filter','\n'.join(empty_ent))

    def test_export_cases_cli_report_review_case_and_filter_flags(self):
        import copy,csv,io
        # Markdown report finds a case that only exists in review_cases and includes operational state metrics.
        extra=copy.deepcopy(self.data);review_only=copy.deepcopy(extra['cases'][0]);review_only['id']='review-only-999';review_only['status']='review_required'
        extra['review_cases']=[review_only]
        md=report_export.markdown(extra,NOW,case_id='review-only-999')
        self.assertIn('review-only-999',md);self.assertIn('| Storage |',md);self.assertIn('| Analysis queue |',md);self.assertIn('| Items requiring review |',md);self.assertIn('stream gaps',md)
        # cases_csv neutralizes formulas and redacts 32+ hex tokens in summary/subject while keeping IDs intact.
        crafted={'cases':[{'id':'=bad-id','kind':'host_change','status':'review_required','subject':'+evil '+('a'*32),'updated_at':NOW-5,
                           'evidence_json':json.dumps({'events':[],'edges':[],'signals':[{'kind':'ssh_success_after_failures','failure_count':6}]}),
                           'analysis_json':json.dumps({'summary':'@cmd token '+('b'*36),'language':'en'}),
                           'result_json':json.dumps([{'action':'block_ip','status':'executed','result':{'verified':True}}])}]}
        parsed=list(csv.reader(io.StringIO(report_export.cases_csv(crafted))))
        self.assertEqual(parsed[1][0],"'=bad-id");self.assertTrue(parsed[1][6].startswith("'+evil "));self.assertNotIn('a'*32,parsed[1][6])
        self.assertTrue(parsed[1][11].startswith("'@cmd "));self.assertNotIn('b'*36,parsed[1][11]);self.assertEqual(parsed[1][9],'ssh_success_after_failures');self.assertEqual(parsed[1][10],'1')
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            out_cases=pathlib.Path(folder)/'cases.csv';out_ent=pathlib.Path(folder)/'entities.csv'
            r1=subprocess.run([sys.executable,script,'--demo','--export-cases',str(out_cases),'--filter','198.51.100.23','--severity','warning'],capture_output=True,text=True)
            self.assertEqual(r1.returncode,0);self.assertEqual(out_cases.stat().st_mode&0o777,0o600)
            case_rows=list(csv.reader(io.StringIO(out_cases.read_text())))
            self.assertGreaterEqual(len(case_rows),2);self.assertLess(len(case_rows)-1,len(self.data['cases']))
            r2=subprocess.run([sys.executable,script,'--demo','--export-entities',str(out_ent),'--filter',demo_data.ATTACKER],capture_output=True,text=True)
            self.assertEqual(r2.returncode,0);ent_rows=list(csv.reader(io.StringIO(out_ent.read_text())))
            self.assertEqual(len(ent_rows),2);self.assertEqual(ent_rows[1][1],demo_data.ATTACKER)
            no_cases=subprocess.check_output([sys.executable,script,'--demo','--snapshot','--view','cases','--filter','no-such-case-xyz','--width','110','--height','30'],text=True)
            self.assertIn('No cases match the active filter',no_cases)
            no_events=subprocess.check_output([sys.executable,script,'--demo','--snapshot','--view','events','--filter','no-such-event-xyz','--width','110','--height','30'],text=True)
            self.assertIn('No events match the active filter',no_events)
            ent_snap=subprocess.check_output([sys.executable,script,'--demo','--snapshot','--entities','--filter',demo_data.ATTACKER,'--width','120'],text=True)
            self.assertIn(demo_data.ATTACKER,ent_snap);self.assertNotIn('cron.service',ent_snap)

    def test_timeline_selection_chain_related_hint_and_event_shortcuts(self):
        import timeline_view
        lanes,_=timeline_view.gather(self.data)
        t0=console.render(self.data,124,40,'both',now=NOW,overlay='timeline',cursor=0)
        t1=console.render(self.data,124,40,'both',now=NOW,overlay='timeline',cursor=1)
        self.assertEqual(t0.picked,lanes[0]['case']['id']);self.assertEqual(t1.picked,lanes[1]['case']['id'])
        self.assertIn('▶','\n'.join(t0));self.assertEqual(len(t0.spans),len(lanes))
        self.assertEqual(console.item_at(t0,t0.origin+t0.spans[1][0]),1)
        self.assertIn(('n/p','lane'),console.footer_keys(124,'timeline'))
        # Chain shows Related count and R shortcut only when related cases exist.
        ch_rel=console.render(self.data,124,40,'chain',now=NOW,case_id=lanes[0]['case']['id'])
        self.assertIn('Related','\n'.join(ch_rel));self.assertIn(' R  related','\n'.join(ch_rel[-1:]))
        solo={'cases':[lanes[0]['case']]}
        ch_solo=console.render(solo,124,40,'chain',now=NOW,case_id=lanes[0]['case']['id'])
        self.assertNotIn(' R  related','\n'.join(ch_solo[-1:]))
        # Event detail shows f and o hints when loaded cases name its subject.
        naming_event=next(e for e in console.ordered_events(self.data) if console.event_naming_cases(self.data,e))
        ev_frame=console.render(self.data,124,40,'events',now=NOW,overlay='event',detail=naming_event)
        ev_text='\n'.join(ev_frame)
        self.assertIn('f filter cases',ev_text);self.assertIn('o open case',ev_text)

    def test_live_pty_timeline_related_event_shortcuts_and_entities_filter(self):
        import os,pty,re,select,time
        ansi=re.compile(rb'\x1b\[[0-9;?]*[ -/]*[@-~]')
        script=str(pathlib.Path(console.__file__))
        master,slave=pty.openpty()
        try:
            proc=subprocess.Popen([sys.executable,script,'--demo','--width','118','--height','32'],stdin=slave,stdout=slave,stderr=subprocess.PIPE)
            os.close(slave);slave=-1
            def drain(wait=0.35):
                chunks=[];deadline=time.monotonic()+wait
                while time.monotonic()<deadline:
                    ready,_,_=select.select([master],[],[],max(0.02,deadline-time.monotonic()))
                    if not ready:break
                    try:data=os.read(master,65536)
                    except OSError:break
                    if not data:break
                    chunks.append(data)
                return b''.join(chunks)
            def send(keys,wait=0.35):
                os.write(master,keys);return drain(wait)
            self.assertIn(b'DEFENSE AGENT',drain(0.6))
            # Timeline: open with T -> next lane n -> copy y -> Enter opens Chain -> R jumps to related case -> Bksp back twice.
            out=send(b'T');self.assertIn(b'TIMELINE',out);self.assertIn(b'CASE LANES',out)
            out=send(b'ny');self.assertIn(b'\x1b]52;c;',out)
            out=send(b'\r');self.assertIn(b'INCIDENT CHAIN',out);self.assertIn(b'Related',out)
            out=send(b'R');self.assertIn(b'INCIDENT CHAIN',out)
            out=send(b'\x7f\x7f')
            # Events -> filter to 198.51 (always names cases) -> Enter -> f filters cases -> Bksp -> Enter -> o opens chain -> Bksp.
            out=send(b'2');self.assertIn(b'EVENTS',out)
            out=send(b'/198.51\r');self.assertIn(b'198.51.100.23',ansi.sub(b'',out))
            out=send(b'\r');self.assertIn(b'EVENT',out);self.assertIn(b'o open case',out)
            out=send(b'f');self.assertIn(b'ASSESSMENT / RESPONSE',out);self.assertIn(b'filter',out)
            out=send(b'\x7f');self.assertIn(b'EVENTS',out)
            out=send(b'\r');self.assertIn(b'EVENT',out)
            out=send(b'o');self.assertIn(b'INCIDENT CHAIN',out)
            out=send(b'\x7f\x1b')
            # Entities -> / filter -> Esc clears -> q quits cleanly.
            out=send(b'0');self.assertIn(b'ENTITIES',out)
            out=send(b'/198.51\r');clean_ent=ansi.sub(b'',out);self.assertIn(b'198.51.100.23',clean_ent);self.assertIn(b'Shown',clean_ent)
            send(b'\x1b');send(b'q',wait=0.4)
            deadline=time.monotonic()+5
            while proc.poll() is None and time.monotonic()<deadline:drain(0.1)
            _,errors=proc.communicate(timeout=5)
            self.assertEqual(proc.returncode,0);self.assertEqual(errors,b'')
        finally:
            if 'proc' in locals() and proc.poll() is None:proc.kill();proc.communicate(timeout=5)
            if slave>=0:os.close(slave)
            os.close(master)

    def test_compare_health_find_insights_and_html_utc(self):
        import compare_view,copy
        old=copy.deepcopy(self.data);new=copy.deepcopy(self.data)
        old['sensor_health']['journal']={'dropped_events':0,'cursor_gap_at':None}
        new['sensor_health']['journal']={'dropped_events':4,'cursor_gap_at':NOW-5}
        old['sensor_health']['journal_context']={'dropped_events':1,'cursor_gap_at':None}
        new['sensor_health']['journal_context']={'dropped_events':3,'cursor_gap_at':None}
        for s in old['sensor_health']['sources']:
            if s.get('name')=='Kernel audit':s['audit_parse_errors']=0
        for s in new['sensor_health']['sources']:
            if s.get('name')=='Kernel audit':s['audit_parse_errors']=2
        diffs=compare_view.changes(old,new)
        texts='\n'.join(r['text'] for r in diffs)
        self.assertIn('SSH journal dropped events: 0 → 4 (+4)',texts)
        self.assertIn('Service journal dropped events: 1 → 3 (+2)',texts)
        self.assertIn('SSH journal: cursor gap reported',texts)
        self.assertIn('audit parse errors: 0 → 2 (+2)',texts)
        # health_check_details flags dropped journal events on an otherwise clean snapshot.
        quiet={'heartbeat':{'time':NOW-2,'response_mode':'observe'},'response_worker':{'time':NOW-2,'status':'online'},
               'sensor_health':{'time':NOW-2,'sources':[{'name':'Kernel audit','status':'LIVE'}],'audit':{'lost':0},'audit_spool':{'dropped':0},'journal':{'dropped_events':2},'journal_context':{'dropped_events':0}}}
        code,line,reasons=console.health_check_details(quiet,NOW)
        self.assertEqual(code,1);self.assertIn('journal events dropped',line);self.assertTrue(reasons)
        # find_matches searches review_cases outside the 40-case window without duplicating loaded cases.
        with_rev=copy.deepcopy(self.data)
        rev_only=copy.deepcopy(self.data['cases'][0]);rev_only['id']='rev-only-case-42';rev_only['subject']='unique-rev-marker'
        with_rev['review_cases']=[self.data['cases'][0],rev_only]
        matched,hits=console.find_matches(with_rev,'unique-rev-marker')
        self.assertGreaterEqual(hits,1);self.assertEqual([c['id'] for c in matched['cases']],['rev-only-case-42'])
        # Insights counts system_warning under System & integrity and shows latest_timing case_id.
        groups={label:count for label,count,_ in insights_view.tactics({'observations':[{'kind':'system_warning','subject':'systemd','time':NOW-2}]})}
        self.assertEqual(groups['System & integrity'],1)
        timed=copy.deepcopy(self.data);timed['latest_timing']=dict(timed.get('latest_timing',{}),case_id='timing-case-77')
        self.assertIn('Case timing-case-77','\n'.join(insights_view.lines(timed,120,NOW)))
        # HTML export includes explicit UTC timestamp.
        page=html_export.document([('both','Overview',console.render(self.data,104,30,'both',now=NOW))],'aegis',demo=True,now=NOW)
        self.assertIn('UTC',page)

    def test_chain_parts_navigation_sort_entity_type_and_operational_filters(self):
        import copy,csv,io
        def make_part(cid,part,parent,updated,ip='198.51.100.55'):
            ev={'events':[{'event_id':cid+'-e1','event_time':updated-1,'kind':'ssh_auth_failure','subject':ip,'details':{'ip':ip}}],
                'edges':[],'continuation':{'root_id':'part-1','parent_id':parent,'part':part}}
            return {'id':cid,'version':1,'kind':'ssh_threshold','subject':ip,'status':'observing','updated_at':updated,
                    'evidence_json':json.dumps(ev),'analysis_json':'{}','result_json':'[]'}
        p1=make_part('part-1',1,None,NOW-30);p2=make_part('part-2',2,'part-1',NOW-20);p3=make_part('part-3',3,'part-2',NOW-10)
        chain_data={'cases':[p3,p2,p1],'heartbeat':{'time':NOW-1,'response_mode':'observe'}}
        self.assertEqual(console.chain_parts(chain_data,p2),(2,'part-1','part-3'))
        self.assertEqual(console.chain_parts(chain_data,p1),(1,None,'part-2'))
        self.assertEqual(console.chain_parts(chain_data,p3),(3,'part-2',None))
        frame=console.render(chain_data,124,36,'chain',now=NOW,case_id='part-2')
        text='\n'.join(frame)
        self.assertIn('Part 2',text);self.assertIn('[ prev part',text);self.assertIn('] next part',text)
        self.assertIn(('[/]','part'),console.footer_keys(124,'chain',has_parts=True))
        # Operational views (queue, responses, review) support query filtering while keeping exact frame bounds.
        for mode,needle in (('queue','demo'),('review','d274e170'),('responses','203.0.113.77')):
            f=console.render(self.data,118,30,mode,now=NOW,query=needle,cursor=0)
            self.assertEqual(len(f),30);self.assertTrue(all(tui.cells(line)==118 for line in f))
            self.assertIn('filter', '\n'.join(f));self.assertIn('Shown','\n'.join(f))
        # CLI --sort and --entity-type with CSV exports and --snapshot.
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            cases_file=pathlib.Path(folder)/'cases.csv';ent_file=pathlib.Path(folder)/'ent.csv'
            subprocess.check_call([sys.executable,script,'--demo','--export-cases',str(cases_file),'--sort','evidence'],stdout=subprocess.DEVNULL)
            c_rows=list(csv.reader(io.StringIO(cases_file.read_text())))[1:]
            counts=[int(r[7]) for r in c_rows]
            self.assertEqual(counts,sorted(counts,reverse=True))
            subprocess.check_call([sys.executable,script,'--demo','--export-entities',str(ent_file),'--entity-type','address'],stdout=subprocess.DEVNULL)
            e_rows=list(csv.reader(io.StringIO(ent_file.read_text())))[1:]
            self.assertTrue(e_rows);self.assertTrue(all(r[0]=='address' for r in e_rows))
            snap=subprocess.check_output([sys.executable,script,'--demo','--snapshot','--view','cases','--sort','severity','--width','110','--height','30'],text=True)
            self.assertIn('Sort severity',snap)

    def test_live_pty_continuation_parts_multi_related_cycling_and_operational_filters(self):
        import os,pty,re,select,time
        ansi=re.compile(rb'\x1b\[[0-9;?]*[ -/]*[@-~]')
        def mk(cid,updated,ip,user,cont=None):
            ev={'events':[{'event_id':cid+'-e','event_time':updated-1,'kind':'ssh_auth_failure','subject':ip,'details':{'ip':ip,'user':user}}],'edges':[]}
            if cont:ev['continuation']=cont
            return {'id':cid,'version':2,'kind':'ssh_threshold','subject':ip,'status':'review_required','updated_at':updated,
                    'evidence_json':json.dumps(ev),'analysis_json':'{}','result_json':'[]','review_details':json.dumps({'error':'deadline exceeded on '+cid})}
        p1=mk('case-part-1',NOW-40,'198.51.100.10','alice',{'root_id':'case-part-1','parent_id':None,'part':1})
        p2=mk('case-part-2',NOW-30,'198.51.100.10','alice',{'root_id':'case-part-1','parent_id':'case-part-1','part':2})
        hub=mk('case-hub-00',NOW-10,'198.51.100.20','bob')
        rel_a=mk('case-rel-01',NOW-15,'198.51.100.20','carol')
        rel_b=mk('case-rel-02',NOW-25,'198.51.100.21','bob')
        snap={
            'heartbeat':{'time':NOW-1,'response_mode':'observe','boot_id':'boot1','analysis_window':90,'queue_window':7200},
            'response_worker':{'time':NOW-1,'status':'online'},
            'sensor_health':{'time':NOW-1,'sources':[{'name':'Kernel audit','status':'LIVE'}],'audit':{'lost':0},'audit_spool':{'dropped':0}},
            'cases':[hub,rel_a,rel_b,p2,p1],
            'review_cases':[hub,p2],
            'queue_available':True,'queue_counts':{'awaiting_analysis':2,'collecting':0},
            'queue_rows':[
                {'id':'case-hub-00','kind':'ssh_threshold','subject':'198.51.100.20','version':2,'queued_at':NOW-5,'boot_id':'boot1','reason':'BUDGET EXHAUSTED','actions':0},
                {'id':'case-part-2','kind':'ssh_threshold','subject':'198.51.100.10','version':2,'queued_at':NOW-8,'boot_id':'boot1','reason':'COOLDOWN','actions':0},
            ],
            'observations':[],'responses':[],'response_history_status':'AVAILABLE','metrics':[],
        }
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            saved=pathlib.Path(folder)/'snap.json';saved.write_text(json.dumps(snap))
            master,slave=pty.openpty()
            try:
                proc=subprocess.Popen([sys.executable,script,'--data-file',str(saved),'--view','chain','--case','case-part-2','--width','118','--height','32'],stdin=slave,stdout=slave,stderr=subprocess.PIPE)
                os.close(slave);slave=-1
                def drain(wait=0.35):
                    chunks=[];deadline=time.monotonic()+wait
                    while time.monotonic()<deadline:
                        ready,_,_=select.select([master],[],[],max(0.02,deadline-time.monotonic()))
                        if not ready:break
                        try:data=os.read(master,65536)
                        except OSError:break
                        if not data:break
                        chunks.append(data)
                    return b''.join(chunks)
                def send(keys,wait=0.35):
                    os.write(master,keys);return drain(wait)
                clean=lambda raw:ansi.sub(b'',raw)
                first=clean(drain(0.6));self.assertIn(b'case-part-2',first);self.assertIn(b'[ prev part',first)
                # [ jumps to parent part-1; ] jumps back to part-2; Bksp returns to part-1.
                out=clean(send(b'['));self.assertIn(b'case-part-1',out);self.assertIn(b'] next part',out)
                out=clean(send(b']'));self.assertIn(b'case-part-2',out)
                out=clean(send(b'\x7f'));self.assertIn(b'case-part-1',out)
                # Navigate to case-hub-00 (first case in chain via cases view), cycle R -> rel-01, Bksp, R -> rel-02.
                send(b'3\r')
                out=clean(send(b'R'));self.assertIn(b'case-rel-01',out);self.assertIn(b'related 1 of 2',out)
                send(b'\x7f')
                out=clean(send(b'R'));self.assertIn(b'case-rel-02',out);self.assertIn(b'related 2 of 2',out)
                send(b'\x7f')
                # Review [7] and Queue [8] text filtering.
                send(b'7');out=clean(send(b'/case-part-2\r'));self.assertIn(b'Shown:',out);self.assertIn(b'case-part-2',out)
                send(b'\x1b')
                send(b'8');out=clean(send(b'/COOLDOWN\r'));self.assertIn(b'Shown',out);self.assertIn(b'COOLDOWN',out)
                send(b'\x1b');send(b'q',wait=0.4)
                deadline=time.monotonic()+5
                while proc.poll() is None and time.monotonic()<deadline:drain(0.1)
                _,errors=proc.communicate(timeout=5)
                self.assertEqual(proc.returncode,0);self.assertEqual(errors,b'')
            finally:
                if 'proc' in locals() and proc.poll() is None:proc.kill();proc.communicate(timeout=5)
                if slave>=0:os.close(slave)
                os.close(master)

    def test_export_bundle_manifest_permissions_and_fifo_input_refusal(self):
        import hashlib,os
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder);bundle=root/'handoff'
            done=subprocess.run([sys.executable,script,'--demo','--filter','sshd','--sort','severity','--export-bundle',str(bundle),'--width','110','--height','30'],capture_output=True,text=True)
            self.assertEqual(done.returncode,0,done.stderr)
            self.assertIn('Wrote bundle',done.stdout)
            self.assertEqual(bundle.stat().st_mode&0o777,0o700)
            manifest_path=bundle/'manifest.json'
            self.assertEqual(manifest_path.stat().st_mode&0o777,0o600)
            manifest=json.loads(manifest_path.read_text())
            self.assertEqual(manifest['schema'],'aegis-bundle-v1')
            self.assertTrue(manifest['demo'])
            self.assertEqual(manifest['filters']['query'],'sshd')
            self.assertEqual(manifest['filters']['sort'],'severity')
            expected={'snapshot.json','report.md','cases.csv','entities.csv','console.html'}
            self.assertEqual(set(manifest['files']),expected)
            for name,meta in manifest['files'].items():
                artifact=bundle/name
                self.assertEqual(artifact.stat().st_mode&0o777,0o600)
                raw=artifact.read_bytes()
                self.assertEqual(meta['bytes'],len(raw))
                self.assertEqual(meta['sha256'],hashlib.sha256(raw).hexdigest())
            # Refuses to overwrite an existing bundle directory or symlink.
            again=subprocess.run([sys.executable,script,'--demo','--export-bundle',str(bundle)],capture_output=True,text=True)
            self.assertNotEqual(again.returncode,0);self.assertIn('already exists',again.stderr)
            # read_json_file refuses a FIFO without blocking.
            fifo=root/'pipe.json';os.mkfifo(fifo)
            with self.assertRaises(ValueError):console.read_json_file(fifo)

    def test_verify_bundle_coverage_markdown_and_live_receipt_overlay(self):
        import os,pty,re,select,time
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder);bundle=root/'handoff'
            done=subprocess.run([sys.executable,script,'--demo','--export-bundle',str(bundle),'--width','110','--height','30'],capture_output=True,text=True)
            self.assertEqual(done.returncode,0,done.stderr)
            ok=subprocess.run([sys.executable,script,'--verify-bundle',str(bundle),'--json'],capture_output=True,text=True)
            self.assertEqual(ok.returncode,0,ok.stderr)
            payload=json.loads(ok.stdout);self.assertTrue(payload['valid']);self.assertEqual(payload['checked'],5)
            # Unexpected extra file fails verification.
            (bundle/'extra.txt').write_text('surprise')
            bad_extra=subprocess.run([sys.executable,script,'--verify-bundle',str(bundle),'--json'],capture_output=True,text=True)
            self.assertEqual(bad_extra.returncode,1);self.assertEqual(json.loads(bad_extra.stdout)['unexpected'],['extra.txt'])
            (bundle/'extra.txt').unlink()
            # Tampered artifact fails SHA-256 verification.
            (bundle/'report.md').write_text('tampered')
            bad_hash=subprocess.run([sys.executable,script,'--verify-bundle',str(bundle),'--json'],capture_output=True,text=True)
            self.assertEqual(bad_hash.returncode,1);self.assertEqual(json.loads(bad_hash.stdout)['mismatch'],['report.md'])
            # Markdown report includes Coverage check section when present.
            snap=json.loads((bundle/'snapshot.json').read_text())
            snap['sensor_health']['coverage_check']={'time':NOW,'gaps':1,'rows':[{'name':'Nginx','status':'NEEDS CONFIG','evidence':'nginx.service'}]}
            md=report_export.markdown(snap,NOW)
            self.assertIn('## Coverage check (1 review items)',md);self.assertIn('| Nginx | NEEDS CONFIG | nginx.service |',md)
        # Live PTY: Responses (6) -> d opens Receipt detail overlay -> y copies rollback command -> Esc closes.
        ansi=re.compile(rb'\x1b\[[0-9;?]*[ -/]*[@-~]')
        master,slave=pty.openpty()
        try:
            proc=subprocess.Popen([sys.executable,script,'--demo','--width','110','--height','30'],stdin=slave,stdout=slave,stderr=subprocess.PIPE)
            os.close(slave);slave=-1
            def drain(wait=0.35):
                chunks=[];deadline=time.monotonic()+wait
                while time.monotonic()<deadline:
                    ready,_,_=select.select([master],[],[],max(0.02,deadline-time.monotonic()))
                    if not ready:break
                    try:data=os.read(master,65536)
                    except OSError:break
                    if not data:break
                    chunks.append(data)
                return b''.join(chunks)
            def send(keys,wait=0.35):
                os.write(master,keys);return drain(wait)
            drain(0.6)
            send(b'6')
            out=ansi.sub(b'',send(b'd'))
            self.assertIn(b'RECEIPT',out);self.assertIn(b'rollback.py',out)
            copied=send(b'y')
            self.assertIn(b'\x1b]52;c;',copied)
            send(b'\x1b');send(b'q',wait=0.4)
            deadline=time.monotonic()+5
            while proc.poll() is None and time.monotonic()<deadline:drain(0.1)
            _,errors=proc.communicate(timeout=5)
            self.assertEqual(proc.returncode,0);self.assertEqual(errors,b'')
        finally:
            if 'proc' in locals() and proc.poll() is None:proc.kill();proc.communicate(timeout=5)
            if slave>=0:os.close(slave)
            os.close(master)

    def test_export_jsonl_and_merge_bundles_cross_host_correlation(self):
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder);jsonl_path=root/'cases.jsonl'
            done=subprocess.run([sys.executable,script,'--demo','--severity','warning','--export-jsonl',str(jsonl_path)],capture_output=True,text=True)
            self.assertEqual(done.returncode,0,done.stderr)
            self.assertEqual(jsonl_path.stat().st_mode&0o777,0o600)
            records=[json.loads(line) for line in jsonl_path.read_text().splitlines() if line.strip()]
            self.assertTrue(records)
            self.assertTrue(all(r['schema']=='aegis-case-v1' and r['level'] in ('warning','critical') for r in records))
            # Export two bundles and correlate them offline with --merge-bundles.
            b1=root/'host-web-01';b2=root/'host-db-01'
            for b in (b1,b2):
                res=subprocess.run([sys.executable,script,'--demo','--export-bundle',str(b),'--width','110','--height','30'],capture_output=True,text=True)
                self.assertEqual(res.returncode,0,res.stderr)
            merged_md=root/'merged.md'
            merged=subprocess.run([sys.executable,script,'--merge-bundles',str(b1),str(b2),'--json','--export-report',str(merged_md)],capture_output=True,text=True)
            self.assertEqual(merged.returncode,0,merged.stderr)
            payload=json.loads(merged.stdout)
            self.assertEqual(payload['schema'],'aegis-merged-bundles-v1')
            self.assertEqual(payload['host_count'],2)
            self.assertTrue(payload['shared_entities'])
            self.assertTrue(all(len(e['hosts'])==2 for e in payload['shared_entities']))
            self.assertIn('context only',payload['scope'])
            self.assertEqual(merged_md.stat().st_mode&0o777,0o600)
            self.assertIn('Shared entities across hosts',merged_md.read_text())
            # Tampering one bundle causes --merge-bundles to fail closed.
            (b2/'report.md').write_text('tampered')
            bad=subprocess.run([sys.executable,script,'--merge-bundles',str(b1),str(b2)],capture_output=True,text=True)
            self.assertNotEqual(bad.returncode,0);self.assertIn('Invalid or tampered bundle',bad.stderr)

    def test_signed_bundle_verification_and_status_filtering(self):
        import csv,io,shutil
        script=str(pathlib.Path(console.__file__))
        # Case status filtering works in render(), --export-cases, and --export-jsonl.
        defended_frame=console.render(self.data,120,32,'cases',now=NOW,status='defended')
        self.assertIn('status defended','\n'.join(defended_frame))
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder);csv_out=root/'defended.csv';jsonl_out=root/'review.jsonl'
            r_csv=subprocess.run([sys.executable,script,'--demo','--status','defended','--export-cases',str(csv_out)],capture_output=True,text=True)
            self.assertEqual(r_csv.returncode,0,r_csv.stderr)
            rows=list(csv.DictReader(io.StringIO(csv_out.read_text())))
            self.assertGreaterEqual(len(rows),1)
            self.assertTrue(all(row['status']=='defended' for row in rows))
            r_jsonl=subprocess.run([sys.executable,script,'--demo','--status','review_required','--export-jsonl',str(jsonl_out)],capture_output=True,text=True)
            self.assertEqual(r_jsonl.returncode,0,r_jsonl.stderr)
            recs=[json.loads(line) for line in jsonl_out.read_text().splitlines() if line.strip()]
            self.assertTrue(recs)
            self.assertTrue(all(rec['status']=='review_required' for rec in recs))
            if not shutil.which('openssl'):return
            priv=root/'bundle.key';pub=root/'bundle.pub'
            subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(priv)],check=True,capture_output=True)
            priv.chmod(0o600)
            subprocess.run(['openssl','pkey','-in',str(priv),'-pubout','-out',str(pub)],check=True,capture_output=True)
            # Signing with an overly permissive key is refused.
            loose=root/'loose.key';loose.write_bytes(priv.read_bytes());loose.chmod(0o644)
            bad_key=subprocess.run([sys.executable,script,'--demo','--export-bundle',str(root/'b_bad'),'--sign-key',str(loose)],capture_output=True,text=True)
            self.assertNotEqual(bad_key.returncode,0);self.assertIn('0600',bad_key.stderr)
            # Signed bundle verifies with --verify-key and records status filter in manifest.
            signed_dir=root/'signed_bundle'
            mk=subprocess.run([sys.executable,script,'--demo','--status','defended','--export-bundle',str(signed_dir),'--sign-key',str(priv),'--width','110','--height','30'],capture_output=True,text=True)
            self.assertEqual(mk.returncode,0,mk.stderr)
            self.assertEqual((signed_dir/'manifest.sig').stat().st_mode&0o777,0o600)
            self.assertEqual(json.loads((signed_dir/'manifest.json').read_text())['filters']['status'],'defended')
            ok=subprocess.run([sys.executable,script,'--verify-bundle',str(signed_dir),'--verify-key',str(pub),'--json'],capture_output=True,text=True)
            self.assertEqual(ok.returncode,0,ok.stderr)
            ver=json.loads(ok.stdout)
            self.assertTrue(ver['valid']);self.assertTrue(ver['signed']);self.assertTrue(ver['signature_verified'])
            # Tampering manifest.sig fails signature verification.
            orig_sig=(signed_dir/'manifest.sig').read_bytes()
            (signed_dir/'manifest.sig').write_bytes(bytes([orig_sig[0]^0xff])+orig_sig[1:])
            bad_sig=subprocess.run([sys.executable,script,'--verify-bundle',str(signed_dir),'--verify-key',str(pub),'--json'],capture_output=True,text=True)
            self.assertEqual(bad_sig.returncode,1)
            self.assertFalse(json.loads(bad_sig.stdout)['signature_verified'])
            # Missing manifest.sig fails when --verify-key is supplied.
            (signed_dir/'manifest.sig').unlink()
            missing_sig=subprocess.run([sys.executable,script,'--verify-bundle',str(signed_dir),'--verify-key',str(pub),'--json'],capture_output=True,text=True)
            self.assertEqual(missing_sig.returncode,1)
            self.assertFalse(json.loads(missing_sig.stdout)['valid'])

    def test_merge_bundles_verify_key_jsonl_and_live_status_cycle(self):
        import os,pty,re,select,shutil,time
        script=str(pathlib.Path(console.__file__))
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder)
            if shutil.which('openssl'):
                priv=root/'fleet.key';pub=root/'fleet.pub'
                subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(priv)],check=True,capture_output=True)
                priv.chmod(0o600)
                subprocess.run(['openssl','pkey','-in',str(priv),'-pubout','-out',str(pub)],check=True,capture_output=True)
                b1=root/'web-01';b2=root/'db-01';b3=root/'unsigned-01'
                for b in (b1,b2):
                    r=subprocess.run([sys.executable,script,'--demo','--export-bundle',str(b),'--sign-key',str(priv),'--width','110','--height','30'],capture_output=True,text=True)
                    self.assertEqual(r.returncode,0,r.stderr)
                r3=subprocess.run([sys.executable,script,'--demo','--export-bundle',str(b3),'--width','110','--height','30'],capture_output=True,text=True)
                self.assertEqual(r3.returncode,0,r3.stderr)
                out_jsonl=root/'merged.jsonl';out_md=root/'merged.md'
                ok=subprocess.run([sys.executable,script,'--merge-bundles',str(b1),str(b2),'--verify-key',str(pub),'--export-jsonl',str(out_jsonl),'--export-report',str(out_md),'--json'],capture_output=True,text=True)
                self.assertEqual(ok.returncode,0,ok.stderr)
                payload=json.loads(ok.stdout)
                self.assertTrue(all(h['signed'] and h['signature_verified'] for h in payload['hosts']))
                self.assertIn('| verified |',out_md.read_text())
                self.assertEqual(out_jsonl.stat().st_mode&0o777,0o600)
                recs=[json.loads(line) for line in out_jsonl.read_text().splitlines() if line.strip()]
                self.assertTrue(recs)
                self.assertTrue(all(rec['schema']=='aegis-merged-case-v1' and rec['host'] in ('web-01','db-01') for rec in recs))
                # Mixing an unsigned bundle fails closed when --verify-key is provided.
                bad=subprocess.run([sys.executable,script,'--merge-bundles',str(b1),str(b3),'--verify-key',str(pub)],capture_output=True,text=True)
                self.assertNotEqual(bad.returncode,0);self.assertIn('Invalid or tampered bundle',bad.stderr)
        # Live PTY: Cases (3) -> Shift+S cycles status filter to 'defended', Esc clears it.
        ansi=re.compile(rb'\x1b\[[0-9;?]*[ -/]*[@-~]')
        master,slave=pty.openpty()
        try:
            proc=subprocess.Popen([sys.executable,script,'--demo','--width','110','--height','30'],stdin=slave,stdout=slave,stderr=subprocess.PIPE)
            os.close(slave);slave=-1
            def drain(wait=0.35):
                chunks=[];deadline=time.monotonic()+wait
                while time.monotonic()<deadline:
                    ready,_,_=select.select([master],[],[],max(0.02,deadline-time.monotonic()))
                    if not ready:break
                    try:data=os.read(master,65536)
                    except OSError:break
                    if not data:break
                    chunks.append(data)
                return b''.join(chunks)
            def send(keys,wait=0.35):
                os.write(master,keys);return drain(wait)
            drain(0.6)
            send(b'3')
            out=ansi.sub(b'',send(b'S'))
            self.assertIn(('status '+console.CASE_STATUSES[0]).encode(),out)
            send(b'\x1b');send(b'q',wait=0.4)
            deadline=time.monotonic()+5
            while proc.poll() is None and time.monotonic()<deadline:drain(0.1)
            _,errors=proc.communicate(timeout=5)
            self.assertEqual(proc.returncode,0);self.assertEqual(errors,b'')
        finally:
            if 'proc' in locals() and proc.poll() is None:proc.kill();proc.communicate(timeout=5)
            if slave>=0:os.close(slave)
            os.close(master)

if __name__=='__main__':unittest.main()
