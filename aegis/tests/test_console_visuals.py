import json,pathlib,subprocess,sys,tempfile,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import console,demo_data,html_export,insights_view,tui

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

if __name__=='__main__':unittest.main()
