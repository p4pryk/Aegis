import json
import sqlite3
import time
import unittest
from unittest.mock import patch

import release_check


class Continuity(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.execute('CREATE TABLE state (key TEXT PRIMARY KEY, value TEXT)')
        self.now=time.time()
        self.put('heartbeat',{'time':self.now,'pid':123,'boot_id':'boot'})
        self.put('sensor_health',{'time':self.now,'audit':{'enabled':'1','lost':'3'},'audit_spool':{'dropped':2,'rows':0},'sources':[{'name':'Kernel audit','status':'LIVE'},{'name':'SSH journal','status':'QUIET'}]})

    def put(self,key,value):
        self.db.execute('INSERT OR REPLACE INTO state VALUES (?,?)',(key,json.dumps(value)))

    def test_current_healthy_sample_and_unchanged_counters_pass(self):
        first=release_check.sample(self.db,self.now)
        self.assertTrue(release_check.continuous(first,None))
        self.assertTrue(release_check.continuous(release_check.sample(self.db,self.now+5),first))

    def test_clock_is_sampled_after_database_read(self):
        calls=[]
        class DelayedRead:
            def execute(inner,sql):
                calls.append('read')
                return self.db.execute(sql).fetchall()
        def clock():
            calls.append('clock');return self.now+2
        with patch.object(release_check.time,'time',side_effect=clock):
            item=release_check.sample(DelayedRead())
        self.assertEqual(calls,['read','clock']);self.assertEqual(item['time'],self.now+2);self.assertTrue(item['core_alive'])

    def test_missing_or_disabled_audit_cannot_pass(self):
        for health in ({'time':self.now},{'time':self.now,'audit':{'enabled':'0','lost':'0'},'audit_spool':{'dropped':0}}):
            self.put('sensor_health',health)
            with self.assertRaises(ValueError):release_check.sample(self.db,self.now)

    def test_stale_health_and_collector_restart_fail(self):
        first=release_check.sample(self.db,self.now)
        self.assertFalse(release_check.continuous(release_check.sample(self.db,self.now+16),first))
        for key,value in [('core_pid',124),('boot_id','new-boot')]:
            current=dict(first);current[key]=value
            self.assertFalse(release_check.continuous(current,first))

    def test_missing_samples_or_clock_regression_break_continuity(self):
        first=release_check.sample(self.db,self.now)
        for timestamp in (self.now+16,self.now-1):
            current=dict(first,time=timestamp)
            self.assertFalse(release_check.continuous(current,first))

    def test_counter_increase_or_reset_fails_even_below_initial_value(self):
        first=release_check.sample(self.db,self.now)
        for key in ('spool_dropped','kernel_lost','refused_cases','audit_parse_errors'):
            for change in (-1,1):
                current=dict(first);current[key]=max(0,first[key]+change)
                if current[key]!=first[key]:self.assertFalse(release_check.continuous(current,first))
        self.put('sensor_health',{'time':self.now,'audit':{'enabled':'1','lost':'bad'},'audit_spool':{'dropped':2}})
        with self.assertRaises(ValueError):release_check.sample(self.db,self.now)

    def test_unreviewed_parse_error_cannot_hide_behind_stale_healthy_source(self):
        first=release_check.sample(self.db,self.now)
        self.put('audit_parse_error',{'count':1,'time':self.now})
        pending=release_check.sample(self.db,self.now)
        self.assertIn('Kernel audit: GAP',pending['unhealthy_sources'])
        self.assertFalse(release_check.continuous(pending,None))
        self.put('audit_parse_ack',{'count':1})
        reviewed=release_check.sample(self.db,self.now)
        self.assertFalse(release_check.continuous(reviewed,first))
        self.assertTrue(release_check.continuous(reviewed,None))

    def test_incomplete_stream_is_a_gap_even_if_source_status_is_stale(self):
        first=release_check.sample(self.db,self.now)
        health={'time':self.now,'audit':{'enabled':'1','lost':'3'},'audit_spool':{'dropped':2,'rows':0,'stream_gaps':1},
                'sources':[{'name':'Kernel audit','status':'LIVE'}]}
        self.put('sensor_health',health);item=release_check.sample(self.db,self.now+5)
        self.assertIn('Kernel audit: GAP',item['unhealthy_sources'])
        self.assertFalse(release_check.continuous(item,None));self.assertFalse(release_check.continuous(item,first))
        health['audit_spool']['stream_gaps']='invalid';self.put('sensor_health',health)
        with self.assertRaises(ValueError):release_check.sample(self.db,self.now)

    def test_stream_gap_review_does_not_erase_a_gap_between_samples(self):
        first=release_check.sample(self.db,self.now)
        health={'time':self.now,'audit':{'enabled':'1','lost':'3'},'audit_spool':{'dropped':2,'rows':0,'stream_gaps':1,'stream_reviewed':1},
                'sources':[{'name':'Kernel audit','status':'LIVE'}]}
        self.put('sensor_health',health);reviewed=release_check.sample(self.db,self.now+5)
        self.assertTrue(release_check.continuous(reviewed,None));self.assertFalse(release_check.continuous(reviewed,first))
        health['audit_spool']['stream_reviewed']=2;self.put('sensor_health',health)
        with self.assertRaises(ValueError):release_check.sample(self.db,self.now)

    def test_invalid_or_regressed_parse_history_fails_closed(self):
        self.put('audit_parse_error',{'count':'invalid'})
        with self.assertRaises(ValueError):release_check.sample(self.db,self.now)
        self.put('audit_parse_error',{'count':2})
        self.put('audit_parse_ack',{'count':3})
        self.assertFalse(release_check.continuous(release_check.sample(self.db,self.now),None))

    def test_collector_failure_is_not_hidden_by_healthy_core(self):
        health={'time':self.now,'audit':{'enabled':'1','lost':'0'},'audit_spool':{'dropped':0},
                'sources':[{'name':'Kernel audit','status':'QUIET'},{'name':'SSH journal','status':'DOWN'}]}
        self.put('sensor_health',health)
        item=release_check.sample(self.db,self.now)
        self.assertTrue(item['core_alive']);self.assertFalse(release_check.continuous(item,None))
        self.assertEqual(item['unhealthy_sources'],['SSH journal: DOWN'])
        health['sources'][1]['status']='DISABLED';self.put('sensor_health',health)
        self.assertTrue(release_check.continuous(release_check.sample(self.db,self.now),None))
        for status in ('DOWN','DISABLED','GAP','LAGGING','UNKNOWN'):
            health['sources'][0]['status']=status;self.put('sensor_health',health)
            item=release_check.sample(self.db,self.now)
            self.assertFalse(release_check.continuous(item,None));self.assertIn('Kernel audit: '+status,item['unhealthy_sources'])

    def test_cli_creates_private_output_refuses_symlinks_and_encodes_db_uri(self):
        import io,os,pathlib,sys,tempfile
        with tempfile.TemporaryDirectory() as folder:
            db_dir=pathlib.Path(folder)/'dir with # and space';db_dir.mkdir()
            db_path=db_dir/'incidents.db'
            with sqlite3.connect(db_path) as disk:
                disk.execute('CREATE TABLE state (key TEXT PRIMARY KEY, value TEXT)')
                now=time.time()
                disk.execute('INSERT INTO state VALUES (?,?)',('heartbeat',json.dumps({'time':now,'pid':123,'boot_id':'boot'})))
                disk.execute('INSERT INTO state VALUES (?,?)',('sensor_health',json.dumps({'time':now,'audit':{'enabled':'1','lost':'0'},'audit_spool':{'dropped':0,'rows':0},'sources':[{'name':'Kernel audit','status':'LIVE'}]})))
                disk.commit()
            out_path=pathlib.Path(folder)/'soak.jsonl'
            ticks=iter([0.0,10.5])
            with patch.object(sys,'argv',['release_check.py','--seconds','10','--output',str(out_path),'--database',str(db_path)]), \
                 patch.object(release_check.time,'monotonic',side_effect=lambda:next(ticks)), \
                 patch.object(release_check.time,'sleep'), \
                 patch('sys.stdout',io.StringIO()):
                release_check.main()
            self.assertEqual(out_path.stat().st_mode&0o777,0o600)
            lines=[json.loads(line) for line in out_path.read_text().splitlines()]
            self.assertTrue(lines[-1]['report']['passed'])
            link=pathlib.Path(folder)/'link.jsonl';link.symlink_to(pathlib.Path(folder)/'other.jsonl')
            with patch.object(sys,'argv',['release_check.py','--seconds','10','--output',str(link),'--database',str(db_path)]):
                with self.assertRaises(FileExistsError):release_check.main()
