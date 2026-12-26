import json
import pathlib
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import doctor

class Doctor(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name);self.config=self.root/'config.json';self.model=self.root/'ai.json';self.db=self.root/'incidents.db';self.now=1000
        self.config.write_text(json.dumps({'response_mode':'observe','auto_access_logs':False}))
        self.model.write_text(json.dumps({'endpoint':'https://example.invalid/SECRET_VALUE','deployment':'SECRET_DEPLOYMENT'}))
        self.put('heartbeat',{'time':self.now,'pid':123,'boot_id':'boot'})
        self.put('sensor_health',{'time':self.now,'sources':[{'name':'Kernel audit','status':'LIVE'},{'name':'SSH journal','status':'QUIET'}]})
        self.put('model_health',{'time':self.now,'status':'IDLE'})
    def put(self,key,value):
        with sqlite3.connect(self.db) as db:
            db.execute('CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY,value TEXT)')
            db.execute('INSERT OR REPLACE INTO state VALUES (?,?)',(key,json.dumps(value)))
    def run_doctor(self):return doctor.diagnose(self.config,self.model,self.db,self.now)
    def test_healthy_is_read_only_and_does_not_disclose_model_configuration(self):
        before=self.db.read_bytes();result=self.run_doctor()
        self.assertTrue(result['healthy']);self.assertEqual(self.db.read_bytes(),before)
        encoded=json.dumps(result);self.assertNotIn('SECRET_VALUE',encoded);self.assertNotIn('SECRET_DEPLOYMENT',encoded)
        self.assertIn('not tested',encoded)
    def test_missing_model_and_database_are_not_reported_healthy(self):
        self.model.unlink();self.db.unlink();result=self.run_doctor();self.assertFalse(result['healthy'])
        self.assertFalse(self.db.exists());statuses={v['name']:v['status'] for v in result['checks']}
        self.assertEqual(statuses['Model configuration'],'WARN');self.assertEqual(statuses['Collector'],'UNKNOWN')
    def test_stale_and_down_sources_are_not_healthy(self):
        self.put('sensor_health',{'time':self.now,'sources':[{'name':'Kernel audit','status':'LIVE'},{'name':'SSH journal','status':'DOWN'}]})
        self.assertIn('SSH journal: DOWN',json.dumps(self.run_doctor()))
        self.put('heartbeat',{'time':self.now-30});result=self.run_doctor()
        self.assertIn('Core heartbeat missing or stale',json.dumps(result));self.assertFalse(result['healthy'])
    def test_invalid_values_are_never_echoed(self):
        self.config.write_text('{"response_mode":"SECRET_VALUE"}');self.model.write_text('{"endpoint":"SECRET_VALUE"}')
        result=self.run_doctor();self.assertFalse(result['healthy']);self.assertNotIn('SECRET_VALUE',json.dumps(result))
    def test_disabled_optional_sources_do_not_mask_missing_kernel_audit(self):
        self.put('sensor_health',{'time':self.now,'sources':[{'name':'SSH journal','status':'DISABLED'}]})
        self.assertFalse(self.run_doctor()['healthy']);self.assertIn('unavailable',json.dumps(self.run_doctor()))
    def test_budget_reservation_is_visible_without_network(self):
        self.put('model_health',{'time':self.now,'status':'RESPONSE BUDGET RESERVED'})
        with patch('urllib.request.urlopen',side_effect=AssertionError('network forbidden')),patch('ai_worker.token',side_effect=AssertionError('network forbidden')):
            result=self.run_doctor()
        self.assertFalse(result['healthy']);self.assertIn('RESPONSE BUDGET RESERVED',json.dumps(result))

    def test_clock_skew_is_a_visible_warning(self):
        self.put('model_health',{'time':self.now,'status':'CLOCK SKEW'})
        result=self.run_doctor();self.assertFalse(result['healthy']);self.assertIn('CLOCK SKEW',json.dumps(result))

    def test_untrusted_source_name_cannot_inject_terminal_output(self):
        self.put('sensor_health',{'time':self.now,'sources':[{'name':'Kernel audit','status':'LIVE'},{'name':'bad\u001b[31m','status':'DOWN'}]})
        result=self.run_doctor();self.assertFalse(result['healthy'])
        self.assertNotIn('bad',json.dumps(result));self.assertIn('source status unavailable',json.dumps(result))

    def test_http_model_endpoint_is_not_reported_configured(self):
        self.model.write_text(json.dumps({'endpoint':'http://example.invalid','deployment':'example'}))
        result=self.run_doctor();self.assertFalse(result['healthy'])
        self.assertEqual(next(c['status'] for c in result['checks'] if c['name']=='Model configuration'),'UNKNOWN')

    def test_model_and_collector_database_mismatch_is_reported(self):
        config=json.loads(self.config.read_text());config['data_dir']='/var/lib/custom-aegis';self.config.write_text(json.dumps(config))
        check=next(c for c in self.run_doctor()['checks'] if c['name']=='Model configuration')
        self.assertEqual(check['status'],'WARN')
        self.assertIn('paths differ',check['detail'])
        model=json.loads(self.model.read_text());model['database_path']='/var/lib/custom-aegis/incidents.db';self.model.write_text(json.dumps(model))
        check=next(c for c in self.run_doctor()['checks'] if c['name']=='Model configuration')
        self.assertEqual(check['status'],'OK')

    def test_response_worker_storage_overload_and_audit_spool_checks(self):
        self.put('response_worker',{'time':self.now,'status':'online'})
        self.put('storage_health',{'pressure':False})
        ok=self.run_doctor();self.assertTrue(ok['healthy'])
        statuses={c['name']:c['status'] for c in ok['checks']}
        self.assertEqual(statuses['Response worker'],'OK');self.assertEqual(statuses['Storage'],'OK')
        self.put('response_worker',{'time':self.now,'status':'stopped'})
        self.put('storage_health',{'pressure':True})
        self.put('correlation_overload',{'time':self.now})
        self.put('sensor_health',{'time':self.now,'sources':[{'name':'Kernel audit','status':'LIVE'}],'audit_spool':{'dropped':3,'stream_gaps':1,'stream_gaps_reviewed':0}})
        bad=self.run_doctor();self.assertFalse(bad['healthy'])
        by_name={c['name']:c for c in bad['checks']}
        self.assertEqual(by_name['Response worker']['status'],'WARN')
        self.assertEqual(by_name['Storage']['status'],'WARN')
        self.assertEqual(by_name['Case enrollment']['status'],'WARN')
        self.assertEqual(by_name['Collector']['status'],'WARN')
        self.assertIn('Kernel audit: GAP',by_name['Collector']['detail'])

    def test_journal_gaps_parse_errors_and_review_queue_checks(self):
        self.put('sensor_health',{'time':self.now,'sources':[{'name':'Kernel audit','status':'LIVE'},{'name':'SSH journal','status':'LIVE'}],
                                  'journal':{'dropped_events':2},'journal_context':{'cursor_gap_at':self.now-5}})
        self.put('audit_parse_error',{'time':self.now,'error':'SECRET_ERR','count':1})
        with sqlite3.connect(self.db) as db:
            db.execute('CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, status TEXT)')
            db.execute("INSERT INTO cases VALUES ('c1','review_required'),('c2','observing')")
        result=self.run_doctor();self.assertFalse(result['healthy'])
        encoded=json.dumps(result);self.assertNotIn('SECRET_ERR',encoded)
        by_name={c['name']:c for c in result['checks']}
        self.assertIn('SSH journal: GAP',by_name['Collector']['detail'])
        self.assertIn('Journal context: GAP',by_name['Collector']['detail'])
        self.assertEqual(by_name['Parse errors']['status'],'WARN')
        self.assertEqual(by_name['Review queue']['status'],'WARN')
        self.assertIn('1 case(s)',by_name['Review queue']['detail'])

    def test_config_only_coverage_check_and_journal_ack_clearing(self):
        # --config-only validates config + model config without requiring a database.
        self.db.unlink()
        cfg_only=doctor.diagnose(self.config,self.model,self.db,self.now,config_only=True)
        self.assertTrue(cfg_only['healthy'])
        self.assertEqual([c['name'] for c in cfg_only['checks']],['Configuration','Model configuration'])
        # Recreate DB with acknowledged SSH journal gap + fresh coverage_check gaps.
        self.put('heartbeat',{'time':self.now,'pid':123,'boot_id':'boot'})
        self.put('model_health',{'time':self.now,'status':'IDLE'})
        self.put('sensor_health',{'time':self.now,'sources':[{'name':'Kernel audit','status':'LIVE'},{'name':'SSH journal','status':'LIVE'}],
                                  'journal':{'cursor_gap_at':self.now-5,'invalid_records':1,'dropped_events':0},
                                  'coverage_check':{'time':self.now,'gaps':2,'rows':[{'name':'Nginx','status':'NEEDS CONFIG','evidence':'nginx.service'}]}})
        self.put('journal_loss_ack_ssh',{'cursor_gap_at':self.now-5,'invalid_records':1,'dropped_events':0})
        res=self.run_doctor();self.assertFalse(res['healthy'])
        by_name={c['name']:c for c in res['checks']}
        self.assertEqual(by_name['Collector']['status'],'OK')
        self.assertEqual(by_name['Coverage']['status'],'WARN')
        self.assertIn('2 coverage review item(s)',by_name['Coverage']['detail'])

    def test_diff_defaults_and_model_auth_mode_reporting(self):
        self.config.write_text(json.dumps({'response_mode':'enforce','lab_response_enabled':True,'block_seconds':120,'auto_access_logs':False}))
        diff=doctor.diff_defaults(self.config)
        keys={row['key']:row for row in diff['differences']}
        self.assertEqual(keys['response_mode']['default'],'observe')
        self.assertEqual(keys['response_mode']['configured'],'enforce')
        self.assertEqual(keys['block_seconds']['configured'],120)
        self.assertIn('response_mode=enforce (automatic containment enabled)',diff['elevated'])
        self.assertIn('lab_response_enabled=true',diff['elevated'])
        # Model configuration reports auth_mode without disclosing token_file path.
        self.model.write_text(json.dumps({'endpoint':'https://example.invalid','deployment':'m','auth_mode':'bearer_file','token_file':'/etc/defense-agent/SECRET_TOKEN_PATH'}))
        res=doctor.diagnose(self.config,self.model,self.db,self.now,config_only=True)
        model_check=next(c for c in res['checks'] if c['name']=='Model configuration')
        self.assertEqual(model_check['status'],'OK')
        self.assertIn('bearer_file',model_check['detail'])
        self.assertNotIn('SECRET_TOKEN_PATH',json.dumps(res))

    def test_audit_parse_ack_clears_warning_and_bearer_token_file_safety_checks(self):
        # Unacknowledged audit parse error triggers Parse errors WARN; matching ack clears it, newer count re-opens it.
        self.put('audit_parse_error',{'time':self.now,'count':2})
        self.assertIn('Parse errors',{c['name'] for c in self.run_doctor()['checks']})
        self.put('audit_parse_ack',{'time':self.now,'count':2})
        cleared=self.run_doctor()
        self.assertTrue(cleared['healthy'])
        self.assertNotIn('Parse errors',{c['name'] for c in cleared['checks']})
        self.put('audit_parse_error',{'time':self.now,'count':3})
        self.assertIn('Parse errors',{c['name'] for c in self.run_doctor()['checks']})
        # Existing world-readable bearer_file triggers WARN without leaking the file path.
        secret_file=self.root/'SECRET_BEARER_TOKEN'
        secret_file.write_text('tok-123\n');secret_file.chmod(0o644)
        self.model.write_text(json.dumps({'endpoint':'https://example.invalid','deployment':'m','auth_mode':'bearer_file','token_file':str(secret_file)}))
        bad_perm=doctor.diagnose(self.config,self.model,self.db,self.now,config_only=True)
        mc=next(c for c in bad_perm['checks'] if c['name']=='Model configuration')
        self.assertEqual(mc['status'],'WARN');self.assertIn('unsafe',mc['detail'])
        self.assertNotIn('SECRET_BEARER_TOKEN',json.dumps(bad_perm))
        # Tightening permissions to 0600 restores OK.
        secret_file.chmod(0o600)
        ok_perm=doctor.diagnose(self.config,self.model,self.db,self.now,config_only=True)
        self.assertEqual(next(c for c in ok_perm['checks'] if c['name']=='Model configuration')['status'],'OK')
        # Missing bearer_file in full mode (not config_only) warns without leaking path.
        secret_file.unlink()
        missing=self.run_doctor()
        mc_missing=next(c for c in missing['checks'] if c['name']=='Model configuration')
        self.assertEqual(mc_missing['status'],'WARN');self.assertIn('missing',mc_missing['detail'])
        self.assertNotIn('SECRET_BEARER_TOKEN',json.dumps(missing))
