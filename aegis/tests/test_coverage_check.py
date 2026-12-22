import os,pathlib,stat,sys,threading,time,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import coverage_check as coverage,console

class Coverage(unittest.TestCase):
    def setUp(self):
        self.facts=dict(services={},services_available=True,rules=['lab_root_exec','aegis_session_exec','aegis_identity','aegis_persistence'])
        self.health=dict(time=100,sources=[dict(name=n,status='QUIET',reason='Alive; quiet') for n in ('Kernel audit','SSH journal','Service journal')],system_log_coverage=dict(mode='journal',enabled=True))
    def assess(self,c=None,files=None):
        return coverage.assess(c or {},self.health,self.facts,lambda p:(files or {}).get(p,{'kind':'missing'}),100)
    def test_running_database_is_not_inferred_covered_by_service_journal(self):
        self.facts['services']['postgresql.service']=dict(LoadState='loaded',ActiveState='active')
        row=next(r for r in self.assess()['rows'] if r['name']=='PostgreSQL')
        self.assertEqual(row['status'],'NEEDS CONFIG');self.assertIn('JSONL',row['next_step'])
    def test_nginx_journal_configuration_does_not_cover_http_file(self):
        self.facts['services']['nginx.service']=dict(LoadState='loaded',ActiveState='active')
        report=self.assess({'journal_units':['nginx.service']})
        self.assertEqual(next(r['status'] for r in report['rows'] if r['name']=='Nginx'),'NEEDS CONFIG')
    def test_quiet_custom_file_and_parsed_file_are_distinct(self):
        c={'application_sources':[dict(name='custom',application='custom',path='/logs/custom',format='jsonl')]}
        files={'/logs/custom':dict(kind='file',uid=0,mode=stat.S_IFREG|0o600)}
        self.assertEqual(self.assess(c,files)['rows'][-1]['status'],'CONFIGURED')
        self.health['sources'].append(dict(name='App custom',status='QUIET',parsed=1))
        self.assertEqual(self.assess(c,files)['rows'][-1]['status'],'OBSERVED')
        self.health['sources'][-1]['unrecognized']=1
        self.assertEqual(self.assess(c,files)['rows'][-1]['status'],'FORMAT REVIEW')
    def test_missing_symlink_owner_and_permissions_never_mark_covered(self):
        c={'application_sources':[dict(name='custom',path='/logs/custom',format='jsonl')]}
        for info,wanted in (({'kind':'missing'},'MISSING'),({'kind':'unsafe'},'UNSAFE'),({'kind':'unknown'},'UNKNOWN'),(dict(kind='file',uid=2,mode=0o600),'UNSAFE'),(dict(kind='file',uid=0,mode=0o666),'UNSAFE')):
            with self.subTest(info=info):self.assertEqual(self.assess(c,{'/logs/custom':info})['rows'][-1]['status'],wanted)
    def test_known_directory_with_one_adapter_is_only_partial(self):
        c={'application_sources':[dict(name='db',path='/var/log/postgresql/export.jsonl',format='jsonl')]}
        files={'/var/log/postgresql':{'kind':'directory'},'/var/log/postgresql/export.jsonl':dict(kind='file',uid=0,mode=0o600)}
        self.assertEqual(next(r['status'] for r in self.assess(c,files)['rows'] if r['name']=='PostgreSQL'),'PARTIAL')
    def test_missing_rules_disabled_system_and_unavailable_inventory_are_explicit(self):
        self.facts.update(rules=[],services_available=False);self.health['system_log_coverage']['enabled']=False
        report=self.assess({'persistence_enabled':True});text=str(report)
        self.assertIn('RULES MISSING',text);self.assertIn('aegis_persistence',text);self.assertIn('DISABLED',text);self.assertIn('Service discovery',text)
        self.facts['rules']=None
        self.assertEqual(next(r['status'] for r in self.assess()['rows'] if r['name']=='Selected audit rules'),'UNKNOWN')
    def test_inventory_parses_metadata_only_and_does_not_expose_rule_contents(self):
        with patch.object(coverage,'command',side_effect=['Id=nginx.service\nLoadState=loaded\nActiveState=active\n','-w /secret-file -p wa -k aegis_identity\n-a always,exit -S execve -F key=lab_root_exec']):
            facts=coverage.inventory()
        self.assertEqual(facts['rules'],['aegis_identity','lab_root_exec']);self.assertNotIn('secret-file',str(facts))
    def test_auth_watch_checks_path_permissions_and_key_without_exposing_other_paths(self):
        rules='\n'.join(('-w /etc/ssh/sshd_config -p wa -k aegis_identity','-w /etc/pam.d -p w -k aegis_identity','-w /etc/security/access.conf -p wa -k another_key','-w /not-public -p wa -k aegis_identity'))
        with patch.object(coverage,'command',side_effect=['Id=sshd.service\nLoadState=loaded\nActiveState=active\n',rules]):facts=coverage.inventory()
        self.assertTrue(facts['identity_watches']['/etc/ssh/sshd_config'])
        self.assertFalse(facts['identity_watches']['/etc/pam.d'])
        self.assertFalse(facts['identity_watches']['/etc/security/access.conf'])
        self.assertNotIn('/not-public',str(facts))
        self.facts.update(facts)
        files={p:{'kind':'file'} for p in coverage.AUTH_WATCHES}
        rows={r['name']:r['status'] for r in self.assess({'persistence_enabled':True},files)['rows']}
        self.assertEqual(rows['Auth watch /etc/ssh/sshd_config'],'WATCH PRESENT')
        self.assertEqual(rows['Auth watch /etc/pam.d'],'RULES MISSING')
        self.assertEqual(rows['Auth watch /etc/security/access.conf'],'RULES MISSING')
        files['/etc/pam.d']={'kind':'missing'}
        self.assertEqual(next(r['status'] for r in self.assess({'persistence_enabled':True},files)['rows'] if r['name']=='Auth watch /etc/pam.d'),'MISSING')
        self.facts['identity_watches']=None
        self.assertEqual(next(r['status'] for r in self.assess({'persistence_enabled':True},files)['rows'] if r['name']=='Auth watch /etc/ssh/sshd_config'),'UNKNOWN')

    def test_disabled_file_sensor_is_visible(self):
        self.assertEqual(next(r['status'] for r in self.assess()['rows'] if r['name']=='Authentication configuration watches'),'DISABLED')
    def test_probe_never_blocks_intake_or_spawns_duplicate_worker(self):
        started=threading.Event();release=threading.Event();probe=coverage.Probe({})
        def slow():started.set();release.wait(3);return self.facts
        with patch.object(coverage,'inventory',side_effect=slow) as inventory:
            try:
                self.assertEqual(probe.poll(self.health,100),{});self.assertTrue(started.wait(1))
                thread=probe.thread;probe.poll(self.health,1000);self.assertIs(probe.thread,thread);self.assertEqual(inventory.call_count,1)
            finally:release.set();probe.thread.join(2)
        self.assertTrue(probe.result['rows'])
    def test_stale_core_does_not_display_old_ready_states(self):
        report=self.assess()
        self.assertIn('stale',' '.join(coverage.lines(report,100,100,False)))
        self.assertIn('stale',' '.join(coverage.lines(report,100,221)))
        self.assertNotIn('[READY]',' '.join(coverage.lines(report,100,221)))
    def test_metadata_does_not_open_fifo_or_follow_symlinks(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            fifo=pathlib.Path(tmp)/'fifo';os.mkfifo(fifo)
            link=pathlib.Path(tmp)/'link';link.symlink_to(fifo)
            for p in (fifo,link):self.assertEqual(coverage.metadata(p)['kind'],'unsafe')
    def test_collector_gaps_remain_review_items(self):
        self.health['sources'][0]['status']='GAP'
        report=self.assess();self.assertEqual(report['gaps'],4)
        self.assertTrue(any(getattr(line,'level',None)=='warning' and '[GAP]' in line for line in coverage.lines(report,104,100)))
    def test_source_screen_safely_renders_report(self):
        report=self.assess();report['rows'][0]['name']='test\x1b[2J'
        self.health['coverage_check']=report
        lines=console.source_lines({'sensor_health':self.health},104,100)
        self.assertIn('COVERAGE CHECK',' '.join(lines));self.assertNotIn('\x1b',' '.join(lines))
        self.assertTrue(all(console.cells(line)<=104 for line in lines))

    def test_logging_watch_inventory_reports_missing_and_present_paths(self):
        rules='-w /etc/audit/rules.d -p wa -k aegis_identity\n-w /etc/rsyslog.d -p w -k aegis_identity'
        with patch.object(coverage,'command',side_effect=['Id=sshd.service\nLoadState=loaded\nActiveState=active\n',rules]):facts=coverage.inventory()
        self.facts.update(facts)
        files={'/etc/audit/rules.d':{'kind':'directory'},'/etc/rsyslog.d':{'kind':'directory'}}
        rows={r['name']:r['status'] for r in self.assess({'persistence_enabled':True},files)['rows']}
        self.assertEqual(rows['Log watch /etc/audit/rules.d'],'WATCH PRESENT')
        self.assertEqual(rows['Log watch /etc/rsyslog.d'],'RULES MISSING')
        self.assertEqual(rows['Log watch /etc/audit/auditd.conf'],'MISSING')

    def test_shell_startup_watch_inventory_respects_key_and_permissions(self):
        rules='-w /etc/profile.d -p wa -k aegis_persistence\n-w /etc/profile -p w -k aegis_persistence'
        with patch.object(coverage,'command',side_effect=['Id=sshd.service\nLoadState=loaded\nActiveState=active\n',rules]):facts=coverage.inventory()
        self.facts.update(facts)
        files={'/etc/profile.d':{'kind':'directory'},'/etc/profile':{'kind':'file'}}
        rows={r['name']:r['status'] for r in self.assess({'persistence_enabled':True},files)['rows']}
        self.assertEqual(rows['Shell watch /etc/profile.d'],'WATCH PRESENT')
        self.assertEqual(rows['Shell watch /etc/profile'],'RULES MISSING')

    def test_modern_auditctl_field_syntax_is_recognized(self):
        rules='\n'.join((
            '-a always,exit -S all -F path=/etc/ssh/sshd_config -F perm=wa -F key=aegis_identity',
            '-a always,exit -S all -F dir=/etc/pam.d -F perm=rwa -F key=aegis_identity',
            '-a always,exit -S all -F dir=/etc/profile.d -F perm=wa -k aegis_persistence',
            '-a always,exit -S all -F path=/etc/profile -F perm=r -F key=aegis_persistence',
        ))
        with patch.object(coverage,'command',side_effect=['Id=sshd.service\nLoadState=loaded\nActiveState=active\n',rules]):
            facts=coverage.inventory()
        self.assertTrue(facts['identity_watches']['/etc/ssh/sshd_config'])
        self.assertTrue(facts['identity_watches']['/etc/pam.d'])
        self.assertTrue(facts['shell_watches']['/etc/profile.d'])
        self.assertFalse(facts['shell_watches']['/etc/profile'])

if __name__=='__main__':unittest.main()
