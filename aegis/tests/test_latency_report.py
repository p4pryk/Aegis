import json
import sqlite3
import unittest

import latency_report


class LatencyReport(unittest.TestCase):
    def test_missing_and_invalid_samples_do_not_skew_percentiles(self):
        db=sqlite3.connect(':memory:')
        db.execute('CREATE TABLE case_timings(collection_ms,model_queue_ms,model_ms,result_wait_ms,response_ms)')
        db.executemany('INSERT INTO case_timings VALUES (?,?,?,?,?)',[(10,1,None,3,None),(30,2,9,4,12),(20,3,-1,5,16)])
        db.execute('CREATE TABLE response_steps(status,result_json)')
        db.executemany('INSERT INTO response_steps VALUES (?,?)',[('executed',json.dumps({'reaction_ms':45})),('executed','bad'),('pending','{}')])
        report=latency_report.summarize(db)
        self.assertEqual(report['stages']['collection_ms']['p50'],20)
        self.assertEqual(report['stages']['collection_ms']['p95'],30)
        self.assertEqual(report['stages']['model_ms']['samples'],1)
        self.assertEqual(report['stages']['model_ms']['missing_or_invalid'],2)
        self.assertEqual(report['reaction_from_last_evidence_ms']['samples'],1)
        self.assertEqual(report['reaction_from_last_evidence_ms']['missing_or_invalid'],1)
        self.assertEqual(latency_report.summarize(db,1)['case_samples'],1)
        with self.assertRaises(ValueError):latency_report.summarize(db,10001)

    def test_since_window_filtering_and_text_formatting(self):
        import pathlib,subprocess,sys,tempfile
        now=1_800_000_000.0
        with tempfile.TemporaryDirectory() as folder:
            path=pathlib.Path(folder)/'with space'/'incidents.db';path.parent.mkdir()
            with sqlite3.connect(path) as db:
                db.execute('CREATE TABLE cases(id TEXT PRIMARY KEY,updated_at REAL)')
                db.execute('CREATE TABLE case_timings(case_id TEXT,collection_ms REAL,model_queue_ms REAL,model_ms REAL,result_wait_ms REAL,response_ms REAL)')
                db.execute('CREATE TABLE response_steps(case_id TEXT,status TEXT,result_json TEXT)')
                db.executemany('INSERT INTO cases VALUES (?,?)',[('old',now-7200),('new',now-60)])
                db.executemany('INSERT INTO case_timings VALUES (?,?,?,?,?,?)',[('old',500,100,900,50,80),('new',25,10,40,5,12)])
                db.executemany('INSERT INTO response_steps VALUES (?,?,?)',[('old','executed',json.dumps({'reaction_ms':999})),('new','executed',json.dumps({'reaction_ms':88}))])
                db.commit()
                recent=latency_report.summarize(db,since_seconds=300,now=now)
                self.assertEqual(recent['case_samples'],1);self.assertEqual(recent['since_seconds'],300)
                self.assertEqual(recent['stages']['collection_ms']['p50'],25)
                self.assertEqual(recent['reaction_from_last_evidence_ms']['p50'],88)
                for bad in (0,-10,float('nan')):
                    with self.assertRaises(ValueError):latency_report.summarize(db,since_seconds=bad,now=now)
            rendered=latency_report.format_text(recent)
            self.assertIn('last 300s',rendered);self.assertIn('collection_ms',rendered);self.assertIn('reaction_from_last_evidence_ms',rendered)
            out=subprocess.check_output([sys.executable,str(pathlib.Path(latency_report.__file__)),'--database',str(path),'--text'],text=True)
            self.assertIn('AEGIS / RECORDED LATENCY SUMMARY',out)
