import unittest, tempfile, json, csv
from pathlib import Path
from unittest.mock import patch
from wfi.fixtures import create
from wfi.analyze import analyze, stamp, events
from wfi.integrity import verify, seal
from wfi.collect import collect
class Tests(unittest.TestCase):
    def setUp(self):
        base=Path('work/test-temp'); base.mkdir(parents=True,exist_ok=True)
        self.tmp=tempfile.TemporaryDirectory(dir=base); self.addCleanup(self.tmp.cleanup); self.root=Path(self.tmp.name).resolve()
    def case(self,s='healthy'): return create(self.root/'case',s)
    def test_ground_truth(self):
        s=analyze(self.case(),self.root/'report'); self.assertEqual(s['records'],7); self.assertEqual(s['flagged'],5); self.assertEqual(s['issues'],[])
    def test_missing(self):
        s=analyze(self.case('missing'),self.root/'r'); self.assertEqual(s['records'],5); self.assertEqual(len(s['issues']),1)
    def test_malformed(self):
        s=analyze(self.case('malformed'),self.root/'r'); self.assertEqual(s['records'],3); self.assertEqual(len(s['issues']),1)
    def test_tamper(self):
        c=self.case(); (c/'raw/System.xml').write_text('tamper'); self.assertTrue(verify(c))
        with self.assertRaises(ValueError): analyze(c,self.root/'r')
    def test_delete(self):
        c=self.case(); (c/'raw/registry.json').unlink(); self.assertTrue(verify(c))
    def test_extra(self):
        c=self.case(); (c/'new').write_text('extra'); self.assertTrue(verify(c))
    def test_traversal(self):
        c=self.case(); (c/'manifest.json').write_text(json.dumps({'files':[{'path':'../escape','size':0,'sha256':''}]})); self.assertIn('unsafe path',verify(c))
    def test_consent_precedes_access(self):
        with patch('wfi.collect.run_command') as cmd:
            with self.assertRaises(PermissionError): collect(self.root/'live')
            cmd.assert_not_called(); self.assertFalse((self.root/'live').exists())
    def test_no_overwrite(self):
        self.case()
        with self.assertRaises(FileExistsError): create(self.root/'case')
    def test_output_is_separate(self):
        c=self.case()
        with self.assertRaises(ValueError): analyze(c,c/'report')
    def test_html_escape(self):
        analyze(self.case(),self.root/'r'); s=(self.root/'r/report.html').read_text(); self.assertNotIn('<script>',s); self.assertIn('&lt;script&gt;',s); self.assertIn('<html lang="en">',s); self.assertIn('prompts for manual review',s); self.assertIn('At a glance',s); self.assertIn('<th>Time (UTC)</th>',s); self.assertIn('Timeline records',s); self.assertNotIn('<th>timestamp_utc</th>',s)
    def test_csv_guard(self):
        from wfi.analyze import FIELDS
        # Inject a formula at start of event description to exercise actual export guard.
        c=self.case()
        p=c/'raw/System.xml'; p.write_text(p.read_text().replace('Name="Synthetic"','Name="=Synthetic"')); seal(c)
        analyze(c,self.root/'r')
        with (self.root/'r/timeline.csv').open(encoding='utf-8-sig',newline='') as f: rows=list(csv.DictReader(f))
        self.assertTrue(rows[0]['description'].startswith("'="))
    def test_utc(self): self.assertEqual(stamp('2026-01-01T11:00:00+02:00'),'2026-01-01T09:00:00+00:00')
    def test_naive_rejected(self):
        with self.assertRaises(ValueError): stamp('2026-01-01T11:00:00')
    def test_repeat(self):
        c=self.case(); analyze(c,self.root/'a'); analyze(c,self.root/'b')
        self.assertEqual((self.root/'a/timeline.json').read_bytes(),(self.root/'b/timeline.json').read_bytes())
    def test_entity_rejected(self):
        p=self.root/'bad.xml'; p.write_text('<!DOCTYPE x [<!ENTITY x "a">]><Events/>')
        with self.assertRaises(ValueError): list(events(p))
    def test_report_integrity(self):
        analyze(self.case(),self.root/'r'); self.assertEqual(verify(self.root/'r'),[])
    def test_invalid_channel(self):
        with patch('wfi.collect.platform.system',return_value='Windows'):
            with self.assertRaises(ValueError): collect(self.root/'x',True,('System & bad',))
    def test_mocked_live_success(self):
        import types, subprocess
        fake=types.SimpleNamespace(HKEY_CURRENT_USER=1,HKEY_LOCAL_MACHINE=2,KEY_WOW64_64KEY=256,KEY_WOW64_32KEY=512,KEY_READ=1,OpenKey=lambda *a: (_ for _ in ()).throw(FileNotFoundError()))
        win=self.root/'Windows'; (win/'Prefetch').mkdir(parents=True)
        (win/'Prefetch/DEMO.pf').write_bytes(b'fake')
        def cmd(args):
            if args[1]=='epl': Path(args[3]).write_bytes(b'fake evtx'); return types.SimpleNamespace(stdout=b'')
            return types.SimpleNamespace(stdout='<Events/>'.encode('utf-16'))
        with patch.dict('sys.modules',{'winreg':fake}), patch.dict('os.environ',{'SystemRoot':str(win)}), patch('wfi.collect.platform.system',return_value='Windows'), patch('wfi.collect.platform.platform',return_value='Mock Windows'), patch('wfi.collect.run_command',side_effect=cmd):
            c=collect(self.root/'live',True,copy_prefetch=True)
        self.assertEqual(verify(c),[]); self.assertEqual((c/'raw/prefetch/DEMO.pf').read_bytes(),b'fake')
    def test_mocked_live_permission_failures(self):
        import types
        fake=types.SimpleNamespace(HKEY_CURRENT_USER=1,HKEY_LOCAL_MACHINE=2,KEY_WOW64_64KEY=256,KEY_WOW64_32KEY=512,KEY_READ=1,OpenKey=lambda *a: (_ for _ in ()).throw(PermissionError('denied')))
        with patch.dict('sys.modules',{'winreg':fake}), patch.dict('os.environ',{'SystemRoot':str(self.root/'absent')}), patch('wfi.collect.platform.system',return_value='Windows'), patch('wfi.collect.platform.platform',return_value='Mock Windows'), patch('wfi.collect.run_command',side_effect=PermissionError('denied')):
            c=collect(self.root/'live',True)
        meta=json.loads((c/'acquisition.json').read_text()); self.assertEqual(len(meta['statuses']),11); self.assertTrue(all(s['status']=='error' for s in meta['statuses'])); self.assertEqual(verify(c),[])
if __name__=='__main__': unittest.main()
