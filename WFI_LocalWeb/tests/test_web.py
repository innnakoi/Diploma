import csv
import http.client
import io
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from wfi.fixtures import create
from wfi.web import Store, Server

class WebTests(unittest.TestCase):
    def setUp(self):
        base=Path('work/web-tests');base.mkdir(parents=True,exist_ok=True)
        self.tmp=tempfile.TemporaryDirectory(dir=base);self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve();self.store=Store(self.root/'data')
        self.server=Server(('127.0.0.1',0),self.store)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.stop)
    def stop(self):
        self.server.shutdown();self.server.server_close();self.thread.join()
    def req(self,path,body=None,token=True,headers=None):
        c=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=10)
        h={'X-WFI-Token':self.server.token} if token else {}
        if headers:h.update(headers)
        if body is not None:h['Content-Type']='application/json'
        c.request('POST' if body is not None else 'GET',path,json.dumps(body) if body is not None else None,h)
        r=c.getresponse();data=r.read();code=r.status;rh=dict(r.getheaders());c.close()
        return code,data,rh
    def run_job(self,body):
        code,data,_=self.req('/api/cases',body);self.assertEqual(code,202)
        ident=json.loads(data)['id']
        for _ in range(200):
            job=self.store.jobs[ident]
            if job['state']!='running':return job
            time.sleep(.02)
        self.fail('Job timeout')
    def demo(self):
        j=self.run_job({'kind':'demo'});self.assertEqual(j['state'],'done');return j['case_id']
    def test_static_and_csp(self):
        code,data,h=self.req('/',token=False);self.assertEqual(code,200);self.assertIn('FORENSIC',data.decode());self.assertIn('<html lang="en">',data.decode());self.assertNotIn('/menu.js',data.decode());self.assertIn("frame-ancestors 'none'",h['Content-Security-Policy']);self.assertNotIn('https://',data.decode())
    def test_menu_controller_is_in_main_script(self):
        code,data,headers=self.req('/app.js',token=False)
        self.assertEqual(code,200)
        self.assertIn('text/javascript',headers['Content-Type'])
        self.assertIn(b'menu-open',data)
    def test_background_image_is_served_locally(self):
        code,data,headers=self.req('/background.jpg',token=False)
        self.assertEqual(code,200)
        self.assertEqual(headers['Content-Type'],'image/jpeg')
        self.assertTrue(data.startswith(b'\xff\xd8\xff'))
    def test_no_token_no_data(self): self.assertEqual(self.req('/api/cases',token=False)[0],403)
    def test_host_rebinding_rejected(self): self.assertEqual(self.req('/api/cases',headers={'Host':'evil.test'})[0],403)
    def test_foreign_origin_rejected(self): self.assertEqual(self.req('/api/cases',headers={'Origin':'https://evil.test'})[0],403)
    def test_live_requires_consent(self):
        with patch('wfi.web.collect') as collector:
            self.assertEqual(self.req('/api/cases',{'kind':'live'})[0],403);collector.assert_not_called()
    def test_demo_summary(self):
        ident=self.demo();code,data,_=self.req('/api/cases/'+ident);s=json.loads(data)
        self.assertEqual(code,200);self.assertEqual(s['summary']['records'],7);self.assertEqual(s['meta']['mode'],'synthetic')
    def test_filter_search_source_flag_date(self):
        ident=self.demo();base='/api/cases/'+ident+'/timeline?'
        for query,count in [('source=registry',2),('source=events',4),('flag=review',5),('q=DEMO-000',1),('from=2026-01-02',0),('to=2025-12-31',0)]:
            self.assertEqual(json.loads(self.req(base+query)[1])['total'],count)
        self.assertEqual(self.req(base+'from=not-date')[0],400)
    def test_exports(self):
        ident=self.demo()
        for kind in ('html','csv','json','summary','filtered'):
            code,data,h=self.req('/api/cases/'+ident+'/export?format='+kind)
            self.assertEqual(code,200);self.assertTrue(data);self.assertIn('attachment',h['Content-Disposition'])
    def test_filtered_csv_formula_guard(self):
        ident=self.demo();p=self.store.folder(ident)/'report/timeline.json'
        rows=json.loads(p.read_text());rows[0]['description']='=1+2';p.write_text(json.dumps(rows),encoding='utf-8')
        from wfi.integrity import seal
        seal(p.parent)
        code,data,_=self.req('/api/cases/'+ident+'/export?format=filtered')
        self.assertEqual(code,200);self.assertEqual(list(csv.DictReader(io.StringIO(data.decode('utf-8-sig'))))[0]['description'],"'=1+2")
    def test_tamper_blocks_export(self):
        ident=self.demo();(self.store.folder(ident)/'case/raw/registry.json').write_text('[]')
        r=json.loads(self.req('/api/cases/'+ident+'/verify',{})[1]);self.assertFalse(r['ok'])
        self.assertEqual(self.req('/api/cases/'+ident+'/export?format=csv')[0],400)
    def test_import_preserves_source(self):
        src=create(self.root/'external');before=(src/'manifest.json').read_bytes()
        j=self.run_job({'kind':'import','path':str(src),'consent':True})
        self.assertEqual(j['state'],'done');self.assertEqual((src/'manifest.json').read_bytes(),before)
        self.assertEqual(len(self.store.rows(j['case_id'])),7)
    def test_invalid_import_rejected(self):
        j=self.run_job({'kind':'import','path':'\\\\server\\share','consent':True});self.assertEqual(j['state'],'error')
    def test_missing_and_malformed_demos(self):
        for scenario,expected in [('missing',5),('malformed',3)]:
            j=self.run_job({'kind':'demo','scenario':scenario});self.assertEqual(j['state'],'done');self.assertEqual(len(self.store.rows(j['case_id'])),expected)
    def test_busy_rejected(self):
        self.store.lock.acquire()
        try:self.assertEqual(self.req('/api/cases',{'kind':'demo'})[0],409)
        finally:self.store.lock.release()
    def test_case_path_validation(self): self.assertEqual(self.req('/api/cases/invalid')[0],400)
    def test_unknown_export_rejected(self):
        ident=self.demo();self.assertEqual(self.req('/api/cases/'+ident+'/export?format=exe')[0],400)
    def test_pagination(self):
        ident=self.demo();p=self.store.folder(ident)/'report/timeline.json'
        rows=json.loads(p.read_text());p.write_text(json.dumps(rows*10),encoding='utf-8')
        page=json.loads(self.req('/api/cases/'+ident+'/timeline?page=2')[1])
        self.assertEqual(page['total'],70);self.assertEqual(len(page['rows']),30);self.assertEqual(page['page'],2)
    def test_bad_request_and_missing_case(self):
        self.assertEqual(self.req('/api/cases',{'kind':'shell'})[0],400)
        self.assertEqual(self.req('/api/cases/'+'0'*32)[0],404)
if __name__=='__main__':unittest.main()
