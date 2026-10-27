"""Run local synthetic evaluation; never calls live collector."""
import sys, json, csv, time, platform, unittest, io
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from wfi.fixtures import create
from wfi.analyze import analyze
from wfi.integrity import sha256, verify
from wfi.common import fresh, save, now
def main():
    import argparse
    p=argparse.ArgumentParser(); p.add_argument('--out',required=True); a=p.parse_args()
    out=fresh(a.out); rows=[]
    for scenario in ('healthy','missing','malformed'):
        for repeat in range(1,11):
            run=out/f'{scenario}_{repeat:02}'; run.mkdir()
            c=create(run/'case',scenario); t=time.perf_counter(); summary=analyze(c,run/'analysis'); elapsed=time.perf_counter()-t
            rows.append({'scenario':scenario,'repeat':repeat,'records':summary['records'],'expected_intact_records':7,'retained_percent':summary['records']/7*100,'issues':len(summary['issues']),'analysis_seconds':elapsed,'timeline_sha256':sha256(run/'analysis/timeline.json'),'case_verified':not verify(c)})
    with (out/'measurements.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    stream=io.StringIO(); suite=unittest.defaultTestLoader.discover('tests'); t=time.perf_counter()
    result=unittest.TextTestRunner(stream=stream,verbosity=2).run(suite)
    (out/'unit-tests.txt').write_text(stream.getvalue(),encoding='utf-8')
    info={'executed_utc':now(),'python':sys.version,'platform':platform.platform(),'runs':len(rows),'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'test_seconds':time.perf_counter()-t,'live_collection_executed':False,'matching_pairs':sum(rows[k]['timeline_sha256']==rows[k+1]['timeline_sha256'] for k in range(0,30,2)),'repeat_pairs':15}
    save(out/'environment.json',info); print(json.dumps(info,indent=2)); return 0 if result.wasSuccessful() else 1
if __name__=='__main__': raise SystemExit(main())
