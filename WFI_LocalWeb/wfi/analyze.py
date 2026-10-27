import json, csv, html
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime, timezone
from .common import fresh, save
from .integrity import verify, seal
FIELDS=['timestamp_utc','time_kind','source','record_id','event_id','description','flag']
NS={'e':'http://schemas.microsoft.com/win/2004/08/events/event'}
def stamp(s):
    d=datetime.fromisoformat(s.replace('Z','+00:00'))
    if d.tzinfo is None: raise ValueError('Timestamp lacks timezone')
    return d.astimezone(timezone.utc).isoformat()
def events(path):
    # Local bounded XML only; DTD/entity declarations rejected.
    if path.stat().st_size>64*1024*1024: raise ValueError('XML exceeds 64 MiB analysis limit')
    data=path.read_bytes()
    if b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper(): raise ValueError('DTD/entities prohibited')
    root=ET.fromstring(data)
    for e in root.findall('.//e:Event',NS):
        sys=e.find('e:System',NS)
        if sys is None: raise ValueError('Missing System')
        eid=sys.findtext('e:EventID','',NS); rid=sys.findtext('e:EventRecordID','',NS)
        t=sys.find('e:TimeCreated',NS)
        desc='; '.join((x.attrib.get('Name','Data')+'='+''.join(x.itertext())) for x in e.findall('.//e:EventData/e:Data',NS))
        yield dict(zip(FIELDS,[stamp(t.attrib['SystemTime']),'event_time',path.name,rid,eid,desc,'review' if eid in ('4625','7045','1102') else '']))
def analyze(case,output):
    case=Path(case).resolve()
    errors=verify(case)
    if errors: raise ValueError('Integrity verification failed: '+repr(errors))
    out=Path(output).resolve()
    if out.is_relative_to(case): raise ValueError('Analysis output must be outside evidence')
    out=fresh(out); rows=[]; issues=[]
    for p in sorted((case/'raw').glob('*.xml')):
        try: rows.extend(list(events(p)))
        except Exception as e: issues.append({'source':p.name,'error':str(e)})
    for name in ('registry','prefetch'):
        p=case/'raw'/f'{name}.json'
        try:
            records=json.loads(p.read_text(encoding='utf-8'))
            for r in records:
                try:
                    if name=='registry':
                        text=f"{r['key']} | {r['name']} = {r['value']}"
                        row=[stamp(r['observed_utc']),'observation_time',name,'','',text,'autostart_review']
                    else: row=[stamp(r['mtime_utc']),'filesystem_mtime',name,'','',f"{r['name']} | {r['size']} bytes; no execution time parsed",'']
                    rows.append(dict(zip(FIELDS,row)))
                except (KeyError,ValueError,TypeError) as e: issues.append({'source':name,'error':str(e)})
        except (OSError,ValueError,TypeError) as e: issues.append({'source':name,'error':str(e)})
    rows.sort(key=lambda r:(r['timestamp_utc'],r['source'],r['record_id'],r['description']))
    # Spreadsheet formula protection for every user-controlled text cell.
    with (out/'timeline.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=FIELDS); w.writeheader()
        w.writerows({k:("'"+str(v) if str(v).lstrip().startswith(('=','+','-','@')) else v) for k,v in r.items()} for r in rows)
    acquisition=json.loads((case/'acquisition.json').read_text(encoding='utf-8'))
    summary={'records':len(rows),'by_source':{s:sum(r['source']==s for r in rows) for s in sorted({r['source'] for r in rows})},'flagged':sum(bool(r['flag']) for r in rows),'issues':issues,'acquisition_mode':acquisition.get('mode'),'collection_statuses':acquisition.get('statuses',[]),'evidence_manifest_sha256':__import__('wfi.integrity',fromlist=['sha256']).sha256(case/'manifest.json')}
    save(out/'summary.json',summary); save(out/'timeline.json',rows)
    labels={'timestamp_utc':'Time (UTC)','time_kind':'Time meaning','source':'Source','record_id':'Record ID','event_id':'Event ID','description':'Details','flag':'Review'}
    meanings={'event_time':'Event time','observation_time':'Registry observation','filesystem_mtime':'File modified'}
    body_rows=[]
    for row in rows:
        timestamp=row['timestamp_utc'].replace('T',' ').replace('+00:00',' UTC')
        source={'registry':'Registry','prefetch':'Prefetch'}.get(row['source'],row['source'])
        flag='Needs review' if row['flag'] else 'No flag'
        values=[timestamp,meanings.get(row['time_kind'],row['time_kind']),source,row['record_id'] or '—',row['event_id'] or '—',row['description'],flag]
        cells=''.join('<td>'+html.escape(str(value))+'</td>' for value in values)
        body_rows.append('<tr>'+cells+'</tr>')
    table=''.join(body_rows) or '<tr><td class="empty" colspan="7">No timeline records were available for this investigation.</td></tr>'
    source_cards=''.join('<article class="stat"><span>'+html.escape(source.title())+'</span><strong>'+str(count)+'</strong><small>records</small></article>' for source,count in summary['by_source'].items()) or '<article class="stat"><span>Sources</span><strong>0</strong><small>records</small></article>'
    issue_note=('<div class="notice warning"><strong>Some sources need attention.</strong> Review the collection and analysis issues listed in the summary below.</div>' if summary['issues'] else '<div class="notice"><strong>Collection notes:</strong> Review flags are prompts for manual review, not findings of compromise. Registry time is observation time; Prefetch time is file modification time, not execution time.</div>')
    page='''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Investigation report · Windows Forensic Investigator</title>
<style>
:root{color-scheme:light;--ink:#193650;--muted:#647b90;--line:#dce8f1;--blue:#2277ad;--pale:#eaf5fc}
*{box-sizing:border-box}
body{margin:0;background:linear-gradient(145deg,#edf6fc,#f7fafd 55%,#e9f4fb);color:var(--ink);font:15px/1.6 "Segoe UI",Arial,sans-serif}
.shell{width:min(1180px,calc(100% - 40px));margin:36px auto 64px}
.topline{display:flex;align-items:center;gap:12px;color:#577993;font-size:12px;font-weight:700;letter-spacing:.13em;text-transform:uppercase}
.mark{display:grid;width:38px;height:38px;place-items:center;border-radius:12px;background:linear-gradient(145deg,#bfe8ff,#72b9e8);color:#103a5b;font-size:21px}
header{margin:18px 0 24px;padding:32px;border:1px solid #d6e8f5;border-radius:24px;background:linear-gradient(120deg,#ffffffed,#eaf6ffed);box-shadow:0 16px 42px #204a6812}
.eyebrow{color:var(--blue);font-size:11px;font-weight:700;letter-spacing:.14em;text-transform:uppercase}
h1{margin:7px 0;font-size:clamp(28px,4vw,42px);line-height:1.16;letter-spacing:-.04em}
.subtitle{margin:0;color:var(--muted)}
.notice{margin:20px 0;padding:16px 19px;border:1px solid #d8eaf5;border-radius:14px;background:#f8fcff;color:#47677f}
.warning{border-color:#f0d7a5;background:#fff9ed;color:#79591e}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin:20px 0}
.stat{display:grid;gap:5px;padding:19px;border:1px solid var(--line);border-radius:16px;background:#ffffffed;box-shadow:0 8px 24px #204a680a}
.stat span,.stat small{color:var(--muted);font-size:12px}
.stat strong{font-size:30px;line-height:1.15;letter-spacing:-.04em}
section{margin-top:24px}
h2{margin:0 0 12px;font-size:20px;letter-spacing:-.02em}
.table-card{overflow:hidden;border:1px solid var(--line);border-radius:18px;background:#fff;box-shadow:0 12px 32px #204a6810}
.table-scroll{overflow:auto}
table{width:100%;border-collapse:collapse;text-align:left;font-size:13px}
th{padding:13px 15px;background:#f3f8fc;color:#627c92;font-size:10px;letter-spacing:.08em;text-transform:uppercase;white-space:nowrap}
td{padding:13px 15px;border-top:1px solid #e8eff5;vertical-align:top}
td:nth-child(6){min-width:240px;overflow-wrap:anywhere}
td:last-child{white-space:nowrap;color:#446f8d}
.empty{text-align:center;color:var(--muted);padding:30px}
details{margin-top:20px;border:1px solid var(--line);border-radius:14px;background:#ffffffd9}
summary{padding:14px 18px;cursor:pointer;font-weight:650}
pre{max-height:440px;overflow:auto;margin:0;padding:18px;border-top:1px solid var(--line);color:#405c73;font:12px/1.6 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
footer{margin-top:25px;padding-top:16px;border-top:1px solid #d7e5ef;color:#71869a;font-size:12px}
@media(max-width:650px){.shell{width:min(100% - 24px,1180px);margin:16px auto 36px}header{padding:23px 20px}.stats{grid-template-columns:repeat(2,minmax(0,1fr))}td,th{padding:11px 12px}}
@media print{body{background:#fff}.shell{width:100%;margin:0}header,.stat,.table-card{box-shadow:none}.notice{break-inside:avoid}details:not([open])>*:not(summary){display:block}button{display:none}}
</style>
</head>
<body>
<main class="shell">
<div class="topline"><span class="mark">F</span><span>Windows Forensic Investigator · Local report</span></div>
<header><div class="eyebrow">Investigation report</div><h1>Evidence timeline</h1><p class="subtitle">A readable summary of collected Windows artifacts and their timestamps.</p></header>
<section aria-label="Investigation summary"><h2>At a glance</h2><div class="stats"><article class="stat"><span>Timeline records</span><strong>'''+str(summary['records'])+'''</strong><small>events and artifact observations</small></article><article class="stat"><span>Review flags</span><strong>'''+str(summary['flagged'])+'''</strong><small>prompts for manual review</small></article><article class="stat"><span>Analysis issues</span><strong>'''+str(len(summary['issues']))+'''</strong><small>sources that need attention</small></article>'''+source_cards+'''</div>'''+issue_note+'''</section>
<section><h2>Timeline records</h2><div class="table-card"><div class="table-scroll"><table><thead><tr>'''+''.join('<th>'+labels[field]+'</th>' for field in FIELDS)+'''</tr></thead><tbody>'''+table+'''</tbody></table></div></div></section>
<details><summary>Technical summary and collection statuses</summary><pre>'''+html.escape(json.dumps(summary,indent=2))+'''</pre></details>
<footer>Interpret timestamps in context. A review flag is not a finding of compromise. Report generated locally by WFI.</footer>
</main>
</body>
</html>'''
    (out/'report.html').write_text(page,encoding='utf-8'); seal(out); return summary
