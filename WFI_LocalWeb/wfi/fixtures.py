from .common import fresh, save
from .integrity import seal
TIME='2026-01-01T10:00:00+00:00'
def create(output,scenario='healthy'):
    root=fresh(output); raw=root/'raw'; raw.mkdir()
    records=[]
    for i,eid in enumerate((4624,4625,7045,1102)):
        records.append(f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>{eid}</EventID><EventRecordID>{i+1}</EventRecordID><TimeCreated SystemTime="2026-01-01T09:0{i}:00Z"/></System><EventData><Data Name="Synthetic">&lt;script&gt;alert(1)&lt;/script&gt;</Data></EventData></Event>')
    (raw/'System.xml').write_text('<Events>'+''.join(records)+'</Events>',encoding='utf-8')
    save(raw/'registry.json',[{'key':'HKCU SYNTHETIC Run','name':'Demo','value':'=HYPERLINK("https://invalid.example")','observed_utc':TIME}, {'key':'HKLM SYNTHETIC RunOnce','name':'Example','value':'C:\\Synthetic\\demo.exe','observed_utc':TIME}])
    save(raw/'prefetch.json',[{'name':'DEMO-00000000.pf','size':24,'mtime_utc':TIME,'observed_utc':TIME,'copied':True}])
    (raw/'prefetch').mkdir(); (raw/'prefetch'/'DEMO-00000000.pf').write_bytes(b'SYNTHETIC NOT REAL PF\x00\x01\x02\x03')
    if scenario=='missing': (raw/'registry.json').unlink()
    elif scenario=='malformed': (raw/'System.xml').write_text('<Events><broken>',encoding='utf-8')
    elif scenario!='healthy': raise ValueError('Unknown scenario')
    save(root/'acquisition.json',{'schema':1,'mode':'synthetic','scenario':scenario,'notice':'No real Windows artifacts; fake PF is deliberately not parseable','statuses':[]}); seal(root); return root
