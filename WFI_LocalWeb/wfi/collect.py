"""Local, consent gated acquisition. No source writes and no network APIs."""
import os, platform, subprocess, shutil
from pathlib import Path
from datetime import datetime, timezone
from .common import fresh, now, save
from .integrity import seal, sha256

def run_command(args, **kwargs):
    return subprocess.run(args,check=True,capture_output=True,timeout=120,**kwargs)

def collect(output, consent=False, channels=('System','Application'), copy_prefetch=False):
    if not consent: raise PermissionError('Explicit --consent required for sensitive local artifacts')
    if platform.system()!='Windows': raise OSError('Live collection requires Windows')
    if any(c not in ('System','Application','Security') for c in channels): raise ValueError('Unsupported channel')
    root=fresh(output); (root/'raw').mkdir(); statuses=[]
    meta={'schema':1,'mode':'live','started_utc':now(),'platform':platform.platform(),
          'consent':True,'scope':{'channels':list(channels),'prefetch_copies':copy_prefetch},
          'warning':'Live acquisition changes host state indirectly; no write blocker or atomic snapshot.'}
    system=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32'
    for channel in channels:
        dest=root/'raw'/f'{channel}.evtx'
        try:
            run_command([str(system/'wevtutil.exe'),'epl',channel,str(dest),'/ow:false'])
            statuses.append({'source':channel,'stage':'export','status':'ok'})
            try:
                xml=run_command([str(system/'wevtutil.exe'),'qe',str(dest),'/lf:true','/f:xml','/e:Events','/uni:true']).stdout
                (root/'raw'/f'{channel}.xml').write_text(xml.decode('utf-16').lstrip('\ufeff'),encoding='utf-8')
                statuses.append({'source':channel,'stage':'decode','status':'ok'})
            except Exception as e: statuses.append({'source':channel,'stage':'decode','status':'error','error':str(e)})
        except Exception as e: statuses.append({'source':channel,'stage':'export','status':'error','error':str(e)})
    registry=[]
    import winreg
    for hive_name,hive in [('HKCU',winreg.HKEY_CURRENT_USER),('HKLM',winreg.HKEY_LOCAL_MACHINE)]:
        for view,flag in [('64',winreg.KEY_WOW64_64KEY),('32',winreg.KEY_WOW64_32KEY)]:
            for leaf in ('Run','RunOnce'):
                keypath='Software\\Microsoft\\Windows\\CurrentVersion\\'+leaf
                label=f'{hive_name}\\{keypath} [{view}]'
                try:
                    with winreg.OpenKey(hive,keypath,0,winreg.KEY_READ|flag) as key:
                        count=winreg.QueryInfoKey(key)[1]
                        for i in range(count):
                            name,value,kind=winreg.EnumValue(key,i)
                            registry.append({'key':label,'name':name,'value':value.hex() if isinstance(value,bytes) else value,'type':kind,'observed_utc':now()})
                    statuses.append({'source':label,'status':'ok','values':count})
                except FileNotFoundError: statuses.append({'source':label,'status':'absent'})
                except OSError as e: statuses.append({'source':label,'status':'error','error':str(e)})
    save(root/'raw'/'registry.json',registry)
    prefetch=[]; source=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'Prefetch'
    try:
        for p in sorted(source.iterdir()):
            if p.suffix.lower()!='.pf' or not p.is_file() or p.is_symlink(): continue
            try:
                st=p.stat()
                row={'name':p.name,'size':st.st_size,'mtime_utc':datetime.fromtimestamp(st.st_mtime,timezone.utc).isoformat(),'observed_utc':now(),'copied':False}
                if copy_prefetch:
                    d=root/'raw'/'prefetch'; d.mkdir(exist_ok=True)
                    shutil.copyfile(p,d/p.name); row['copied']=True; row['copy_sha256']=sha256(d/p.name)
                    row['source_changed_during_copy']=p.stat().st_mtime_ns!=st.st_mtime_ns or p.stat().st_size!=st.st_size
                prefetch.append(row)
            except OSError as e: statuses.append({'source':p.name,'status':'error','error':str(e)})
        statuses.append({'source':'Prefetch','status':'ok','files':len(prefetch)})
    except OSError as e: statuses.append({'source':'Prefetch','status':'error','error':str(e)})
    save(root/'raw'/'prefetch.json',prefetch)
    meta.update(finished_utc=now(),statuses=statuses); save(root/'acquisition.json',meta); seal(root)
    return root
