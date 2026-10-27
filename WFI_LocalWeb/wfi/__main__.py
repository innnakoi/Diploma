import argparse, json
from .fixtures import create
from .collect import collect
from .analyze import analyze
from .integrity import verify
def main():
    p=argparse.ArgumentParser(description='Offline Windows artifact collector and analyzer')
    sub=p.add_subparsers(dest='command',required=True)
    f=sub.add_parser('fixtures'); f.add_argument('--out',required=True); f.add_argument('--scenario',choices=['healthy','missing','malformed'],default='healthy')
    c=sub.add_parser('collect'); c.add_argument('--out',required=True); c.add_argument('--consent',action='store_true'); c.add_argument('--security',action='store_true'); c.add_argument('--copy-prefetch',action='store_true')
    a=sub.add_parser('analyze'); a.add_argument('--case',required=True); a.add_argument('--out',required=True)
    v=sub.add_parser('verify'); v.add_argument('--case',required=True)
    x=p.parse_args()
    try:
        if x.command=='fixtures': print(create(x.out,x.scenario))
        elif x.command=='collect': print(collect(x.out,x.consent,('System','Application','Security') if x.security else ('System','Application'),x.copy_prefetch))
        elif x.command=='analyze': print(json.dumps(analyze(x.case,x.out),indent=2))
        else:
            issues=verify(x.case); print(json.dumps({'ok':not issues,'issues':issues},indent=2)); return 1 if issues else 0
    except Exception as e: p.exit(2,f'{type(e).__name__}: {e}\n')
    return 0
if __name__=='__main__': raise SystemExit(main())
