import json
from datetime import datetime, timezone
def now(): return datetime.now(timezone.utc).isoformat()
def save(path,obj): path.write_text(json.dumps(obj,ensure_ascii=False,indent=2),encoding='utf-8')
def fresh(path):
    from pathlib import Path
    p=Path(path).resolve(); p.mkdir(parents=True,exist_ok=False); return p
