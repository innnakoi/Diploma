"""Loopback-only browser interface. Python stdlib; no external services."""
import argparse
import csv
import hmac
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import threading
import uuid
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from .analyze import analyze, FIELDS, stamp
from .collect import collect
from .common import now, save
from .fixtures import create
from .integrity import verify, sha256

STATIC = Path(__file__).parent / 'static'
EXPORTS = {'html': ('report.html', 'text/html; charset=utf-8'),
           'csv': ('timeline.csv', 'text/csv; charset=utf-8'),
           'json': ('timeline.json', 'application/json'),
           'summary': ('summary.json', 'application/json')}

class Store:
    def __init__(self, root):
        self.root = Path(root).resolve()
        if str(self.root).startswith('\\\\'): raise ValueError('Choose a local data directory')
        self.root.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.jobs = {}
        self.rows_cache = {}

    def folder(self, ident):
        if len(ident) != 32 or any(c not in '0123456789abcdef' for c in ident):
            raise ValueError('Invalid case ID')
        p = (self.root / ident).resolve()
        if not p.is_relative_to(self.root): raise ValueError('Unsafe case path')
        if not (p / 'meta.json').is_file(): raise FileNotFoundError('Case not found')
        return p

    def cases(self):
        result = []
        for p in self.root.glob('*/meta.json'):
            try: result.append(json.loads(p.read_text(encoding='utf-8')))
            except (OSError, ValueError): continue
        return sorted(result, key=lambda x: x['created_utc'], reverse=True)

    def data(self, ident):
        p = self.folder(ident)
        meta = json.loads((p / 'meta.json').read_text(encoding='utf-8'))
        summary = json.loads((p / 'report/summary.json').read_text(encoding='utf-8'))
        acquisition = json.loads((p / 'case/acquisition.json').read_text(encoding='utf-8'))
        rows = self.rows(ident)
        days = Counter(r['timestamp_utc'][:10] for r in rows)
        return {'meta': meta, 'summary': summary, 'acquisition': acquisition,
                'days': [{'date': k, 'count': v} for k, v in sorted(days.items())],
                'time_kinds': dict(Counter(r['time_kind'] for r in rows))}

    def rows(self, ident):
        p = self.folder(ident) / 'report/timeline.json'
        version = (p.stat().st_mtime_ns, p.stat().st_size)
        cached = self.rows_cache.get(ident)
        if cached is None or cached[0] != version:
            self.rows_cache[ident] = (version, json.loads(p.read_text(encoding='utf-8')))
        return self.rows_cache[ident][1]

    def filter(self, ident, query):
        def get(k): return query.get(k, [''])[0]
        search, source, flag = get('q').casefold(), get('source'), get('flag')
        date_from, date_to = get('from'), get('to')
        for value in (date_from, date_to):
            if value: datetime.strptime(value, '%Y-%m-%d')
        result = []
        for r in self.rows(ident):
            if source == 'events' and r['source'] in ('registry', 'prefetch'): continue
            if source and source != 'events' and r['source'] != source: continue
            if flag == 'review' and not r['flag']: continue
            if flag == 'none' and r['flag']: continue
            if date_from and r['timestamp_utc'][:10] < date_from: continue
            if date_to and r['timestamp_utc'][:10] > date_to: continue
            if search and search not in ' '.join(str(v) for v in r.values()).casefold(): continue
            result.append(r)
        return result

    def submit(self, body):
        kind = body.get('kind')
        if kind not in ('demo', 'live', 'import'): raise ValueError('Unknown operation')
        if kind == 'live' and body.get('consent') is not True:
            raise PermissionError('Explicit consent is required')
        if kind == 'import' and body.get('consent') is not True:
            raise PermissionError('Confirm permission to read this evidence folder')
        if not isinstance(body.get('name', ''), str): raise ValueError('Name must be text')
        if len(body.get('name', '')) > 100: raise ValueError('Case name exceeds 100 characters')
        if body.get('scenario', 'healthy') not in ('healthy', 'missing', 'malformed'):
            raise ValueError('Invalid fixture scenario')
        for field in ('security', 'copy_prefetch'):
            if field in body and not isinstance(body[field], bool): raise ValueError('Invalid option')
        if not self.lock.acquire(blocking=False): raise RuntimeError('Another operation is running')
        ident = uuid.uuid4().hex
        self.jobs[ident] = {'id': ident, 'state': 'running', 'step': 'Preparing investigation'}
        threading.Thread(target=self._work, args=(ident, dict(body)), daemon=True).start()
        return dict(self.jobs[ident])

    def _work(self, ident, body):
        p = self.root / ident
        try:
            p.mkdir()
            kind = body['kind']
            self.jobs[ident]['step'] = 'Collecting data' if kind == 'live' else 'Preparing evidence'
            if kind == 'demo': create(p / 'case', body.get('scenario', 'healthy'))
            elif kind == 'live':
                channels = ('System', 'Application', 'Security') if body.get('security') else ('System', 'Application')
                collect(p / 'case', True, channels, body.get('copy_prefetch', False))
            else:
                value = body.get('path', '')
                if not isinstance(value, str) or not value or value.startswith(('\\\\', '//')):
                    raise ValueError('Use an existing local evidence folder, not a network path')
                src = Path(value).expanduser().resolve()
                if str(src).startswith('\\\\') or src.is_relative_to(self.root) or self.root.is_relative_to(src):
                    raise ValueError('Import an independent local case folder outside the app data directory')
                if any(x.is_symlink() or (hasattr(x, 'is_junction') and x.is_junction()) for x in src.rglob('*')):
                    raise ValueError('Symlinks and junctions cannot be imported')
                errors = verify(src)
                if errors: raise ValueError('Import integrity check failed: ' + '; '.join(errors[:5]))
                shutil.copytree(src, p / 'case')
            self.jobs[ident]['step'] = 'Verifying SHA256 and building report'
            summary = analyze(p / 'case', p / 'report')
            meta = {'id': ident, 'name': body.get('name', '').strip() or ('Demo' if kind == 'demo' else 'New investigation'),
                    'created_utc': now(), 'mode': summary['acquisition_mode'], 'records': summary['records'],
                    'flagged': summary['flagged'], 'issues': len(summary['issues']),
                    'integrity': 'verified', 'verified_utc': now()}
            save(p / 'meta.json', meta)
            self.jobs[ident].update(state='done', step='Ready', case_id=ident)
        except Exception as e:
            # Failed acquisitions are retained for operator inspection, never silently removed.
            self.jobs[ident].update(state='error', step='Operation stopped', error=f'{type(e).__name__}: {e}')
        finally: self.lock.release()

    def check(self, ident):
        p = self.folder(ident)
        errors = verify(p / 'case') + ['report: ' + e for e in verify(p / 'report')]
        meta = json.loads((p / 'meta.json').read_text(encoding='utf-8'))
        meta.update(integrity='failed' if errors else 'verified', verified_utc=now())
        save(p / 'meta.json', meta)
        return {'ok': not errors, 'issues': errors, 'verified_utc': meta['verified_utc'],
                'manifest_sha256': sha256(p / 'case/manifest.json')}

class Server(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, address, store):
        self.store, self.token = store, secrets.token_urlsafe(32)
        super().__init__(address, Handler)

class Handler(BaseHTTPRequestHandler):
    server_version = 'WFI-Local/2.0'
    def log_message(self, *args): pass  # Do not write sensitive queries to console.
    def send(self, code, payload, mime='application/json; charset=utf-8', filename=None):
        if not isinstance(payload, bytes): payload = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        if filename: self.send_header('Content-Disposition', f'attachment; filename="{filename}"')
        self.end_headers(); self.wfile.write(payload)

    def route(self, post=False):
        try:
            expected = f'127.0.0.1:{self.server.server_port}'
            if self.headers.get('Host') != expected: return self.send(403, {'error': 'Invalid Host'})
            origin = self.headers.get('Origin')
            if origin and origin != 'http://' + expected: return self.send(403, {'error': 'Invalid Origin'})
            u = urlsplit(self.path); path = u.path; query = parse_qs(u.query)
            if not post and path in ('/', '/app.js', '/style.css', '/favicon.svg', '/background.jpg'):
                names = {'/': ('index.html', 'text/html; charset=utf-8'), '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
                         '/style.css': ('style.css', 'text/css; charset=utf-8'), '/favicon.svg': ('favicon.svg', 'image/svg+xml'),
                         '/background.jpg': ('background.jpg', 'image/jpeg')}
                name, mime = names[path]; return self.send(200, (STATIC / name).read_bytes(), mime)
            if not hmac.compare_digest(self.headers.get('X-WFI-Token', ''), self.server.token):
                return self.send(403, {'error': 'Open the full launch URL from your terminal'})
            store = self.server.store
            body = {}
            if post:
                if self.headers.get('Content-Type', '').split(';')[0] != 'application/json': raise ValueError('JSON required')
                n = int(self.headers.get('Content-Length', '0'))
                if n < 2 or n > 16384: raise ValueError('Invalid request size')
                body = json.loads(self.rfile.read(n))
                if not isinstance(body, dict): raise ValueError('JSON object required')
            if path == '/api/cases':
                return self.send(202, store.submit(body)) if post else self.send(200, store.cases())
            parts = path.strip('/').split('/')
            if len(parts) == 3 and parts[:2] == ['api', 'jobs'] and not post:
                return self.send(200, store.jobs[parts[2]])
            if len(parts) >= 3 and parts[:2] == ['api', 'cases']:
                ident = parts[2]; p = store.folder(ident)
                if len(parts) == 3 and not post: return self.send(200, store.data(ident))
                if len(parts) == 4 and parts[3] == 'verify' and post: return self.send(200, store.check(ident))
                if len(parts) == 4 and parts[3] == 'timeline' and not post:
                    rows = store.filter(ident, query); page = max(1, int(query.get('page', ['1'])[0])); size = 30
                    return self.send(200, {'total': len(rows), 'page': page, 'page_size': size, 'rows': rows[(page-1)*size:page*size]})
                if len(parts) == 4 and parts[3] == 'export' and not post:
                    if verify(p / 'case') or verify(p / 'report'): raise ValueError('Integrity check failed; export blocked')
                    kind = query.get('format', ['html'])[0]
                    if kind == 'filtered':
                        stream = io.StringIO(newline=''); writer = csv.DictWriter(stream, fieldnames=FIELDS); writer.writeheader()
                        for r in store.filter(ident, query):
                            writer.writerow({k: "'" + str(v) if str(v).lstrip().startswith(('=', '+', '-', '@')) else v for k, v in r.items()})
                        return self.send(200, ('\ufeff' + stream.getvalue()).encode(), 'text/csv; charset=utf-8', 'filtered-timeline.csv')
                    if kind not in EXPORTS: raise ValueError('Invalid export format')
                    name, mime = EXPORTS[kind]
                    return self.send(200, (p / 'report' / name).read_bytes(), mime, name)
            return self.send(404, {'error': 'Not found'})
        except PermissionError as e: self.send(403, {'error': str(e)})
        except (FileNotFoundError, KeyError) as e: self.send(404, {'error': str(e)})
        except (ValueError, TypeError) as e: self.send(400, {'error': str(e)})
        except RuntimeError as e: self.send(409, {'error': str(e)})
        except Exception: self.send(500, {'error': 'Operation failed; check local files and permissions'})
    def do_GET(self): self.route()
    def do_POST(self): self.route(True)

def main():
    p = argparse.ArgumentParser(description='WFI local browser application')
    p.add_argument('--port', type=int, default=8765)
    p.add_argument('--data', default=str(Path(__file__).resolve().parents[1] / 'data'))
    a = p.parse_args()
    server = Server(('127.0.0.1', a.port), Store(a.data))
    print(f'WFI LOCAL — http://127.0.0.1:{server.server_port}/#{server.token}', flush=True)
    print('Open this complete URL in your browser. Keep the terminal open. Ctrl+C stops the server.', flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
if __name__ == '__main__': main()
