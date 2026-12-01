"""Local honeytoken API, using only the Python standard library."""
import hashlib
import json
import secrets
import sqlite3
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

DB_PATH = Path('honeytokens.db')
STATIC_DIR = Path(__file__).resolve().parent / 'static'


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def connect(path=DB_PATH):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys = ON')
    return db


def initialize(path=DB_PATH):
    with connect(path) as db:
        db.executescript('''
            CREATE TABLE IF NOT EXISTS tokens (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL, location TEXT NOT NULL,
                token_hash TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL,
                revoked_at TEXT
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY, token_id INTEGER NOT NULL REFERENCES tokens(id),
                attempted_at TEXT NOT NULL, source_ip TEXT NOT NULL
            );
        ''')


def create_token(name, location, path=DB_PATH):
    token = 'hpt_' + secrets.token_urlsafe(32)
    with connect(path) as db:
        cursor = db.execute('INSERT INTO tokens (name, location, token_hash, created_at) VALUES (?, ?, ?, ?)',
                            (name, location, digest(token), now()))
        return {'id': cursor.lastrowid, 'token': token}


def record_attempt(token, source_ip, path=DB_PATH):
    with connect(path) as db:
        row = db.execute('SELECT id FROM tokens WHERE token_hash = ?', (digest(token),)).fetchone()
        if row:
            db.execute('INSERT INTO alerts (token_id, attempted_at, source_ip) VALUES (?, ?, ?)',
                       (row['id'], now(), source_ip))
            return True
    return False


def list_tokens(path=DB_PATH):
    with connect(path) as db:
        return [dict(row) for row in db.execute('SELECT id, name, location, created_at, revoked_at FROM tokens ORDER BY id DESC')]


def list_alerts(path=DB_PATH):
    with connect(path) as db:
        return [dict(row) for row in db.execute('''SELECT alerts.id, token_id, name, location, attempted_at, source_ip
            FROM alerts JOIN tokens ON tokens.id = alerts.token_id ORDER BY alerts.id DESC''')]


def revoke_token(token_id, path=DB_PATH):
    with connect(path) as db:
        cursor = db.execute('UPDATE tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?', (now(), token_id))
        return cursor.rowcount > 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Avoid logging request paths or headers that could contain credentials.
        pass

    def respond(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ('/', '/style.css', '/app.js'):
            filename, content_type = {'/': ('index.html', 'text/html; charset=utf-8'), '/style.css': ('style.css', 'text/css; charset=utf-8'), '/app.js': ('app.js', 'text/javascript; charset=utf-8')}[path]
            body = (STATIC_DIR / filename).read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == '/tokens':
            self.respond(200, list_tokens())
        elif path == '/alerts':
            self.respond(200, list_alerts())
        else:
            self.respond(404, {'error': 'Not found'})

    def do_POST(self):
        path = urlsplit(self.path).path
        if path == '/use':
            auth = self.headers.get('Authorization', '')
            if auth.startswith('Bearer ') and len(auth) <= 512:
                record_attempt(auth[7:], self.client_address[0])
            # Never grant access, and do not reveal whether a token was recognized.
            self.respond(401, {'error': 'Unauthorized'})
        elif path == '/tokens':
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if length <= 0 or length > 4096:
                    raise ValueError()
                data = json.loads(self.rfile.read(length))
                name, location = data['name'], data['location']
                if not all(isinstance(v, str) and 0 < len(v.strip()) <= 500 for v in (name, location)):
                    raise ValueError()
            except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                self.respond(400, {'error': 'Provide nonempty name and location strings (max 500 characters)'})
                return
            self.respond(201, create_token(name.strip(), location.strip()))
        elif path.startswith('/tokens/') and path.endswith('/revoke'):
            try:
                token_id = int(path.split('/')[2])
            except (ValueError, IndexError):
                self.respond(404, {'error': 'Not found'})
                return
            if revoke_token(token_id):
                self.respond(200, {'status': 'revoked'})
            else:
                self.respond(404, {'error': 'Not found'})
        else:
            self.respond(404, {'error': 'Not found'})


if __name__ == '__main__':
    initialize()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    print(f'Listening on http://127.0.0.1:{port}', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
