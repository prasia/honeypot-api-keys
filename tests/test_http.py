"""Exercise HTTP handlers without binding a network port."""
import functools
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app


class MemoryConnection:
    def __init__(self, request):
        self.input = io.BytesIO(request)
        self.output = io.BytesIO()

    def makefile(self, mode, *args, **kwargs):
        return self.input if 'r' in mode else self.output

    def sendall(self, data):
        self.output.write(data)


class HTTPTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / 'test.db'
        app.initialize(self.db)
        for name in ('create_token', 'record_attempt', 'list_tokens', 'list_alerts', 'revoke_token'):
            original = getattr(app, name)
            patcher = patch.object(app, name, functools.partial(original, path=self.db))
            patcher.start()
            self.addCleanup(patcher.stop)

    def request(self, method, path, body=None, headers=None):
        headers = dict(headers or {})
        if body is None:
            body = b''
        elif not isinstance(body, bytes):
            body = json.dumps(body).encode()
            headers.setdefault('Content-Type', 'application/json')
        headers.setdefault('Content-Length', str(len(body)))
        head = f'{method} {path} HTTP/1.0\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in headers.items()) + '\r\n'
        connection = MemoryConnection(head.encode() + body)
        app.Handler(connection, ('192.0.2.10', 12345), object())
        response = connection.output.getvalue()
        header, payload = response.split(b'\r\n\r\n', 1)
        status = int(header.split(b' ', 2)[1])
        return status, payload

    def json_request(self, *args, **kwargs):
        status, payload = self.request(*args, **kwargs)
        return status, json.loads(payload)

    def test_create_use_revoke_and_persist(self):
        status, created = self.json_request('POST', '/tokens', {'name': 'repo', 'location': 'repo/.env'})
        self.assertEqual(status, 201)
        token = created['token']
        status, registry = self.json_request('GET', '/tokens')
        self.assertEqual(status, 200)
        self.assertEqual(registry[0]['location'], 'repo/.env')
        self.assertNotIn(token, json.dumps(registry))

        denied = self.json_request('POST', '/use', headers={'Authorization': 'Bearer ' + token})
        unknown = self.json_request('POST', '/use', headers={'Authorization': 'Bearer unknown'})
        self.assertEqual(denied, (401, {'error': 'Unauthorized'}))
        self.assertEqual(denied, unknown)
        _, alerts = self.json_request('GET', '/alerts')
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['token_id'], created['id'])
        self.assertEqual(alerts[0]['source_ip'], '192.0.2.10')
        self.assertEqual(alerts[0]['location'], 'repo/.env')
        self.assertTrue(alerts[0]['attempted_at'])

        self.assertEqual(self.json_request('POST', f"/tokens/{created['id']}/revoke")[0], 200)
        self.assertIsNotNone(self.json_request('GET', '/tokens')[1][0]['revoked_at'])
        self.assertEqual(self.json_request('POST', '/use', headers={'Authorization': 'Bearer ' + token})[0], 401)
        self.assertEqual(len(self.json_request('GET', '/alerts')[1]), 2)

    def test_sql_input_is_stored_as_data(self):
        self.json_request('POST', '/tokens', {'name': 'existing', 'location': 'safe'})
        payload = "test' OR '1'='1; DROP TABLE tokens; --"
        status, created = self.json_request('POST', '/tokens', {'name': payload, 'location': payload})
        self.assertEqual(status, 201)
        _, registry = self.json_request('GET', '/tokens')
        self.assertEqual(len(registry), 2)
        self.assertEqual(registry[0]['name'], payload)
        self.assertEqual(registry[0]['location'], payload)
        self.assertEqual(registry[1]['name'], 'existing')
        self.assertEqual(self.json_request('POST', '/use', headers={'Authorization': 'Bearer ' + created['token']})[0], 401)
        self.assertEqual(self.json_request('GET', '/alerts')[1][0]['location'], payload)

    def test_invalid_requests_and_unknown_routes(self):
        for body in (b'{', b'[]', b'{}', b'{"name":" ","location":"x"}',
                     b'{"name":1,"location":"x"}', b'x' * 4097):
            with self.subTest(body=body[:50]):
                self.assertEqual(self.json_request('POST', '/tokens', body)[0], 400)
        self.assertEqual(self.json_request('POST', '/tokens/999/revoke')[0], 404)
        self.assertEqual(self.json_request('GET', '/missing')[0], 404)
        self.assertEqual(self.json_request('POST', '/use')[0], 401)
        self.assertEqual(self.json_request('GET', '/alerts')[1], [])

    def test_dashboard_assets_served(self):
        for path in ('/', '/style.css', '/app.js'):
            with self.subTest(path=path):
                status, body = self.request('GET', path)
                self.assertEqual(status, 200)
                self.assertTrue(body)


if __name__ == '__main__':
    unittest.main()
