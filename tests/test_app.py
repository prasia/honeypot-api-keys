import tempfile
import unittest
from pathlib import Path

import app


class HoneytokenTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'test.db'
        app.initialize(self.path)

    def test_creation_and_detection(self):
        first = app.create_token('repo', 'example/.env', self.path)
        second = app.create_token('config', 'example/config', self.path)
        self.assertNotEqual(first['token'], second['token'])
        self.assertNotIn(first['token'], str(app.list_tokens(self.path)))
        with app.connect(self.path) as db:
            self.assertNotEqual(db.execute('SELECT token_hash FROM tokens WHERE id = ?', (first['id'],)).fetchone()[0], first['token'])
        self.assertFalse(app.record_attempt('unknown', '127.0.0.1', self.path))
        self.assertTrue(app.record_attempt(first['token'], '127.0.0.1', self.path))
        alerts = app.list_alerts(self.path)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['location'], 'example/.env')
        self.assertEqual(alerts[0]['source_ip'], '127.0.0.1')

    def test_revoked_tokens_still_trigger_alerts(self):
        token = app.create_token('test', 'config', self.path)
        self.assertTrue(app.revoke_token(token['id'], self.path))
        self.assertIsNotNone(app.list_tokens(self.path)[0]['revoked_at'])
        self.assertTrue(app.record_attempt(token['token'], '::1', self.path))
        self.assertFalse(app.revoke_token(999, self.path))


if __name__ == '__main__':
    unittest.main()
