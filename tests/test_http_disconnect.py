"""Exercise real ASGI disconnect messages, not just completed TestClient requests."""
import asyncio
import unittest
import test_manager
from app import main as m, restore


class HTTPDisconnectTests(unittest.TestCase):
    setUp = test_manager.ManagerTests.setUp

    def asgi(self, path, method, messages, authenticated=False):
        headers = [(b'host', b'testserver')]
        if authenticated:
            headers += [(b'cookie', ('mm_session=' + self.client.cookies.get('mm_session')).encode()),
                        (b'x-csrf-token', self.h['X-CSRF-Token'].encode())]
        scope = {'type': 'http', 'asgi': {'version': '3.0', 'spec_version': '2.4'},
                 'http_version': '1.1', 'method': method, 'scheme': 'http',
                 'path': path, 'raw_path': path.encode(), 'root_path': '',
                 'query_string': b'', 'headers': headers,
                 'client': ('127.0.0.1', 12345), 'server': ('testserver', 80)}
        events = iter(messages)
        sent = []

        async def receive():
            return next(events, {'type': 'http.disconnect'})

        async def send(message):
            sent.append(message)

        asyncio.run(m.app(scope, receive, send))
        return sent

    def test_disconnect_before_request_body(self):
        self.assertEqual(self.asgi('/healthz', 'GET', [{'type': 'http.disconnect'}]), [])
        self.assertEqual(self.client.get('/healthz').status_code, 200)

    def test_disconnect_during_authenticated_request(self):
        self.assertEqual(self.asgi('/api/groups', 'POST', [
            {'type': 'http.request', 'body': b'{"name":', 'more_body': True},
            {'type': 'http.disconnect'}], authenticated=True), [])
        with m.db() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM groups').fetchone()[0], 0)
        self.assertEqual(self.client.get('/api/state').status_code, 200)

    def test_disconnect_during_restore_releases_lock(self):
        self.assertEqual(self.asgi('/api/restore/upload', 'POST', [
            {'type': 'http.request', 'body': b'partial backup', 'more_body': True},
            {'type': 'http.disconnect'}], authenticated=True), [])
        self.assertFalse(list(restore.folder().glob('upload-*')))
        self.assertFalse(restore.UPLOAD_LOCK.locked())
        self.assertEqual(self.client.get('/healthz').status_code, 200)

    def test_security_headers_and_authentication_preserved(self):
        response = self.client.get('/api/state')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['x-frame-options'], 'DENY')
        self.assertEqual(response.headers['cache-control'], 'no-store')
        self.assertIn("default-src 'self'", response.headers['content-security-policy'])
        self.client.cookies.clear()
        response = self.client.get('/api/state')
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.headers['cache-control'], 'no-store')
