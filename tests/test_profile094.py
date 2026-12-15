import base64, sqlite3, unittest
import test_manager
from app import main as m, auth, restore

class Profile094(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    def test_picture_validation(self):
        url='https://idp.example.org/photos/admin.png'
        self.assertEqual(auth.profile_picture(url),url)
        png='data:image/png;base64,'+base64.b64encode(b'\x89PNG\r\n\x1a\n').decode()
        self.assertEqual(auth.profile_picture(png),png)
        for value in (None, {}, 'javascript:alert(1)', 'http://example.org/a.png', 'https://u:p@example.org/a', 'https://example.org/\nabc', 'data:image/svg+xml;base64,PHN2Zz4=', 'data:image/png;base64,YQ==','https://example.org/'+('a'*2048)):
            with self.subTest(value=str(value)[:50]):self.assertEqual(auth.profile_picture(value),'')
    def test_local_and_logged_out(self):
        r=self.client.get('/api/session');self.assertEqual(r.json()['picture'],'');self.assertEqual(r.json()['provider'],'local')
        self.assertIn("img-src 'self' data: https:",self.client.get('/').headers['Content-Security-Policy'])
        self.assertIn('auth-pending',self.client.get('/').text)
        self.assertEqual(self.client.post('/api/logout',headers=self.h).status_code,200)
        self.assertEqual(self.client.get('/api/session').status_code,401)
    def test_legacy_backup_schema(self):
        path=m.DATA/'legacy.db';path.write_bytes(self.client.get('/api/backup').content)
        with sqlite3.connect(path) as db:db.execute('DROP TABLE auth_profiles')
        self.assertIn('devices',restore.validate(path))
        self.assertEqual(self.client.post('/api/restore/upload',headers=self.h,content=path.read_bytes()).status_code,200)
        self.client.__exit__(None,None,None);self.client.__enter__()
        with m.db() as c:self.assertIsNotNone(c.execute("SELECT name FROM sqlite_master WHERE name='auth_profiles'").fetchone())
