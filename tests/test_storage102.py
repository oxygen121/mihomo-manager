import os, sqlite3, tempfile, unittest, time
from pathlib import Path
from unittest.mock import patch
from starlette.requests import Request
import test_manager
from app import main as m, auth, storage

class Storage102(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    def test_journal_selection(self):
        with patch.object(storage,'filesystem',return_value='nfs4'), patch.dict(os.environ,{'SQLITE_JOURNAL_MODE':'AUTO'}):
            self.assertEqual(storage.journal_mode(m.DATA),'DELETE')
        with patch.object(storage,'filesystem',return_value='ext4'), patch.dict(os.environ,{'SQLITE_JOURNAL_MODE':'AUTO'}):
            self.assertEqual(storage.journal_mode(m.DATA),'WAL')
        with patch.dict(os.environ,{'SQLITE_JOURNAL_MODE':'invalid'}):
            with self.assertRaises(RuntimeError):storage.journal_mode(m.DATA)

    def test_mountinfo(self):
        self.assertEqual(storage.filesystem('/data/sub','1 0 0:1 / / rw - overlay overlay rw\n2 1 0:2 / /data rw - nfs4 host:/path rw'),'nfs4')

    def test_read_session_during_writer(self):
        req=Request({'type':'http','headers':[(b'cookie',('mm_session='+self.client.cookies.get('mm_session')).encode())]})
        with m.db(True) as c:
            start=time.monotonic()
            self.assertIsNotNone(auth.resolve(req))
            self.assertLess(time.monotonic()-start,2)

    def test_probes(self):
        for path in ('/livez','/readyz','/healthz'):
            self.assertEqual(self.client.get(path).status_code,200)
        with patch.object(m,'db',side_effect=sqlite3.OperationalError('database is locked')):
            self.assertEqual(self.client.get('/readyz').status_code,503)
            self.assertEqual(self.client.get('/livez').status_code,200)

    def test_separate_backup_directory(self):
        with tempfile.TemporaryDirectory() as dest, patch.dict(os.environ,{'BACKUP_DIR':dest}):
            name=self.client.post('/api/release81/backup',headers=self.h).json()['file']
            self.assertTrue((Path(dest)/name).is_file())
            self.assertFalse((m.DATA/'backups'/name).exists())
            self.assertEqual(self.client.get('/api/release81/backup/'+name).status_code,200)
            self.assertIn(name,self.client.get('/api/release81').json()['backups'])
            self.assertEqual(self.client.post('/api/restore/local/'+name,headers=self.h).status_code,200)
