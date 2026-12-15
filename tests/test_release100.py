import gzip, hashlib, os, sqlite3, tempfile, unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch
from cryptography.exceptions import InvalidTag
import test_manager
from app import main as m, restore, backup_io, migration

class Release100(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    device=test_manager.ManagerTests.device
    rule=test_manager.ManagerTests.rule
    payload=test_manager.ManagerTests.payload

    def test_gzip_download_restore_and_stats(self):
        d=self.device(); self.rule('before.example'); self.post('publish',{})
        # Publication produces real MRS artifacts when the compiler is installed.
        # Only seed a fixture in environments without the external compiler.
        query="SELECT revision_id,device_id,policy,content,rule_count,sha256,placeholder FROM artifacts WHERE format='mrs' ORDER BY revision_id,device_id,policy"
        with m.db(True) as c:
            rev=c.execute('SELECT max(id) FROM revisions').fetchone()[0]
            if not m.compiler.executable():
                fake=b'MRS-test-fixture\x00'*120
                c.execute('INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?)',(rev,d,'PROXY','mrs',fake,1,hashlib.sha256(fake).hexdigest(),0))
            before=[tuple(row) for row in c.execute(query)]
        binary=next(row[3] for row in before if row[:3]==(rev,d,'PROXY'))
        if m.compiler.executable():
            self.assertIn(('DOMAIN-SUFFIX','before.example'),m.compiler.decode_mrs(binary))
        token=m.token(d)
        stats=self.client.get('/api/backup/stats').json()
        self.assertEqual(stats['mrs_bytes'],sum(len(row[3]) for row in before))
        self.assertEqual(stats['mrs_count'],len(before))
        r=self.client.get('/api/backup?compressed=true')
        self.assertEqual(r.headers['content-type'],'application/gzip')
        self.assertTrue(gzip.decompress(r.content).startswith(migration.SQLITE))
        self.assertFalse(list((m.DATA/'backups').glob('.download-*')))
        self.rule('after.example'); self.post('publish',{})
        self.assertEqual(self.client.post('/api/restore/upload',content=r.content,headers=self.h).status_code,200)
        self.client.__exit__(None,None,None); self.client.__enter__()
        self.h={'X-CSRF-Token':self.client.post('/api/login',json={'username':'admin','password':'test-password-12345'}).json()['csrf']}
        self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,before.example']); self.assertEqual(m.token(d),token)
        with m.db() as c:
            self.assertEqual([tuple(row) for row in c.execute(query)],before)
        response=self.client.get(f'/providers/{d}/proxy.mrs',headers={'Authorization':'Bearer '+token})
        self.assertEqual(response.status_code,200); self.assertEqual(response.content,binary)
        self.assertEqual(response.headers['X-Content-SHA256'],hashlib.sha256(binary).hexdigest())

    def test_local_gzip_and_access(self):
        name=self.post('release81/backup')['file']
        raw=self.client.get('/api/release81/backup/'+name).content
        zipped=self.client.get('/api/release81/backup/'+name+'?compressed=true').content
        self.assertEqual(gzip.decompress(zipped),raw)
        self.client.cookies.clear()
        for path in ('/api/backup?compressed=true','/api/backup/stats','/api/release81/backup/'+name+'?compressed=true'):
            self.assertEqual(self.client.get(path).status_code,401)

    def test_artifact_tamper(self):
        self.device(); self.rule('example.org'); self.post('publish',{})
        path=m.DATA/'bad.db'; path.write_bytes(self.client.get('/api/backup').content)
        with closing(sqlite3.connect(path)) as c:
            c.execute("UPDATE artifacts SET content=x'00' WHERE rowid=(SELECT min(rowid) FROM artifacts)"); c.commit(); c.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        with self.assertRaisesRegex(ValueError,'SHA-256'): restore.validate(path)
        self.assertEqual(self.client.post('/api/restore/upload',content=gzip.compress(path.read_bytes()),headers=self.h).status_code,400)

    def test_gzip_limit_and_invalid(self):
        for raw in (b'\x1f\x8bxx',gzip.compress(b'x'*100000)[:-5]):
            self.assertEqual(self.client.post('/api/restore/upload',content=raw,headers=self.h).status_code,400)
        with patch.object(restore,'limit_bytes',return_value=1024):
            self.assertEqual(self.client.post('/api/restore/upload',content=gzip.compress(b'x'*4096),headers=self.h).status_code,400)
        with patch.dict(os.environ,{'BACKUP_MAX_MIB':'16'}): self.assertEqual(backup_io.limit_bytes(),16*1024**2)
        with patch.dict(os.environ,{'BACKUP_MAX_MIB':'0'}):
            with self.assertRaises(RuntimeError): backup_io.limit_bytes()
        self.assertFalse(list(restore.folder().glob('upload-*'))); self.assertFalse(list(restore.folder().glob('expanded-*')))

    def test_encrypted_migration_roundtrip(self):
        db=m.DATA/'export.db'; db.write_bytes(self.client.get('/api/backup').content)
        env=m.DATA/'.env'; env.write_text('SECRET_KEY='+m.KEY+'\nADMIN_PASSWORD=test-password-12345\n',encoding='utf-8')
        bundle=m.DATA/'export.mmig'; dest=m.DATA/'unpacked'; password='test-migration-password-123'
        migration.export_bundle(db,env,bundle,password)
        self.assertNotIn(env.read_bytes(),bundle.read_bytes())
        migration.import_bundle(bundle,dest,password)
        self.assertEqual((dest/'.env').read_bytes(),env.read_bytes()); self.assertEqual((dest/'backup.db').read_bytes(),db.read_bytes())
        self.assertEqual(restore.validate(dest/'backup.db')['devices'],0)
        with self.assertRaises(InvalidTag): migration.import_bundle(bundle,m.DATA/'wrong','wrong password')
        self.assertFalse((m.DATA/'wrong').exists())
        broken=m.DATA/'broken.mmig'; data=bytearray(bundle.read_bytes()); data[-20]^=1; broken.write_bytes(data)
        with self.assertRaises(InvalidTag): migration.import_bundle(broken,m.DATA/'tampered',password)
        self.assertFalse((m.DATA/'tampered').exists())
        with self.assertRaises(FileExistsError): migration.import_bundle(bundle,dest,password)
        with self.assertRaises(FileExistsError): migration.export_bundle(db,env,bundle,password)
        self.assertEqual((dest/'.env').read_bytes(),env.read_bytes())

if __name__=='__main__': unittest.main()
