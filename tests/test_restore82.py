import unittest
import test_manager
from app import main as m, restore

class Restore82(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    device=test_manager.ManagerTests.device
    rule=test_manager.ManagerTests.rule
    payload=test_manager.ManagerTests.payload

    def test_restore_local_after_restart(self):
        d=self.device(); self.rule('before.example'); self.post('publish',{})
        name=self.post('release81/backup')['file']
        self.rule('after.example'); self.post('publish',{})
        self.post('restore/local/'+name)
        self.assertIn('DOMAIN-SUFFIX,after.example',self.payload(d))
        self.client.__exit__(None,None,None)
        self.client.__enter__()
        self.assertEqual(self.client.get('/api/session').status_code,401)
        self.h={'X-CSRF-Token':self.client.post('/api/login',json={'username':'admin','password':'test-password-12345'}).json()['csrf']}
        self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,before.example'])
        status=self.client.get('/api/restore').json()
        self.assertFalse(status['pending']); self.assertEqual(len(status['safety']),1)
        self.assertTrue(self.client.get('/api/restore/safety/'+status['safety'][0]).content.startswith(b'SQLite format 3'))

    def test_upload_and_cancel(self):
        backup=self.client.get('/api/backup').content
        self.assertEqual(self.client.post('/api/restore/upload',content=backup).status_code,403)
        self.assertEqual(self.client.post('/api/restore/upload',content=b'bad',headers=self.h).status_code,400)
        self.assertEqual(self.client.post('/api/restore/upload',content=backup,headers=self.h).status_code,200)
        self.assertEqual(self.client.post('/api/restore/upload',content=backup,headers=self.h).status_code,409)
        self.assertEqual(self.client.delete('/api/restore',headers=self.h).status_code,200)
        self.assertFalse(self.client.get('/api/restore').json()['pending'])
