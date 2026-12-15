import json, unittest, time
import test_manager
from app import main as m

class Release84(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    device=test_manager.ManagerTests.device
    rule=test_manager.ManagerTests.rule
    payload=test_manager.ManagerTests.payload

    def legacy(self, c):
        # Reconstruct the v0.8.3 persisted representation without touching user data.
        for table in ('rules','sources','artifacts','monitor_receipts'):
            c.execute(f"UPDATE {table} SET policy=replace(policy,'BYEDPI','BYDPI') WHERE policy IN ('BYEDPI','IP-BYEDPI')")
        c.execute("UPDATE sources SET assignments=replace(assignments,'\"BYEDPI\"','\"BYDPI\"')")
        c.execute("UPDATE routing_policies SET id='BYDPI' WHERE id='BYEDPI'")
        c.execute("UPDATE revisions SET snapshot=replace(replace(snapshot,'\"BYEDPI\"','\"BYDPI\"'),'\"IP-BYEDPI\"','\"IP-BYDPI\"')")
        c.execute("DELETE FROM state WHERE key='migration_084'")

    def test_migration_and_rollback(self):
        d=self.device(); self.rule('example.com','BYEDPI'); rev=self.post('publish',{})['revision']
        self.rule('other.example','BYEDPI'); self.post('publish',{})
        self.payload(d,'bydpi')  # records receipt before migration
        with m.db(True) as c:
            self.legacy(c)
            c.execute('INSERT INTO proxy_policies VALUES(?,?,?,?,?,?,?)',(d,'G',1,'A','["B"]',3,600))
            c.execute('INSERT INTO proxy_auto_samples VALUES(?,?,?,?,?)',(d,'G','A',1,None))
            c.execute('INSERT INTO proxy_switches(device,grp,previous,target,ts) VALUES(?,?,?,?,?)',(d,'G','A','B',1))
            m.migrate84(c); m.migrate84(c)
            self.assertFalse(m.rows(c,'SELECT * FROM proxy_policies'))
            self.assertFalse(m.rows(c,'SELECT * FROM proxy_auto_samples'))
            self.assertFalse(m.rows(c,'SELECT * FROM proxy_switches'))
            self.assertEqual(m.one(c,"SELECT policy FROM monitor_receipts WHERE device=? AND policy='BYEDPI'",(d,))['policy'],'BYEDPI')
        self.assertIn('DOMAIN-SUFFIX,other.example',self.payload(d,'bydpi'))
        self.assertFalse(self.post('publish',{})['changed'])
        self.post('rollback/'+str(rev)); self.assertEqual(self.payload(d,'bydpi'),['DOMAIN-SUFFIX,example.com'])
        self.assertEqual(self.payload(d,'byedpi'),['DOMAIN-SUFFIX,example.com'])
        self.assertIn('central-bydpi',self.client.get('/api/devices/'+d+'/config').json()['yaml'])

    def test_legacy_backup_restore(self):
        d=self.device(); self.rule('example.com','BYEDPI'); self.post('publish',{})
        with m.db(True) as c: self.legacy(c)
        name=self.post('release81/backup')['file']
        with m.db(True) as c: m.migrate84(c)
        self.post('restore/local/'+name)
        self.client.__exit__(None,None,None); self.client.__enter__()
        self.assertEqual(self.client.get('/api/session').status_code,401)
        self.h={'X-CSRF-Token':self.client.post('/api/login',json={'username':'admin','password':'test-password-12345'}).json()['csrf']}
        self.assertEqual(self.payload(d,'bydpi'),['DOMAIN-SUFFIX,example.com'])
        self.assertFalse(self.post('publish',{})['changed'])

    def test_custom_collision(self):
        with m.db(True) as c:
            c.execute("DELETE FROM state WHERE key='migration_084'")
            c.execute("INSERT INTO routing_policies VALUES('BYEDPI','Custom','Other',60,'#123456','{}')")
            with self.assertRaises(RuntimeError): m.migrate84(c)
