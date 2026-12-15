import json, time, unittest
from unittest.mock import patch
import test_manager
from app import main as m, release81 as r

class Release81(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    device=test_manager.ManagerTests.device
    rule=test_manager.ManagerTests.rule
    payload=test_manager.ManagerTests.payload

    def test_auto_source_only(self):
        d=self.device(); sid=self.post('sources',{'name':'youtube','catalog':'youtube','behavior':'domain','format':'mrs','policy':'PROXY','scope':'global','interval':0})['id']
        with patch.object(m.sources,'fetch',return_value=['+.youtube.com']): self.post(f'sources/{sid}/sync')
        self.post('publish',{})
        with patch.object(m.sources,'fetch',return_value=['+.example.com']): self.post(f'sources/{sid}/sync')
        self.rule('manual.org')
        with m.db(True) as c: self.assertFalse(r.auto_publish(c))
        self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,youtube.com'])
        with m.db(True) as c:
            c.execute('DELETE FROM rules'); self.assertTrue(r.auto_publish(c))
        self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,example.com'])

    def test_anomaly_keeps_cache(self):
        sid=self.post('sources',{'name':'youtube','catalog':'youtube','behavior':'domain','format':'mrs','policy':'PROXY','scope':'global','interval':0})['id']
        with patch.object(m.sources,'fetch',return_value=['+.a.com','+.b.com','+.c.com']): self.post(f'sources/{sid}/sync')
        with patch.object(m.sources,'fetch',return_value=['+.a.com']):
            self.assertEqual(self.client.post(f'/api/sources/{sid}/sync',headers=self.h).status_code,502)
        with m.db() as c:
            src=m.one(c,'SELECT * FROM sources WHERE id=?',(sid,)); self.assertEqual(len(json.loads(src['content'])),3); self.assertIn('anomaly',src['error'])

    def test_canary_isolation_abort_and_receipt(self):
        d=self.post('devices',{'name':'test','rule_format':'yaml','api_url':'http://10.0.0.1:9090'})['id']; e=self.device('production')
        base=self.post('publish',{})['revision']; self.rule('new.org'); diff=self.client.get('/api/diff').json()
        candidate=self.post('release81/canary',{'devices':[d],'fingerprint':diff['fingerprint']})['revision']
        self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,new.org']); self.assertEqual(self.payload(e),[])
        self.assertEqual(self.client.post('/api/publish',json={},headers=self.h).status_code,409)
        self.assertEqual(self.client.post('/api/release81/finish/promote',headers=self.h).status_code,409)
        self.post('release81/finish/abort'); self.assertEqual(self.payload(d),[])
        with m.db() as c:
            receipt=m.one(c,'SELECT * FROM monitor_receipts WHERE device=? AND policy=?',(d,'PROXY')); self.assertEqual(receipt['revision'],base)
        self.assertNotEqual(base,candidate)

    def test_backup_and_csrf(self):
        self.assertEqual(self.client.post('/api/release81/backup').status_code,403)
        name=self.post('release81/backup')['file']; resp=self.client.get('/api/release81/backup/'+name)
        self.assertEqual(resp.status_code,200); self.assertTrue(resp.content.startswith(b'SQLite format 3'))

    def test_canary_promote_evidence(self):
        d=self.post('devices',{'name':'test','rule_format':'yaml','api_url':'http://10.0.0.1:9090'})['id']; e=self.device('production')
        self.post('publish',{}); self.rule('new.org'); diff=self.client.get('/api/diff').json()
        self.post('release81/canary',{'devices':[d],'fingerprint':diff['fingerprint'],'observation':60})
        with m.db(True) as c: c.execute('UPDATE rollout SET started=?',(time.time()-61,))
        with patch.object(r,'evidence',return_value=[{'id':d,'ready':True}]): self.post('release81/finish/promote')
        self.assertEqual(self.payload(e),['DOMAIN-SUFFIX,new.org'])
