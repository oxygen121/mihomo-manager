import json,unittest,time
import test_manager
from app import main as m

class Release83Tests(test_manager.ManagerTests):
    def test_retention_protects_active(self):
        d=self.device(); ids=[]
        for i in range(5):
            self.rule(f'example{i}.net'); ids.append(self.post('publish',{})['revision'])
        with m.db(True) as c:
            c.execute("UPDATE state SET value=? WHERE key='active'",(str(ids[0]),))
        self.assertEqual(self.client.put('/api/maintenance83',json={'keep':2},headers=self.h).status_code,200)
        self.assertEqual(self.post('maintenance83/prune')['removed'],2)
        with m.db() as c:
            self.assertEqual({r['id'] for r in m.rows(c,'SELECT id FROM revisions')},{ids[0],ids[3],ids[4]})
            self.assertFalse(m.one(c,'SELECT revision_id FROM artifacts WHERE revision_id=?',(ids[1],)))
        self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,example0.net'])
    def test_copy_and_delete_policy(self):
        a=self.device('a'); b=self.device('b'); p={'id':'VPN','name':'VPN','target':'VPN','priority':60}
        self.assertEqual(self.client.put('/api/routing-policies',json=p,headers=self.h).status_code,200)
        src=self.post('sources',{'name':'youtube','catalog':'youtube','behavior':'domain','format':'mrs','policy':'VPN','scope':'global','interval':0})['id']
        self.assertEqual(self.client.delete('/api/routing-policies/VPN',headers=self.h).status_code,409)
        diff=self.client.get('/api/diff').json(); self.post('matrix/copy',{'source':a,'target':b,'fingerprint':diff['fingerprint']})
        with m.db() as c:
            s=m.one(c,'SELECT * FROM sources WHERE id=?',(src,)); self.assertEqual(json.loads(s['assignments'])[0]['policy'],'VPN')
        self.assertEqual(self.client.delete('/api/sources/'+src,headers=self.h).status_code,200)
        self.assertEqual(self.client.delete('/api/routing-policies/VPN',headers=self.h).status_code,200)
    def test_quality_and_csrf(self):
        d=self.device(); t=int(time.time())
        with m.db(True) as c:
            c.executemany('INSERT INTO proxy_samples VALUES(?,?,?,?)',[(d,'node',t-10,20),(d,'node',t-5,None)])
        with m.db(True) as c:
            c.execute("DELETE FROM state WHERE key='migration_084'")
            m.migrate84(c)
        with m.db() as c: self.assertEqual(len(m.rows(c,'SELECT * FROM proxy_samples')),1)
        self.assertEqual(self.client.get('/api/quality83',params={'device':d,'node':'node'}).status_code,404)
        self.assertEqual(self.client.post('/api/maintenance83/prune').status_code,403)
# Avoid collecting inherited tests a second time in this class.
for name in dir(test_manager.ManagerTests):
    if name.startswith('test_'): setattr(Release83Tests,name,None)
