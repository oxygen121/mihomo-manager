import json, unittest, tempfile, threading, time
from pathlib import Path
from unittest.mock import patch
import test_manager
from app import main as m, artifact_cache

class Release097Tests(test_manager.ManagerTests):
    def fp(self): return self.client.get('/api/state').json()['fingerprint']
    def replace(self,domain,assignments,old=None,kind='DOMAIN-SUFFIX',fingerprint=None):
        body=dict(domain=domain,kind=kind,assignments=assignments,fingerprint=fingerprint or self.fp())
        if old: body.update(old_domain=old,old_kind=kind)
        return self.client.put('/api/fqdn/assignments',json=body,headers=self.h)
    def test_grouped_assignments_inheritance_none_rollback(self):
        g=self.post('groups',{'name':'office'})['id']; a=self.device('a',g); b=self.device('b',g); d=self.device('d'); e=self.device('e')
        global_id=self.rule('example.org'); group_id=self.rule('example.org','DIRECT','group',g)
        v=self.post('publish',{})['revision']; old=self.fp()
        assignments=[{'scope':'global','policy':'PROXY','note':'global note'}, {'scope':'group','scope_id':g,'policy':'DIRECT'}, {'scope':'device','scope_id':a,'policy':'BYEDPI'}, {'scope':'device','scope_id':d,'policy':'NONE'}]
        self.assertEqual(self.replace('example.org',assignments,'example.org').status_code,200)
        self.assertEqual(self.replace('example.org',assignments,'example.org',fingerprint=old).status_code,409)
        self.assertEqual(self.payload(a,'direct'),['DOMAIN-SUFFIX,example.org']) # draft isolation
        self.post('publish',{})
        self.assertEqual(self.payload(a,'bydpi'),['DOMAIN-SUFFIX,example.org']); self.assertEqual(self.payload(a,'direct'),[])
        self.assertEqual(self.payload(b,'direct'),['DOMAIN-SUFFIX,example.org']); self.assertEqual(self.payload(e),['DOMAIN-SUFFIX,example.org']); self.assertEqual(self.payload(d),[])
        self.assertEqual(self.client.get(f'/api/devices/{d}/lookup?domain=example.org').json()['policy'],None)
        self.assertFalse(self.replace('example.org',assignments,'example.org').json()['changed']); self.assertFalse(self.post('publish',{})['changed'])
        rules=self.client.get('/api/state').json()['rules']; self.assertEqual([r['id'] for r in rules[:2]],[global_id,group_id]);self.assertEqual(rules[0]['note'],'global note')
        self.post(f'rollback/{v}'); self.assertEqual(self.payload(a,'direct'),['DOMAIN-SUFFIX,example.org']); self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,example.org'])
    def test_rename_validation_and_csrf(self):
        d=self.device(); self.rule('one.org'); self.rule('two.org')
        a=[{'scope':'global','policy':'PROXY'}]
        self.assertEqual(self.replace('two.org',a,'one.org').status_code,409)
        self.assertEqual(self.replace('one.org',a+a,'one.org').status_code,400)
        self.assertEqual(self.replace('one.org',[{'scope':'device','scope_id':'invalid','policy':'NONE'}],'one.org').status_code,400)
        self.assertEqual(self.replace('three.org',a,'one.org').status_code,200)
        self.assertEqual(self.client.put('/api/fqdn/assignments',json={'kind':'DOMAIN','domain':'three.org','assignments':a,'fingerprint':self.fp()}).status_code,403)
        self.assertEqual(self.replace('three.org',[],'three.org').status_code,200)
        self.assertEqual([r['domain'] for r in self.client.get('/api/state').json()['rules']],['two.org'])
    def test_matrix_mixed_atomic_and_copy(self):
        a=self.device('a'); b=self.device('b'); self.rule('example.org')
        src=self.post('sources',{'name':'youtube','catalog':'youtube','behavior':'domain','format':'mrs','policy':'PROXY','scope':'global','interval':0})['id']
        cells=[{'rule_kind':'DOMAIN-SUFFIX','domain':'example.org','device':a,'policy':'BYEDPI'},{'source':src,'device':a,'policy':'DIRECT'}]
        r=self.client.post('/api/matrix',headers=self.h,json={'fingerprint':self.fp(),'cells':cells+[{'source':'missing','device':b,'policy':'DIRECT'}]}); self.assertEqual(r.status_code,404)
        self.assertEqual(len(self.client.get('/api/state').json()['rules']),1)
        self.post('matrix',{'fingerprint':self.fp(),'cells':cells})
        self.post('matrix/copy',{'fingerprint':self.fp(),'source':a,'target':b,'include_sources':False})
        with m.db() as c:
            self.assertEqual(m.one(c,'SELECT policy FROM rules WHERE scope_id=?',(b,))['policy'],'BYEDPI')
            self.assertEqual(len(json.loads(m.one(c,'SELECT assignments FROM sources WHERE id=?',(src,))['assignments'])),1)
        self.post('matrix',{'fingerprint':self.fp(),'cells':[{**cells[0],'policy':''}]})
        with m.db() as c:self.assertIsNone(m.one(c,'SELECT id FROM rules WHERE scope_id=?',(a,)))
    def test_none_does_not_suppress_external(self):
        d=self.device(); self.rule('example.org'); self.rule('example.org','NONE','device',d)
        src=self.post('sources',{'name':'x','catalog':'youtube','behavior':'domain','format':'mrs','policy':'DIRECT','scope':'global','interval':0})['id']
        with m.db(True) as c: c.execute("UPDATE sources SET content=?,sha256='test' WHERE id=?",(json.dumps(['+.example.org']),src))
        self.post('publish',{}); self.assertEqual(self.payload(d),[]); self.assertEqual(self.payload(d,'direct'),['DOMAIN-SUFFIX,example.org'])
    def test_etag_authorization_and_changed_representation(self):
        d=self.device(); self.rule('one.org'); v=self.post('publish',{})['revision']; path=f'/providers/{d}/proxy.yaml'; h={'Authorization':'Bearer '+m.token(d)}
        first=self.client.get(path,headers=h); self.assertEqual(first.status_code,200); tag=first.headers['etag']; self.assertEqual(first.headers['cache-control'],'private, no-cache')
        self.assertEqual(self.client.get(path,headers={'If-None-Match':tag}).status_code,401)
        r=self.client.get(path,headers={**h,'If-None-Match':'W/'+tag}); self.assertEqual(r.status_code,304); self.assertEqual(r.content,b'');self.assertEqual(r.headers['x-rule-revision'],str(v))
        self.rule('other.org','DIRECT'); v2=self.post('publish',{})['revision']; r=self.client.get(path,headers={**h,'If-None-Match':tag});self.assertEqual(r.status_code,304);self.assertEqual(r.headers['x-rule-revision'],str(v2))
        with m.db() as c:self.assertEqual(m.one(c,'SELECT revision FROM monitor_receipts WHERE device=? AND policy=?',(d,'PROXY'))['revision'],v2)
        self.rule('two.org'); self.post('publish',{}); r=self.client.get(path,headers={**h,'If-None-Match':tag});self.assertEqual(r.status_code,200);self.assertNotEqual(r.headers['etag'],tag)
    def test_legacy_backup_schema_and_no_new_revision(self):
        self.device(); self.rule('example.org'); self.post('publish',{}); self.assertFalse(self.post('publish',{})['changed'])
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'backup.db';p.write_bytes(self.client.get('/api/backup').content);self.assertEqual(m.restore.validate(p)['revisions'],1)
    def test_bounded_parallel_sync(self):
        ids=[self.post('sources',{'name':f'x{i}','catalog':'youtube','behavior':'domain','format':'mrs','policy':'DIRECT','scope':'global','interval':0})['id'] for i in range(6)]
        with m.db(True) as c: c.execute('UPDATE sources SET interval=60,attempted=0')
        lock=threading.Lock(); active=peak=0
        def fake(url,behavior,fmt):
            nonlocal active,peak
            with lock: active+=1;peak=max(peak,active)
            time.sleep(.04)
            with lock: active-=1
            return ['example.org']
        with patch.object(m.sources,'fetch',fake): m.sync_due()
        self.assertGreaterEqual(peak,2);self.assertLessEqual(peak,3)
        with m.db() as c:self.assertEqual(m.one(c,"SELECT count(*) AS n FROM sources WHERE sha256<>''")['n'],6)

for name in dir(test_manager.ManagerTests):
    if name.startswith('test_'): setattr(Release097Tests,name,None)

class ArtifactCacheTests(unittest.TestCase):
    def test_cache_reuse_behavior_and_compiler_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary=Path(tmp)/'mihomo';binary.write_bytes(b'v1');calls=[]
            def build(items): calls.append(items);return b'data'
            with patch.object(m.compiler,'executable',return_value=str(binary)):
                self.assertEqual(artifact_cache.compile('domain',['unique097.example'],build),b'data')
                artifact_cache.compile('domain',['unique097.example'],build); self.assertEqual(len(calls),1)
                artifact_cache.compile('ipcidr',['unique097.example'],build); self.assertEqual(len(calls),2)
                binary.write_bytes(b'v2 changed');artifact_cache.compile('domain',['unique097.example'],build);self.assertEqual(len(calls),3)
