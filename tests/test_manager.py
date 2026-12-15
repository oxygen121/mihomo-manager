import os, tempfile, unittest, yaml
from unittest.mock import patch
from fastapi.testclient import TestClient
os.environ.update(ADMIN_PASSWORD='test-password-12345',SECRET_KEY='a'*64,PUBLIC_URL='https://manager.example.com',COOKIE_SECURE='false')
from app import main
class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.p=patch.object(main,'DATA',main.Path(self.tmp.name)); self.p.start(); self.client=TestClient(main.app); self.client.__enter__(); self.addCleanup(self.tmp.cleanup); self.addCleanup(self.p.stop); self.addCleanup(self.client.__exit__,None,None,None)
        self.h={'X-CSRF-Token':self.client.post('/api/login',json={'username':'admin','password':'test-password-12345'}).json()['csrf']}
    def post(self,path,data=None):
        r=self.client.post('/api/'+path,json=data,headers=self.h); self.assertLess(r.status_code,300,r.text); return r.json()
    def device(self,name='router',group=None): return self.post('devices',{'name':name,'group_id':group,'rule_format':'yaml'})['id']
    def rule(self,domain,policy='PROXY',scope='global',scope_id='',kind='DOMAIN-SUFFIX'): return self.post('rules',dict(domain=domain,policy=policy,scope=scope,scope_id=scope_id,kind=kind))['id']
    def payload(self,d,p='proxy'):
        r=self.client.get(f'/providers/{d}/{p}.yaml',headers={'Authorization':'Bearer '+main.token(d)}); self.assertEqual(r.status_code,200,r.text); return yaml.safe_load(r.text)['payload']
    def test_publish_isolation_and_rollback(self):
        g=self.post('groups',{'name':'office'})['id']; d=self.device('one',g); e=self.device('two'); self.rule('Example.COM.'); self.rule('example.com','DIRECT','group',g); self.rule('exact.example.net','REJECT','device',d,'DOMAIN'); v=self.post('publish',{})['revision']; self.assertEqual(self.payload(d),[]); self.assertEqual(self.payload(e),['DOMAIN-SUFFIX,example.com']); self.assertEqual(self.payload(d,'direct'),['DOMAIN-SUFFIX,example.com']); self.rule('later.example.net'); self.assertEqual(self.payload(e),['DOMAIN-SUFFIX,example.com']); self.post('publish',{}); self.assertIn('DOMAIN-SUFFIX,later.example.net',self.payload(e)); self.post('rollback/'+str(v)); self.assertNotIn('DOMAIN-SUFFIX,later.example.net',self.payload(e)); self.assertFalse(self.client.get('/api/state').json()['dirty'])
    def test_noop_publication(self):
        d=self.device(); self.rule('example.org')
        first=self.post('publish',{}); self.assertTrue(first['changed'])
        before=self.client.get('/api/state').json()
        with patch.object(main.compiler,'yaml_bytes',side_effect=AssertionError('unexpected compilation')):
            for i in range(20):
                self.assertEqual(self.post('publish',{'note':str(i)}),{'revision':first['revision'],'changed':False})
            self.assertEqual(self.post('rollback/'+str(first['revision'])),{'revision':first['revision'],'changed':False})
        after=self.client.get('/api/state').json()
        self.assertEqual(before['revisions'],after['revisions']); self.assertEqual(before['audit'],after['audit']); self.assertFalse(after['dirty'])
        self.rule('other.org'); self.assertTrue(self.post('publish',{})['changed'])

    def test_concurrent_publication(self):
        from concurrent.futures import ThreadPoolExecutor
        self.device()
        with ThreadPoolExecutor(max_workers=5) as pool:
            results=list(pool.map(lambda _:self.post('publish',{}),range(5)))
        self.assertEqual(sum(r['changed'] for r in results),1)
        self.assertEqual(len({r['revision'] for r in results}),1)

    def test_auth_validation_and_backup(self):
        d=self.device(); self.assertEqual(self.client.post('/api/publish',json={}).status_code,403); self.assertEqual(self.client.post('/api/rules',json={'domain':'https://example.com'},headers=self.h).status_code,400); self.post('publish',{}); self.assertEqual(self.client.get(f'/providers/{d}/proxy.yaml').status_code,401); self.assertEqual(self.payload(d),[]); self.assertTrue(self.client.get('/api/backup').content.startswith(b'SQLite format 3')); self.post('logout'); self.assertEqual(self.client.get('/api/state').status_code,401)
    def test_import_lookup_config(self):
        d=self.device(); r=self.post('import',{'domains':['example.com','example.com',' # comment','foo.example.net']}); self.assertEqual(r['added'],2); self.post('publish',{}); self.assertEqual(self.client.get(f'/api/devices/{d}/lookup?domain=www.example.com').json()['policy'],'PROXY'); self.assertIsNone(self.client.get(f'/api/devices/{d}/lookup?domain=notexample.com').json()['policy']); cfg=yaml.safe_load(self.client.get(f'/api/devices/{d}/config').json()['yaml']); self.assertEqual(cfg['rules'][-1],'RULE-SET,central-proxy,PROXY'); self.assertEqual(cfg['rule-providers']['central-proxy']['header']['Authorization'],['Bearer '+main.token(d)])
    def test_api_refresh_mock(self):
        d=self.post('devices',{'name':'api','rule_format':'yaml','api_url':'http://10.0.0.1:9090','api_secret':'token'})['id']; self.post('publish',{}); calls=[]
        async def fake(dev,method,path):
            calls.append((method,path)); return {'version':'test'} if path=='/version' else {'providers':{}} if path=='/providers/rules' else None
        with patch.object(main,'call',fake): r=self.post(f'devices/{d}/refresh')
        self.assertEqual(r['results'],dict.fromkeys(main.POLICIES,'ok')); self.assertEqual(len([x for x in calls if x[0]=='PUT']),5)
if __name__=='__main__': unittest.main()
