import unittest, json, time, yaml
from unittest.mock import patch
import test_manager
from app import main, compiler, sources

class ReleaseTests(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    device=test_manager.ManagerTests.device
    rule=test_manager.ManagerTests.rule
    payload=test_manager.ManagerTests.payload
    def test_six_mrs_providers_and_removal(self):
        d=self.post('devices',{'name':'new'})['id']
        self.assertEqual(self.client.get('/api/state').json()['devices'][0]['rule_format'],'mrs')
        fake=lambda items:b'\x28\xb5\x2f\xfd'+json.dumps(items).encode()
        with patch.object(compiler,'compile_mrs',side_effect=fake),patch.object(sources,'ip_mrs',side_effect=fake):
            self.post('publish',{})
            cfg=yaml.safe_load(self.client.get(f'/api/devices/{d}/config').json()['yaml'])
            self.assertEqual(len(cfg['rule-providers']),10)
            path=f'/providers/{d}/ip-direct.mrs'; h={'Authorization':'Bearer '+main.token(d)}
            self.assertEqual(self.client.get(path,headers=h).content,fake([sources.EMPTY_IP]))
            sid=self.post('sources',{'name':'test','catalog':'ru','behavior':'ipcidr','interval':0,'policy':'DIRECT'})['id']
            with patch.object(sources,'fetch',return_value=['192.0.2.0/24']): self.post(f'sources/{sid}/sync')
            self.post('publish',{}); self.assertEqual(self.client.get(path,headers=h).content,fake(['192.0.2.0/24']))
            self.client.delete(f'/api/sources/{sid}',headers=self.h); self.post('publish',{})
            self.assertEqual(self.client.get(path,headers=h).content,fake([sources.EMPTY_IP]))
            self.assertEqual(yaml.safe_load(self.client.get(f'/api/devices/{d}/config').json()['yaml']),cfg)
            self.assertFalse(self.post('publish',{})['changed'])
    def test_rotation_and_legacy_token(self):
        d=self.device(); self.post('publish',{}); old=main.token(d); path=f'/providers/{d}/proxy.yaml'
        self.assertEqual(self.client.get(path,headers={'Authorization':'Bearer '+old}).status_code,200)
        self.assertEqual(self.client.post(f'/api/devices/{d}/rotate-token').status_code,403)
        self.post(f'devices/{d}/rotate-token'); new=main.token(d); self.assertNotEqual(old,new)
        self.assertEqual(self.client.get(path,headers={'Authorization':'Bearer '+old}).status_code,401)
        self.assertEqual(self.client.get(path,headers={'Authorization':'Bearer '+new}).status_code,200)
        self.assertFalse(self.client.get('/api/dirty').json()['dirty'])
    def test_batch_format_atomic(self):
        d=self.device(); e=self.device('other'); rid=self.rule('test','PROXY','device',e,'DOMAIN-KEYWORD')
        r=self.client.post('/api/devices/formats',headers=self.h,json={'ids':[d,e],'rule_format':'mrs'})
        self.assertEqual(r.status_code,409)
        self.assertTrue(all(x['rule_format']=='yaml' for x in self.client.get('/api/state').json()['devices']))
        self.client.delete(f'/api/rules/{rid}',headers=self.h)
        self.assertEqual(self.post('devices/formats',{'ids':[d,e],'rule_format':'mrs'})['updated'],2)
    def test_source_exclusions_diff_and_conflicts(self):
        d=self.device(); sid=self.post('sources',{'name':'test','catalog':'google','interval':0})['id']
        with patch.object(sources,'fetch',return_value=['+.example.com','other.example.net']): self.post(f'sources/{sid}/sync')
        v=self.post('publish',{})['revision']; self.rule('api.example.com','DIRECT',kind='DOMAIN')
        r=self.client.get('/api/conflicts').json(); self.assertEqual(r['devices'][0]['examples'][0]['winner'],'DIRECT')
        self.assertEqual(self.client.get(f'/api/sources/{sid}/entries?q=other').json()['items'],['other.example.net'])
        self.assertEqual(self.client.put(f'/api/sources/{sid}',headers=self.h,json={'policy':'PROXY','scope':'global','exclusions':['other.example.net']}).status_code,200)
        r=self.client.get('/api/diff').json(); self.assertEqual(r['base'],v); self.assertEqual(r['changes']['sources']['changed'],1)
        self.rule('another.example.org'); self.assertEqual(self.client.post('/api/publish',headers=self.h,json={'fingerprint':r['fingerprint']}).status_code,409)
        r=self.client.get('/api/diff').json(); self.post('publish',{'fingerprint':r['fingerprint'],'note':'Test preview'})
        self.assertNotIn('DOMAIN,other.example.net',self.payload(d)); self.assertTrue(self.client.get(f'/api/devices/{d}/entries?q=another').json()['items'])
        self.post('rollback/'+str(v)); self.assertIn('DOMAIN,other.example.net',self.payload(d))
    def test_catalog_search(self):
        with patch.object(main.catalog_service,'fetch',side_effect=lambda behavior: ['google.mrs','github.mrs','google.yaml'] if behavior=='domain' else ['google.mrs']):
            r=self.client.get('/api/catalog?q=goo&behavior=domain&fmt=mrs').json(); self.assertEqual(r['items'],['google']); self.assertEqual(r['total'],1)
            self.assertEqual(self.client.get('/api/catalog?behavior=ipcidr').json()['items'],['google'])
    def test_migration_preserves_token_and_clean_yaml_revision(self):
        d=self.device(); self.post('publish',{}); old=main.token(d)
        with main.db(True) as c:
            c.execute('ALTER TABLE devices DROP COLUMN token_nonce'); c.execute('ALTER TABLE sources DROP COLUMN exclusions')
        main.init(); self.assertEqual(main.token(d),old); self.assertFalse(self.client.get('/api/dirty').json()['dirty'])
