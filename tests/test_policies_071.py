import json, unittest, yaml
from unittest.mock import patch
import test_manager
from app import main, sources, compiler

class ExtraPolicyTests(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    rule=test_manager.ManagerTests.rule
    payload=test_manager.ManagerTests.payload
    def config(self,d):
        return yaml.safe_load(self.client.get('/api/devices/'+d+'/config').json()['yaml'])
    def test_assignment_edit_and_rollback(self):
        d=self.post('devices',{'name':'router','proxy_target':'GEO_block','rule_format':'yaml'})['id']
        r=self.rule('example.com','BYEDPI'); self.rule('example.net','CLOUDFLARE'); self.rule('other.example.org')
        v=self.post('publish',{})['revision']
        self.assertEqual(self.payload(d,'bydpi'),['DOMAIN-SUFFIX,example.com'])
        self.assertEqual(self.payload(d,'cloudflare'),['DOMAIN-SUFFIX,example.net'])
        self.assertIn('RULE-SET,central-bydpi,byedpi',self.config(d)['rules'])
        self.assertIn('RULE-SET,central-cloudflare,CloudFlare',self.config(d)['rules'])
        self.assertIn('RULE-SET,central-proxy,GEO_block',self.config(d)['rules'])
        self.assertEqual(self.client.put('/api/rules/'+str(r),json={'domain':'example.com','policy':'CLOUDFLARE'},headers=self.h).status_code,200)
        self.assertEqual(self.payload(d,'bydpi'),['DOMAIN-SUFFIX,example.com'])
        self.post('publish',{}); self.assertEqual(self.payload(d,'bydpi'),[])
        self.assertEqual(self.client.get('/api/devices/'+d+'/lookup?domain=example.com').json()['policy'],'CLOUDFLARE')
        self.assertFalse(self.post('publish',{})['changed']); self.post('rollback/'+str(v)); self.assertEqual(self.payload(d,'bydpi'),['DOMAIN-SUFFIX,example.com'])
    def test_mrs_geoip_and_geosite(self):
        d=self.post('devices',{'name':'router','proxy_target':'GEO_block','rule_format':'mrs'})['id']
        sid=self.post('sources',{'name':'site','catalog':'telegram','policy':'BYEDPI','interval':0})['id']
        ip=self.post('sources',{'name':'network','catalog':'telegram','behavior':'ipcidr','policy':'CLOUDFLARE','interval':0})['id']
        with patch.object(sources,'fetch',return_value=['+.telegram.org']): self.post('sources/'+sid+'/sync')
        with patch.object(sources,'fetch',return_value=['203.0.113.0/24']): self.post('sources/'+ip+'/sync')
        fake=lambda items: json.dumps(items).encode()
        with patch.object(compiler,'executable',return_value='/fake'),patch.object(compiler,'compile_mrs',side_effect=fake),patch.object(sources,'ip_mrs',side_effect=fake):
            self.post('publish',{})
        cfg=self.config(d); self.assertEqual(len(cfg['rule-providers']),10)
        self.assertEqual(cfg['rule-providers']['central-ip-cloudflare']['behavior'],'ipcidr')
        self.assertIn('RULE-SET,central-ip-cloudflare,CloudFlare,no-resolve',cfg['rules'])
        self.assertEqual(self.client.get('/providers/'+d+'/bydpi.mrs',headers={'Authorization':'Bearer '+main.token(d)}).json(),['+.telegram.org'])
        self.assertEqual(self.client.get('/api/devices/'+d+'/lookup?domain=203.0.113.7').json()['policy'],'CLOUDFLARE')
    def test_legacy_snapshot(self):
        d=self.post('devices',{'name':'router','rule_format':'yaml'})['id']; self.rule('example.com')
        v=self.post('publish',{})['revision']; old_token=main.token(d)
        with main.db(True) as c:
            a=main.current(c); snap=json.loads(a['snapshot'])
            for p in ('BYEDPI','CLOUDFLARE'): snap['sets'][d].pop(p)
            c.execute('UPDATE revisions SET snapshot=? WHERE id=?',(json.dumps(snap),v)); c.execute("DELETE FROM artifacts WHERE policy IN ('BYEDPI','CLOUDFLARE')")
        self.assertEqual(len(self.config(d)['rule-providers']),3)
        self.assertEqual(self.client.get('/api/devices/'+d+'/lookup?domain=example.net').json()['policy'],None)
        self.assertTrue(self.client.get('/api/state').json()['dirty']); self.post('publish',{})
        self.assertEqual(len(self.config(d)['rule-providers']),5); self.assertEqual(main.token(d),old_token)
        self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,example.com'])
    def test_custom_targets(self):
        d=self.post('devices',{'name':'custom','rule_format':'yaml','byedpi_target':'Custom DPI','cloudflare_target':'CF West'})['id']
        self.rule('example.com','BYEDPI'); self.rule('example.net','CLOUDFLARE'); self.post('publish',{})
        self.assertIn('RULE-SET,central-bydpi,Custom DPI',self.config(d)['rules'])
        self.assertIn('RULE-SET,central-cloudflare,CF West',self.config(d)['rules'])
        old=main.token(d)
        for invalid in ('a,b','a\nb',' '):
            self.assertEqual(self.client.put('/api/devices/'+d,json={'name':'custom','byedpi_target':invalid},headers=self.h).status_code,400)
        self.assertEqual(self.client.put('/api/devices/'+d,json={'name':'custom','byedpi_target':'New DPI'},headers=self.h).status_code,200)
        self.assertTrue(self.client.get('/api/state').json()['dirty'])
        self.post('publish',{})
        self.assertIn('RULE-SET,central-bydpi,New DPI',self.config(d)['rules'])
        self.assertIn('RULE-SET,central-cloudflare,CF West',self.config(d)['rules'])
        self.assertEqual(self.payload(d,'bydpi'),['DOMAIN-SUFFIX,example.com'])
        self.assertEqual(main.token(d),old)
