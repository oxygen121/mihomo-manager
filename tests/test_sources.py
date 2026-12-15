import unittest, yaml
from unittest.mock import patch
import test_manager
from app import main, sources

class SourceTests(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    device=test_manager.ManagerTests.device
    rule=test_manager.ManagerTests.rule
    payload=test_manager.ManagerTests.payload
    def test_scoped_sources_and_rollback(self):
        d=self.device('one'); e=self.device('two')
        sid=self.post('sources',{'name':'telegram','catalog':'telegram','scope':'device','scope_id':d,'interval':0})['id']
        self.assertEqual(self.client.post('/api/publish',json={},headers=self.h).status_code,409)
        with patch.object(sources,'fetch',return_value=['+.telegram.org']): self.post('sources/'+sid+'/sync')
        v=self.post('publish',{})['revision']; self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,telegram.org']); self.assertEqual(self.payload(e),[])
        with patch.object(sources,'fetch',side_effect=ValueError('bad')): self.assertEqual(self.client.post('/api/sources/'+sid+'/sync',headers=self.h).status_code,502)
        self.assertEqual(self.client.get('/api/state').json()['sources'][0]['count'],1)
        with patch.object(sources,'fetch',return_value=['+.example.org']): self.post('sources/'+sid+'/sync')
        self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,telegram.org']); self.post('publish',{}); self.post('rollback/'+str(v)); self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,telegram.org'])
    def test_unchanged_source_sync(self):
        self.device(); sid=self.post('sources',{'name':'telegram','catalog':'telegram','interval':0})['id']
        with patch.object(sources,'fetch',return_value=['+.telegram.org']):
            self.post('sources/'+sid+'/sync'); first=self.post('publish',{})
            self.post('sources/'+sid+'/sync')
        self.assertFalse(self.client.get('/api/state').json()['dirty'])
        self.assertEqual(self.post('publish',{}),{'revision':first['revision'],'changed':False})

    def test_edit_assignment(self):
        d=self.device('one'); e=self.device('two')
        sid=self.post('sources',{'name':'telegram','catalog':'telegram','interval':0})['id']
        with patch.object(sources,'fetch',return_value=['+.telegram.org']): self.post('sources/'+sid+'/sync')
        v=self.post('publish',{})['revision']; before=self.client.get('/api/state').json()['sources'][0]
        url='/api/sources/'+sid
        data={'policy':'DIRECT','scope':'device','scope_id':d}
        self.assertEqual(self.client.put(url,json=data).status_code,403)
        self.assertEqual(self.client.put(url,json={**data,'scope_id':'missing'},headers=self.h).status_code,400)
        self.assertEqual(self.client.put(url,json=data,headers=self.h).status_code,200)
        state=self.client.get('/api/state').json(); self.assertTrue(state['dirty'])
        for k in ('sha256','synced','count','url'): self.assertEqual(state['sources'][0][k],before[k])
        self.assertEqual(self.payload(e),['DOMAIN-SUFFIX,telegram.org'])
        self.post('publish',{}); self.assertEqual(self.payload(d,'direct'),['DOMAIN-SUFFIX,telegram.org']); self.assertEqual(self.payload(e),[])
        self.post('rollback/'+str(v)); self.assertEqual(self.payload(e),['DOMAIN-SUFFIX,telegram.org'])
    def test_dashboard_link(self):
        d=self.post('devices',{'name':'api','rule_format':'yaml','api_url':'http://172.31.255.51:9090','api_secret':'secret'})['id']
        e=self.device('no-api')
        ds={x['id']:x for x in self.client.get('/api/state').json()['devices']}
        self.assertEqual(ds[d]['dashboard_url'],'http://172.31.255.51:9090/ui/')
        self.assertEqual(ds[e]['dashboard_url'],''); self.assertNotIn('api_secret',ds[d])
    def test_geoip(self):
        d=self.device(); sid=self.post('sources',{'name':'ru','catalog':'ru','behavior':'ipcidr','interval':0,'policy':'DIRECT'})['id']
        with patch.object(sources,'fetch',return_value=['10.0.0.0/8','2001:db8::/32']): self.post('sources/'+sid+'/sync')
        self.post('publish',{}); self.assertEqual(self.payload(d,'ip-direct'),['10.0.0.0/8','2001:db8::/32'])
        cfg=yaml.safe_load(self.client.get('/api/devices/'+d+'/config').json()['yaml']); self.assertEqual(cfg['rule-providers']['central-ip-direct']['behavior'],'ipcidr'); self.assertEqual(cfg['rules'][-1],'RULE-SET,central-ip-direct,DIRECT,no-resolve')
        self.assertEqual(self.client.get('/api/devices/'+d+'/lookup?domain=10.1.1.1').json()['policy'],'DIRECT')
    def test_parse(self):
        self.assertEqual(sources.parse(b'payload: ["+.example.com", "api.example.org"]','domain','yaml'),['+.example.com','api.example.org'])
        self.assertEqual(sources.parse(b'10.1.2.3/8\n2001:db8::/32','ipcidr','text'),['10.0.0.0/8','2001:db8::/32'])
        with self.assertRaises(ValueError): sources.parse(b'bad','ipcidr','text')
        with self.assertRaises(ValueError): sources.fetch('https://localhost/a','domain','text')
