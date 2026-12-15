import test_manager
import unittest
class Release8Tests(test_manager.ManagerTests):
    def test_dynamic_policy_and_matrix(self):
        d=self.device(); e=self.device('second')
        p={'id':'VPN','name':'VPN custom','target':'VPN-01','priority':35,'color':'#123456','targets':{e:'VPN-02'}}
        r=self.client.put('/api/routing-policies',json=p,headers=self.h); self.assertEqual(r.status_code,200,r.text)
        self.rule('example.net','VPN'); v=self.post('publish',{})['revision']; self.assertEqual(self.payload(d,'vpn'),['DOMAIN-SUFFIX,example.net'])
        cfg=self.client.get('/api/devices/'+e+'/config').json()['yaml']; self.assertIn('RULE-SET,central-vpn,VPN-02',cfg)
        self.assertEqual(self.client.get('/api/devices/'+d+'/lookup',params={'domain':'example.net'}).json()['policy'],'VPN')
        x=self.post('sources',{'name':'youtube','catalog':'youtube','behavior':'domain','format':'mrs','policy':'PROXY','scope':'global','interval':0})['id']
        diff=self.client.get('/api/diff').json(); self.post('matrix',{'fingerprint':diff['fingerprint'],'cells':[{'source':x,'device':d,'policy':'VPN'},{'source':x,'device':e,'policy':'NONE'}]})
        import json; self.assertEqual({a["policy"] for a in json.loads(self.client.get("/api/state").json()["sources"][0]["assignments"])},{"VPN","NONE"})
        self.post('rollback/'+str(v)); self.assertFalse(self.client.get('/api/state').json()['dirty'])
