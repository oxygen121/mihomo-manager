import asyncio, unittest
from unittest.mock import patch
import test_manager
from app import main as m, monitor, proxy

class TargetTests(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    def test_classification(self):
        targets,groups=monitor.routing_targets({'byedpi':{'type':'Socks5','alive':True,'history':[{'delay':28}]},'G':{'type':'Selector','now':'byedpi','all':['byedpi']},'bad':{'type':'Socks5','alive':False,'history':[{'delay':0}]},'unknown':{'type':'Socks5'}})
        self.assertEqual(set(groups),{'G'})
        self.assertEqual(targets['byedpi']['kind'],'proxy')
        self.assertEqual(targets['byedpi']['delay'],28)
        self.assertEqual(targets['G']['delay'],28)
        self.assertEqual(targets['bad']['state'],'unavailable')
        self.assertEqual(targets['unknown']['state'],'unknown')
    def test_direct_probe_and_history(self):
        id=self.post('devices',{'name':'r','api_url':'http://10.0.0.1:9090','rule_format':'yaml'})['id']
        async def fake(d,method,path):
            if path=='/proxies': return {'proxies':{'byedpi':{'type':'Socks5'}}}
            if path.startswith('/proxies/byedpi/delay?'): return {'delay':42}
            return {}
        with patch.object(m,'call',fake):
            self.assertEqual(self.post('monitor/devices/'+id+'/delay',{'proxy':'byedpi'})['delay'],42)
            with m.db() as c: self.assertEqual(m.one(c,'SELECT delay FROM proxy_samples WHERE device=? AND node=?',(id,'byedpi'))['delay'],42)
            r=self.client.post('/api/proxy/switch',json={'items':[{'device':id,'group':'byedpi','target':'other'}]},headers=self.h)
            self.assertEqual(r.status_code,404)
            self.post('monitor/devices/'+id+'/delay',{'proxy':'byedpi'})
            with m.db() as c: self.assertEqual(len(m.rows(c,'SELECT * FROM proxy_samples WHERE device=?',(id,))),1)
    def test_background_only_configured_standalone(self):
        id=self.post('devices',{'name':'r','api_url':'http://10.0.0.1:9090','rule_format':'yaml'})['id']
        raw={'byedpi':{'type':'Socks5'},'PROXY':{'type':'Selector','all':['byedpi'],'now':'byedpi'},'other':{'type':'Socks5'}}
        monitor.LIVE[id]={'state':'online','targets':monitor.routing_targets(raw)[0]}
        self.addCleanup(monitor.LIVE.pop,id,None)
        calls=[]
        async def fake(d,method,path):
            calls.append(path)
            return {'proxies':raw} if path=='/proxies' else {'delay':21}
        with patch.object(m,'call',fake): asyncio.run(proxy.sample_targets())
        self.assertEqual(len(calls),2)
        self.assertTrue(calls[1].startswith('/proxies/byedpi/delay?'))
