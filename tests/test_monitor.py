import os, unittest, asyncio, time
from unittest.mock import patch
import test_manager
from app import main as m
from app import monitor

class MonitoringTests(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    device=test_manager.ManagerTests.device
    payload=test_manager.ManagerTests.payload
    def test_receipt_and_format(self):
        d=self.device(); self.post('publish',{}); self.payload(d)
        x=self.client.get('/api/monitor').json()['devices'][0]
        self.assertEqual(len(x['checks']),5)
        self.assertEqual(sum(f['issued'] for f in x['checks']),1)
        self.assertFalse(any(f['state']=='consistent' for f in x['checks']))
        self.assertEqual(self.client.get('/api/monitor/devices/'+d+'/history').json()['samples'],[])
    def test_options_and_metrics(self):
        d=self.device(); path='/api/monitor/devices/'+d
        self.assertEqual(self.client.put(path,json={'enabled':False}).status_code,403)
        self.assertEqual(self.client.put(path,json={'dashboard':'javascript:alert(1)'},headers=self.h).status_code,400)
        self.assertEqual(self.client.put(path,json={'enabled':False,'dashboard':'http://10.0.0.1:9090/ui/'},headers=self.h).status_code,200)
        self.assertEqual(self.client.get('/api/monitor').json()['devices'][0]['state'],'disabled')
        self.assertEqual(self.client.get('/api/state').json()['devices'][0]['dashboard_url'],'http://10.0.0.1:9090/ui/')
        with patch.dict(os.environ,{'MONITOR_TOKEN':'test-monitor-secret'}):
            self.assertEqual(self.client.get('/metrics').status_code,401)
            r=self.client.get('/metrics',headers={'Authorization':'Bearer test-monitor-secret'}); self.assertEqual(r.status_code,200); self.assertIn('mihomo_manager_devices_total 1',r.text)
    def test_poll_and_retention(self):
        d=self.device(); self.post('publish',{}); self.payload(d)
        with m.db() as c: dev=m.one(c,'SELECT * FROM devices WHERE id=?',(d,))
        async def fake(dev,method,path):
            return {'/version':{'version':'test'},'/providers/rules':{'providers':{'central-proxy':{'ruleCount':0}}},'/connections':{'connections':[{}],'memory':1024,'downloadTotal':100,'uploadTotal':50},'/proxies':{'proxies':{'PROXY':{'type':'Selector','now':'node','all':['node']},'node':{'history':[{'delay':45}]}}},'/configs':{'mode':'rule'}}[path]
        with patch.object(m,'call',fake): asyncio.run(monitor.poll(dev,monitor.DEFAULTS))
        self.assertEqual(monitor.LIVE[d]['connections'],1); self.assertEqual(monitor.LIVE[d]['groups']['PROXY']['delay'],45)
        with m.db(True) as c:
            c.execute('INSERT INTO monitor_samples VALUES(?,?,?,?,?,?,?,?)',(d,int(time.time())-100000,1,1,1,1,1,1)); monitor.cleanup(c,monitor.DEFAULTS)
            self.assertEqual(c.execute('SELECT count(*) FROM monitor_samples').fetchone()[0],1)
        async def broken(*a): raise RuntimeError('offline')
        with patch.object(m,'call',broken):
            for i in range(4): asyncio.run(monitor.poll(dev,monitor.DEFAULTS))
        self.assertEqual(monitor.LIVE[d]['state'],'offline')
        self.assertEqual(len(self.client.get('/api/monitor/events').json()),1)
        monitor.LIVE.pop(d,None)
    def test_settings_not_revision(self):
        self.device(); self.post('publish',{}); self.assertEqual(self.client.put('/api/monitor/settings',json={'interval':10},headers=self.h).status_code,200); self.assertFalse(self.client.get('/api/state').json()['dirty'])
    def test_traffic_decode(self):
        from app.traffic import decode
        self.assertEqual(decode('{"down":100,"up":20}')['download'],100)
        self.assertIsNone(decode('{"down":-1,"up":20}'))
        self.assertIsNone(decode('{"down":true,"up":20}'))
        self.assertIsNone(decode('{"down":NaN,"up":20}'))
    def test_zabbix_token(self):
        self.device(); self.assertEqual(self.client.get('/monitoring/zabbix').status_code,401)
        with patch.dict(os.environ,{'MONITOR_TOKEN':'test-monitor-secret'}):
            self.assertEqual(self.client.get('/monitoring/zabbix',headers={'Authorization':'Bearer test-monitor-secret'}).status_code,200)
