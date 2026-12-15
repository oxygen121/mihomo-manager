import time, unittest
from unittest.mock import patch
import test_manager
from app import main as m, monitor

class SummaryTests(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    device=test_manager.ManagerTests.device
    payload=test_manager.ManagerTests.payload
    def test_summary_and_retention(self):
        d=self.post('devices',{'name':'router','rule_format':'yaml','api_url':'http://192.0.2.1:9090'})['id']
        self.post('publish',{})
        with patch.dict(monitor.LIVE,{d:{'state':'online','connections':42,'download':125000,'upload':None}},clear=True):
            with m.db(True) as c:
                monitor.record_summary(c)
                c.execute('INSERT INTO monitor_summary VALUES(?,?,?,?,?,?,?)',(int(time.time())-90000,0,0,0,None,None,None))
                monitor.cleanup(c,monitor.DEFAULTS)
            row=self.client.get('/api/monitor/summary-history').json()['samples'][0]
            self.assertEqual(row['online'],1)
            self.assertEqual(row['connections'],42)
            self.assertEqual(row['download'],125000)
            self.assertIsNone(row['upload'])
            self.assertFalse(self.client.get('/api/state').json()['dirty'])
            with m.db() as c: self.assertEqual(c.execute('SELECT count(*) FROM monitor_summary').fetchone()[0],1)
