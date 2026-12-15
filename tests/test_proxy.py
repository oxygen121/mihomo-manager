import unittest
import test_manager
from app import main as m
class ProxyTests(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    def test_removed_endpoints(self):
        for path,method in [('/api/proxy','GET'),('/api/proxy/switch','POST'),('/api/proxy/policy','PUT'),('/api/proxy/probe','POST'),('/api/quality83','GET'),('/api/quality83/nodes','GET')]:
            self.assertEqual(self.client.request(method,path,headers=self.h).status_code,404,path)
