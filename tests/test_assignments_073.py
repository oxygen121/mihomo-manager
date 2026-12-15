import unittest
from unittest.mock import patch
import test_manager
from app import sources

class AssignmentTests(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    device=test_manager.ManagerTests.device
    payload=test_manager.ManagerTests.payload

    def test_hierarchy_and_rollback(self):
        g=self.post('groups',{'name':'office'})['id']
        a=self.device('one',g); b=self.device('two',g); c=self.device('three'); d=self.device('four')
        sid=self.post('sources',{'name':'youtube','catalog':'youtube','interval':0})['id']
        with patch.object(sources,'fetch',return_value=['+.youtube.com']) as fetch:
            self.post('sources/'+sid+'/sync'); self.assertEqual(fetch.call_count,1)
        first=self.post('publish',{})['revision']
        url='/api/sources/'+sid+'/assignments'
        data={'assignments':[{'scope':'group','scope_id':g,'policy':'CLOUDFLARE'},{'scope':'device','scope_id':a,'policy':'BYEDPI'},{'scope':'device','scope_id':d,'policy':'NONE'}]}
        self.assertEqual(self.client.put(url,json=data).status_code,403)
        self.assertEqual(self.client.put(url,json=data,headers=self.h).status_code,200)
        self.assertEqual(self.payload(a),['DOMAIN-SUFFIX,youtube.com'])
        self.post('publish',{})
        self.assertEqual(self.payload(a,'bydpi'),['DOMAIN-SUFFIX,youtube.com']); self.assertEqual(self.payload(a),[]); self.assertEqual(self.payload(a,'cloudflare'),[])
        self.assertEqual(self.payload(b,'cloudflare'),['DOMAIN-SUFFIX,youtube.com']); self.assertEqual(self.payload(b),[])
        self.assertEqual(self.payload(c),['DOMAIN-SUFFIX,youtube.com']); self.assertEqual(self.payload(d),[])
        self.assertEqual(self.client.put(url,json=data,headers=self.h).status_code,200)
        self.assertFalse(self.client.get('/api/state').json()['dirty'])
        self.assertEqual(self.client.put(url,json={'assignments':data['assignments']*2},headers=self.h).status_code,400)
        self.post('rollback/'+str(first)); self.assertEqual(self.payload(a),['DOMAIN-SUFFIX,youtube.com']); self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,youtube.com'])
        self.assertEqual(self.client.get('/api/state').json()['sources'][0]['assignments'],'[]')
