import unittest
from unittest.mock import patch
import test_manager
from app import main

class CatalogTests(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    def test_fallback_and_recovery(self):
        with patch.object(main.catalog_service,'fetch',side_effect=ValueError('secret')) as fetch:
            r=self.client.get('/api/catalog').json()
            self.assertTrue(r['fallback']); self.assertIn('telegram',r['items']); self.assertEqual(r['error'],'ValueError')
            self.client.get('/api/catalog'); self.assertEqual(fetch.call_count,1)
        with main.db(True) as c: c.execute('UPDATE catalog_cache SET attempted=0')
        with patch.object(main.catalog_service,'fetch',return_value=['test.mrs']):
            r=self.client.post('/api/catalog/refresh',headers=self.h).json(); self.assertEqual(r['items'],['test']); self.assertFalse(r['fallback'])
        with main.db(True) as c: c.execute('UPDATE catalog_cache SET attempted=0')
        with patch.object(main.catalog_service,'fetch',side_effect=RuntimeError()):
            r=self.client.post('/api/catalog/refresh',headers=self.h).json(); self.assertEqual(r['items'],['test']); self.assertTrue(r['stale']); self.assertFalse(r['fallback'])
        self.assertEqual(self.client.post('/api/catalog/refresh').status_code,403)
