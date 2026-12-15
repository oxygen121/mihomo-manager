import unittest, os, sqlite3, json, httpx
from contextlib import closing
from unittest.mock import patch
from fastapi.routing import APIRoute
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import test_manager
from app import main as m, auth, network, sources, restore, security

class Security096(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    def test_all_admin_routes_have_dependency(self):
        for route in m.app.routes:
            if isinstance(route,APIRoute) and route.path.startswith('/api/') and route.path not in ('/api/login','/api/auth/public'):
                self.assertTrue(any(d.call is m.admin for d in route.dependant.dependencies),route.path)
        self.client.cookies.clear()
        for path in ('/api/state','/api/auth/settings','/api/backup','/api/auth/users','/api/restore','/metrics','/monitoring/zabbix'):
            self.assertEqual(self.client.get(path).status_code,401,path)
        self.assertEqual(self.client.post('/api/publish',json={}).status_code,401)
    def test_csrf_unicode_and_login_origin(self):
        self.assertEqual(self.client.post('/api/groups',json={'name':'bad'},headers={'X-CSRF-Token':b'\xff'}).status_code,403)
        self.assertEqual(self.client.post('/api/login',json={'username':'admin','password':'test-password-12345'},headers={'Origin':'https://evil.example'}).status_code,403)
        self.assertEqual(self.client.get('/auth/oidc/callback',params={'state':'é','code':'x'},cookies={'mm_oidc':'x'}).status_code,400)
    def test_limits(self):
        self.assertEqual(self.client.get('/',headers={'Range':'bytes=0-1,3-4'}).status_code,416)
        self.assertEqual(self.client.get('/?'+('x=1&'*65)).status_code,414)
        with patch.object(security,'BODY_LIMIT',256):
            self.assertEqual(self.client.post('/api/groups',headers=self.h,content=iter([b'x'*200,b'x'*200])).status_code,413)
    def test_management_policy_and_sources(self):
        with patch.dict(os.environ,{'MANAGEMENT_CIDRS':'','MANAGEMENT_ALLOWED_HOSTS':'router.example.com','SOURCE_ALLOWED_HOSTS':'rules.example.com','PROBE_ALLOWED_HOSTS':'probe.example.com'}):
            for url in ('http://127.0.0.1:9090','http://169.254.169.254','http://2130706433','http://0x7f000001','http://[::ffff:127.0.0.1]','http://router.example.com@169.254.169.254','http://router.example.com/extra','http://router.example.com\\@example.com','http://unknown.example.com'):
                self.assertFalse(network.management_allowed(url),url)
            self.assertTrue(network.management_allowed('http://172.31.255.51:9090'))
            self.assertTrue(network.management_allowed('https://router.example.com'))
            self.assertTrue(network.source_allowed('https://rules.example.com/a.yaml'))
            self.assertFalse(network.source_allowed('https://other.example.com/a.yaml'))
            self.assertTrue(network.probe_allowed('https://probe.example.com/test'))
            self.assertFalse(network.probe_allowed('https://169.254.169.254/test'))
        with patch.dict(os.environ,{'MANAGEMENT_CIDRS':'172.31.255.0/24'}):
            self.assertTrue(network.management_allowed('http://172.31.255.51:9090'))
            self.assertFalse(network.management_allowed('http://172.31.254.51:9090'))
    def test_restore_schema_tampering(self):
        path=m.DATA/'tampered.db';path.write_bytes(self.client.get('/api/backup').content)
        with closing(sqlite3.connect(path)) as c:
            c.execute('ALTER TABLE groups ADD COLUMN generated TEXT GENERATED ALWAYS AS (name) VIRTUAL'); c.commit(); c.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        with self.assertRaises(ValueError):restore.validate(path)
        path.write_bytes(self.client.get('/api/backup').content)
        with closing(sqlite3.connect(path)) as c:
            c.execute('CREATE TABLE unexpected1(x TEXT)'); c.commit(); c.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        with self.assertRaises(ValueError):restore.validate(path)
    def test_emergency_password_rotation(self):
        with patch.object(m,'PASSWORD','new-password-12345'),m.db(True) as c:auth.init(c)
        self.assertEqual(self.client.get('/api/session').status_code,401)
    def test_weak_rsa_and_critical_headers(self):
        k=rsa.generate_private_key(public_exponent=65537,key_size=1024)
        jwk=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(k.public_key()));jwk['kid']='key'
        with self.assertRaises(ValueError):auth.signing_key({'alg':'RS256','kid':'key'},[jwk])
        with self.assertRaises(ValueError):auth.signing_key({'alg':'RS256','crit':['custom'],'kid':'key'},[jwk])
    def test_yaml_limits_and_remote_error(self):
        with self.assertRaises(ValueError):sources.parse(b'payload: &a [*a]','domain','yaml')
        with self.assertRaises(ValueError):sources.parse(b'payload: '+b'['*30+b'x'+b']'*30,'domain','yaml')
        req=httpx.Request('GET','http://example.com');resp=httpx.Response(404,request=req,extensions={'reason_phrase':b'secret'})
        self.assertEqual(m.api_error(httpx.HTTPStatusError('failed',request=req,response=resp)),'HTTP 404 Not Found')
