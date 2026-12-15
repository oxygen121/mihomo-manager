import json, time, unittest, os
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519, ec
import jwt, httpx
import test_manager
from app import main as m, auth

class Release095(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    def test_display_name(self):
        c={'given_name':'Сергей Викторович','family_name':'Иванов','preferred_username':'login','sub':'id'}
        self.assertEqual(auth.display_name(c),'Иванов Сергей Викторович')
        self.assertEqual(auth.display_name({**c,'name':'Full Name'}),'Full Name')
        self.assertEqual(auth.display_name({**c,'name':'Full Name'},'given_first'),'Сергей Викторович Иванов')
        self.assertEqual(auth.display_name({'name':None,'given_name':[],'preferred_username':'login'}),'login')
        self.assertEqual(auth.display_name({'given_name':'  Иван  ','sub':'id'}),'Иван')
    def test_signing_key_and_verify(self):
        rsa_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        for alg,key in [('PS256',rsa_key),('PS384',rsa_key),('PS512',rsa_key),('EdDSA',ed25519.Ed25519PrivateKey.generate()),('ES256',ec.generate_private_key(ec.SECP256R1()))]:
            with self.subTest(alg=alg):
                jwk=json.loads(jwt.get_algorithm_by_name(alg).to_jwk(key.public_key()));jwk['kid']='key'
                tok=jwt.encode({'sub':'user'},key,algorithm=alg,headers={'kid':'key'})
                a,k=auth.signing_key(jwt.get_unverified_header(tok),[jwk],[alg]);self.assertEqual(jwt.decode(tok,k,algorithms=[a])['sub'],'user')
                with self.assertRaises(ValueError):auth.signing_key(jwt.get_unverified_header(tok),[jwk],['RS256'])
                with self.assertRaises(ValueError):auth.signing_key(jwt.get_unverified_header(tok),[dict(jwk,kty='oct')])
                with self.assertRaises(ValueError):auth.signing_key(jwt.get_unverified_header(tok),[jwk,jwk])
        with self.assertRaises(ValueError):auth.signing_key({'alg':'none'},[])
        with self.assertRaises(ValueError):auth.signing_key({'alg':'HS256'},[])
    def test_separate_admin_url(self):
        with patch.object(m,'PUBLIC_URL','http://192.0.2.5:8080'),patch.object(m,'ADMIN_URL','https://admin.example.com'),patch.object(m,'SECURE',True):
            cfg={'issuer':'https://idp.example.com/realm','enabled':True,'client_id':'manager','client_secret':'test','group':'admins'}
            r=self.client.put('/api/auth/settings',headers=self.h,json=cfg);self.assertEqual(r.status_code,200,r.text)
            self.assertEqual(self.client.get('/api/auth/settings').json()['redirect_uri'],'https://admin.example.com/auth/oidc/callback')
            meta={'authorization_endpoint':cfg['issuer']+'/auth'}
            with patch.object(auth,'metadata',return_value=meta):
                r=self.client.get('/auth/oidc/start',follow_redirects=False)
            self.assertEqual(parse_qs(urlsplit(r.headers['location']).query)['redirect_uri'],['https://admin.example.com/auth/oidc/callback'])
            d=self.client.post('/api/devices',json={'name':'test','rule_format':'yaml'},headers=self.h).json()['id'];self.client.post('/api/publish',json={},headers=self.h)
            self.assertIn('http://192.0.2.5:8080/providers/',self.client.get('/api/devices/'+d+'/config').json()['yaml'])
    def test_logout_validated_endpoint(self):
        cfg={'issuer':'https://idp.example.com/realm','enabled':True,'single_logout':True,'client_id':'manager'}
        with patch.object(m,'ADMIN_URL','https://admin.example.com'),patch.object(auth,'metadata',return_value={'end_session_endpoint':'https://idp.example.com/realm/logout'}):
            u=auth.logout_url(cfg); self.assertEqual(parse_qs(urlsplit(u).query),{'client_id':['manager'],'post_logout_redirect_uri':['https://admin.example.com/']})
            self.assertIsNone(auth.logout_url(dict(cfg,single_logout=False)))
        with patch.object(auth,'metadata',return_value={'end_session_endpoint':'https://evil.example.com/logout'}):self.assertIsNone(auth.logout_url(cfg))
        with patch.object(auth,'metadata',side_effect=httpx.ConnectError('test')):self.assertIsNone(auth.logout_url(cfg))
        self.assertIsNone(self.client.post('/api/logout',headers=self.h).json()['logout_url'])
        self.assertEqual(self.client.get('/api/auth/profile').status_code,401)
    def test_local_diagnostics(self):
        r=self.client.get('/api/auth/profile');self.assertEqual(r.status_code,200);self.assertEqual(r.json()['provider'],'local');self.assertIsNone(r.json()['diagnostics'])
        self.assertNotIn('csrf',r.json())
