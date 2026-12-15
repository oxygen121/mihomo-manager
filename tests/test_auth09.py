import unittest, time, json, os
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt, httpx
import test_manager
from app import main as m, auth, network

class Auth09(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    def test_local_admin_and_revoke(self):
        self.post('auth/users',{'username':'second','password':'long-password-5678'})
        with m.db() as c:
            u=m.one(c,"SELECT * FROM auth_users WHERE username='second'");self.assertTrue(u['password'].startswith('$argon2id$'))
        r=self.client.post('/api/login',json={'username':'second','password':'long-password-5678'});self.assertEqual(r.status_code,200)
        h={'X-CSRF-Token':r.json()['csrf']};self.assertEqual(self.client.get('/api/session').json()['username'],'second')
        self.assertEqual(self.client.post('/api/groups',json={'name':'test'},headers=h).status_code,200)
        self.assertTrue(any(a['actor'].startswith('second @ ') for a in self.client.get('/api/state').json()['audit']))
        raw=self.client.cookies.get('mm_session');self.assertEqual(self.client.delete('/api/auth/sessions/'+auth.digest(raw),headers=h).status_code,200)
        self.assertEqual(self.client.get('/api/state').status_code,401)
    def test_settings_secret_and_csrf(self):
        cfg={'issuer':'https://idp.example.com/realms/test','enabled':True,'client_id':'manager','client_secret':'confidential','group':'/admins'}
        with patch.object(m,'SECURE',True):
            self.assertEqual(self.client.put('/api/auth/settings',json=cfg).status_code,403)
            self.assertEqual(self.client.put('/api/auth/settings',json=cfg,headers=self.h).status_code,200)
        self.assertNotIn('confidential',self.client.get('/api/auth/settings').text)
        with m.db() as c:self.assertEqual(m.dec(auth.settings(c)['client_secret']),'confidential')
    def test_oidc_signature_group_and_nonce(self):
        issuer='https://idp.example.com/realms/test';cfg={'issuer':issuer,'enabled':True,'client_id':'manager','client_secret':'secret','group':'/admins'}
        with patch.object(m,'SECURE',True):self.assertEqual(self.client.put('/api/auth/settings',json=cfg,headers=self.h).status_code,200)
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048); jwk=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()));jwk['kid']='key'
        meta={'authorization_endpoint':issuer+'/auth','token_endpoint':issuer+'/token','jwks_uri':issuer+'/keys'}
        def run(groups,nonce_ok=True,token_error=False,picture=None):
            state='state'+str(time.time()); nonce='nonce';self.client.cookies.set('mm_oidc',state)
            with patch.object(m,'SECURE',True),m.db(True) as c:
                c.execute('INSERT INTO auth_flow VALUES(?,?,?,?,?)',(auth.digest(state),nonce,'verifier',time.time(),auth.cfg_hash(auth.settings(c))))
            claims={'iss':issuer,'aud':'manager','sub':'user-1','iat':int(time.time()),'exp':int(time.time())+600,'nonce':nonce if nonce_ok else 'wrong','name':'Test Name'}
            if groups is not None:claims['groups']=groups
            if picture is not None:claims['picture']=picture
            token=jwt.encode(claims,key,algorithm='RS256',headers={'kid':'key'})
            class Mock:
                def __init__(self,*a,**kw):pass
                def __enter__(self):return self
                def __exit__(self,*a):pass
                def post(self,*a,**kw):
                    if token_error:return httpx.Response(401,json={'error':'invalid_client','error_description':'sensitive-test-value'},request=httpx.Request('POST',meta['token_endpoint']))
                    return httpx.Response(200,json={'id_token':token},request=httpx.Request('POST',meta['token_endpoint']))
                def get(self,*a,**kw):return httpx.Response(200,json={'keys':[jwk]},request=httpx.Request('GET',meta['jwks_uri']))
            with patch.object(m,'SECURE',True),patch.object(auth,'metadata',return_value=meta),patch.object(auth.httpx,'Client',Mock):
                return self.client.get('/auth/oidc/callback',params={'state':state,'code':'code'},follow_redirects=False)
        self.assertEqual(run(['/other']).status_code,403)
        self.assertEqual(run(['/admins'],False).status_code,403)
        with patch.dict(os.environ,{'OIDC_ALLOW_HTTP':'true'}):
            r=run(None);self.assertEqual(r.status_code,403);self.assertIn('Group claim missing',r.text)
            r=run(['/other']);self.assertEqual(r.status_code,403);self.assertIn('Required administrator group absent',r.text)
            r=run(['/admins'],token_error=True);self.assertEqual(r.status_code,403);self.assertIn('HTTP 401 (invalid_client)',r.text);self.assertNotIn('sensitive-test-value',r.text)
            r=run(['/admins'],False);self.assertEqual(r.status_code,403);self.assertIn('Invalid token binding',r.text)
            with m.db() as c:self.assertTrue(any('invalid_client' in a['detail'] for a in m.rows(c,"SELECT detail FROM audit WHERE action='login.failed'")))
        self.assertEqual(run(['/admins'],picture='https://idp.example.com/photo.png').status_code,303)
        with patch.object(m,'SECURE',True):
            profile=self.client.get('https://testserver/api/session').json();self.assertEqual(profile['name'],'Test Name');self.assertEqual(profile['picture'],'https://idp.example.com/photo.png');self.assertEqual(profile['provider'],'oidc')
        self.assertEqual(run(['/admins']).status_code,303)
        with patch.object(m,'SECURE',True):self.assertEqual(self.client.get('https://testserver/api/session').json()['picture'],'')
    def test_cidrs_and_headers(self):
        with patch.dict(os.environ,{'MANAGEMENT_CIDRS':'172.31.255.0/24'}):
            self.assertTrue(network.management_allowed('http://172.31.255.51:9090'))
            self.assertFalse(network.management_allowed('http://169.254.169.254'))
            self.assertFalse(network.management_allowed('http://router.example.com'))
        self.assertEqual(self.client.get('/').headers['X-Frame-Options'],'DENY')
