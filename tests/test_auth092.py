import json, os, time, unittest
from urllib.parse import urlsplit, parse_qs
from unittest.mock import patch
import httpx, jwt
from cryptography.hazmat.primitives.asymmetric import rsa
import test_manager
from app import main as m, auth

class LabOIDC(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    issuer='http://idp.lab:8080/realms/test'
    def config(self):
        return {'issuer':self.issuer,'enabled':True,'client_id':'manager','client_secret':'test-only','group':'/admins'}
    def test_http_disabled_by_default(self):
        with patch.dict(os.environ,{'OIDC_ALLOW_HTTP':'false','OIDC_ALLOWED_HOSTS':'idp.lab'}),patch.object(m,'PUBLIC_URL','http://testserver'):
            r=self.client.put('/api/auth/settings',headers=self.h,json=self.config())
            self.assertEqual(r.status_code,400);self.assertIn('HTTPS',r.text)
    def test_http_requires_host_and_cookie_match(self):
        with patch.dict(os.environ,{'OIDC_ALLOW_HTTP':'true','OIDC_ALLOWED_HOSTS':''}),patch.object(m,'PUBLIC_URL','http://testserver'):
            self.assertIn('OIDC_ALLOWED_HOSTS',self.client.put('/api/auth/settings',headers=self.h,json=self.config()).text)
        with patch.dict(os.environ,{'OIDC_ALLOW_HTTP':'true','OIDC_ALLOWED_HOSTS':'idp.lab'}),patch.object(m,'PUBLIC_URL','http://testserver'),patch.object(m,'SECURE',True):
            self.assertIn('COOKIE_SECURE',self.client.put('/api/auth/settings',headers=self.h,json=self.config()).text)
    def test_http_roundtrip_and_disable(self):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        jwk=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()));jwk['kid']='key'
        meta={'issuer':self.issuer,**{k:self.issuer+'/'+v for k,v in [('authorization_endpoint','auth'),('token_endpoint','token'),('jwks_uri','keys')]}}
        token_claims={}; requests=[]
        def handler(request):
            requests.append(request)
            if str(request.url).endswith('/.well-known/openid-configuration'):return httpx.Response(200,json=meta)
            if str(request.url).endswith('/keys'):return httpx.Response(200,json={'keys':[jwk]})
            if str(request.url).endswith('/token'):
                fields=parse_qs(request.content.decode());self.assertEqual(fields['redirect_uri'],['http://testserver/auth/oidc/callback']);self.assertTrue(fields['code_verifier'][0]);self.assertEqual(fields['client_secret'],['test-only'])
                return httpx.Response(200,json={'id_token':jwt.encode(token_claims,key,algorithm='RS256',headers={'kid':'key'})})
            raise AssertionError(str(request.url))
        real_client=httpx.Client
        def mock_client(*a,**kw):return real_client(*a,transport=httpx.MockTransport(handler),**kw)
        with patch.dict(os.environ,{'OIDC_ALLOW_HTTP':'true','OIDC_ALLOWED_HOSTS':'idp.lab'}),patch.object(m,'PUBLIC_URL','http://testserver'):
            self.assertEqual(self.client.put('/api/auth/settings',headers=self.h,json=self.config()).status_code,200)
            self.assertTrue(self.client.get('/api/auth/settings').json()['allow_http'])
            with patch.object(auth.httpx,'Client',mock_client):
                self.assertEqual(self.client.post('/api/auth/test',headers=self.h).status_code,200)
                r=self.client.get('/auth/oidc/start',follow_redirects=False);self.assertEqual(r.status_code,303);self.assertNotIn('; secure',r.headers['set-cookie'].lower())
                q=parse_qs(urlsplit(r.headers['location']).query);self.assertEqual(q['redirect_uri'],['http://testserver/auth/oidc/callback']);self.assertEqual(q['code_challenge_method'],['S256'])
                token_claims.update(iss=self.issuer,aud='manager',sub='lab-user',iat=int(time.time()),exp=int(time.time())+600,nonce=q['nonce'][0],groups=['/admins'],given_name='Сергей Викторович',family_name='Иванов')
                r=self.client.get('/auth/oidc/callback',params={'state':q['state'][0],'code':'code'},follow_redirects=False);self.assertEqual(r.status_code,303,r.text)
                self.assertNotIn('; secure',r.headers['set-cookie'].lower());self.assertEqual(self.client.get('/api/session').json()['username'],'lab-user');self.assertEqual(self.client.get('/api/session').json()['name'],'Иванов Сергей Викторович');self.assertEqual(self.client.get('/api/auth/profile').json()['diagnostics']['algorithm'],'RS256')
                self.assertEqual(self.client.get('/auth/oidc/callback',params={'state':q['state'][0],'code':'code'},follow_redirects=False).status_code,400)
                meta['jwks_uri']='https://idp.lab:8080/realms/test/keys'
                with self.assertRaisesRegex(ValueError,'issuer origin'):auth.metadata(self.config())
            with patch.dict(os.environ,{'OIDC_ALLOW_HTTP':'false'}):
                self.assertFalse(self.client.get('/api/auth/public').json()['oidc'])
                self.assertEqual(self.client.get('/api/session').status_code,401)
                self.assertEqual(self.client.get('/auth/oidc/start',follow_redirects=False).status_code,503)
