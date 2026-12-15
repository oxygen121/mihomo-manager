import os, unittest, hashlib, base64, json, sqlite3, tempfile
from pathlib import Path
from unittest.mock import patch
import yaml
import test_manager
from app import main, compiler

# Reuse fixture without inheriting the original tests twice.
class FormatTests(unittest.TestCase):
    setUp=test_manager.ManagerTests.setUp
    post=test_manager.ManagerTests.post
    device=test_manager.ManagerTests.device
    rule=test_manager.ManagerTests.rule
    payload=test_manager.ManagerTests.payload
    def get_file(self,d,ext,policy='proxy'):
        return self.client.get(f'/providers/{d}/{policy}.{ext}',headers={'Authorization':'Bearer '+main.token(d)})
    def test_domain_text(self):
        d=self.post('devices',{'name':'text','rule_format':'text'})['id']
        self.rule('example.com'); self.rule('api.example.net',kind='DOMAIN')
        self.post('publish',{})
        r=self.get_file(d,'txt'); self.assertEqual(r.text,'+.example.com\napi.example.net\n'); self.assertEqual(r.headers['x-content-sha256'],hashlib.sha256(r.content).hexdigest())
        self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,example.com','DOMAIN,api.example.net'])
        cfg=yaml.safe_load(self.client.get(f'/api/devices/{d}/config').json()['yaml'])['rule-providers']['central-proxy']
        self.assertEqual((cfg['behavior'],cfg['format']),('domain','text')); self.assertTrue(cfg['url'].endswith('.txt'))
    def test_mrs_atomic_publish_and_rollback(self):
        d=self.post('devices',{'name':'mrs','rule_format':'mrs'})['id']; self.rule('example.com')
        fake=lambda domains: b'\x28\xb5\x2f\xfd'+json.dumps(domains).encode()
        with patch.object(compiler,'executable',return_value='/fake'),patch.object(compiler,'compile_mrs',side_effect=fake) as compile,patch('app.sources.ip_mrs',side_effect=fake):
            v=self.post('publish',{})['revision']; self.assertEqual(compile.call_count,2)
            before=self.get_file(d,'mrs'); self.assertEqual(before.content,fake(['+.example.com']))
            info=self.client.get(f'/api/devices/{d}/artifacts').json(); self.assertEqual(len(info['files']),30)
            self.assertTrue(next(x for x in info['files'] if x['policy']=='DIRECT' and x['format']=='mrs')['placeholder'])
            self.rule('second.example.net'); self.post('publish',{}); self.assertNotEqual(self.get_file(d,'mrs').content,before.content)
            self.post('rollback/'+str(v)); self.assertEqual(self.get_file(d,'mrs').content,before.content)
        active=self.client.get('/api/state').json()['active']; self.rule('third.example.net')
        with patch.object(compiler,'compile_mrs',side_effect=compiler.CompileError('broken')):
            r=self.client.post('/api/publish',json={},headers=self.h); self.assertEqual(r.status_code,503)
        self.assertEqual(self.client.get('/api/state').json()['active'],active); self.assertEqual(self.get_file(d,'mrs').content,before.content)
        self.assertEqual(self.client.get(f'/providers/{d}/proxy.mrs').status_code,401)
        cfg=yaml.safe_load(self.client.get(f'/api/devices/{d}/config').json()['yaml'])['rule-providers']['central-proxy']; self.assertEqual((cfg['behavior'],cfg['format']),('domain','mrs'))
    def test_keyword_is_not_dropped(self):
        d=self.device(); self.rule('example',kind='DOMAIN-KEYWORD'); v=self.post('publish',{})['revision']
        self.assertEqual(self.get_file(d,'mrs').status_code,404)
        self.assertEqual(self.client.put('/api/devices/'+d,json={'name':'router','rule_format':'mrs'},headers=self.h).status_code,200)
        r=self.client.post('/api/publish',json={},headers=self.h); self.assertEqual(r.status_code,409); self.assertIn('DOMAIN-KEYWORD',r.text)
        self.assertEqual(self.client.get('/api/state').json()['active'],v); self.assertEqual(self.payload(d),['DOMAIN-KEYWORD,example'])
    def test_migration_of_020(self):
        d=self.device(); self.rule('example.com'); v=self.post('publish',{})['revision']
        # Recreate an actual pre-0.3 schema/snapshot (no format or artifact table).
        with main.db(True) as c:
            a=main.current(c); snap=json.loads(a['snapshot']); [x.pop('rule_format') for x in snap['devices']]
            c.execute('UPDATE revisions SET snapshot=? WHERE id=?',(json.dumps(snap),v)); c.execute('DROP TABLE artifacts'); c.execute('ALTER TABLE devices DROP COLUMN rule_format')
        main.init(); s=self.client.get('/api/state').json(); self.assertEqual(s['devices'][0]['rule_format'],'yaml'); self.assertFalse(s['dirty']); self.assertEqual(s['active'],v); self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,example.com'])
        self.post('rollback/'+str(v)); self.assertEqual(self.payload(d),['DOMAIN-SUFFIX,example.com'])
    def test_import_mrs(self):
        content=base64.b64encode(b'fake').decode()
        with patch.object(compiler,'decode_mrs',return_value=[('DOMAIN','api.example.com'),('DOMAIN-SUFFIX','example.net')]):
            self.assertEqual(self.post('import-mrs',{'content':content})['added'],2)
            self.assertEqual(self.post('import-mrs',{'content':content})['added'],0)
        self.assertEqual(self.client.post('/api/import-mrs',json={'content':'!!!'},headers=self.h).status_code,400)
        self.assertEqual(self.client.post('/api/rules',json={'domain':compiler.EMPTY_DOMAIN},headers=self.h).status_code,400)
    def test_http_status(self):
        import httpx
        request=httpx.Request('PUT','http://10.0.0.1:9090/providers/rules/central-proxy')
        response=httpx.Response(404,request=request)
        self.assertEqual(main.api_error(httpx.HTTPStatusError('failed',request=request,response=response)),'HTTP 404 Not Found')

class CompilerTests(unittest.TestCase):
    def test_conversion_and_invalid(self):
        self.assertEqual(compiler.domain_rules(['DOMAIN,api.example.net','DOMAIN-SUFFIX,example.com','DOMAIN-SUFFIX,example.com']),['+.example.com','api.example.net'])
        with self.assertRaises(compiler.CompileError): compiler.domain_rules(['DOMAIN-KEYWORD,foo'])
    @unittest.skipUnless(compiler.executable(),'official Mihomo executable unavailable')
    def test_real_compiler_roundtrip(self):
        binary=compiler.compile_mrs(['example.com','+.example.net']); self.assertTrue(binary.startswith(b'\x28\xb5\x2f\xfd'))
        self.assertEqual(set(compiler.decode_mrs(binary)),{('DOMAIN','example.com'),('DOMAIN-SUFFIX','example.net')})
        self.assertEqual(compiler.decode_mrs(compiler.compile_mrs([])),[])
