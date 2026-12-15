import os, re, json, sqlite3, secrets, hashlib, hmac, time, asyncio
from contextlib import contextmanager, asynccontextmanager, closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, quote
import httpx, yaml
from . import compiler, sources, network, artifact_cache
import ipaddress, threading
from . import catalog as catalog_service
from cryptography.fernet import Fernet
import base64
from fastapi import FastAPI, Request, HTTPException, Depends
from fastapi.responses import FileResponse, Response, JSONResponse, HTMLResponse
from fastapi.exception_handlers import http_exception_handler
from html import escape
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

DATA = Path(os.getenv('DATA_DIR','/data'))
ADMIN = os.getenv('ADMIN_USER','admin')
PASSWORD = os.getenv('ADMIN_PASSWORD','')
KEY = os.getenv('SECRET_KEY','')
PUBLIC_URL = os.getenv('PUBLIC_URL','').rstrip('/')
ADMIN_URL = os.getenv('ADMIN_URL','').rstrip('/')
SECURE = os.getenv('COOKIE_SECURE','true').lower() == 'true'
POLL = int(os.getenv('POLL_INTERVAL','60'))
# Specific alternative routes precede the general proxy route.
POLICIES = ('REJECT','DIRECT','BYEDPI','CLOUDFLARE','PROXY')
BASE_POLICIES = ('REJECT','DIRECT','PROXY')
TARGETS = {'BYEDPI':'byedpi','CLOUDFLARE':'CloudFlare'}

def provider_slug(p):
    return p.lower().replace("byedpi", "bydpi") if p in ("BYEDPI", "IP-BYEDPI") else p.lower()

def default_catalog():
    return [dict(id=p,name={'BYEDPI':'byedpi','CLOUDFLARE':'CloudFlare'}.get(p,p),target={'PROXY':'GEO_block',**TARGETS}.get(p,p),priority=(i+1)*10,color=col,targets={}) for i,(p,col) in enumerate(zip(POLICIES,('#ef4444','#22c55e','#a78bfa','#f59e0b','#60a5fa')))]
def policy_catalog(c):
    out={p['id']:p for p in default_catalog()}
    for p in rows(c,'SELECT * FROM routing_policies'):
        p['targets']=json.loads(p['targets']); out[p['id']]=p
    return sorted(out.values(),key=lambda p:(p['priority'],p['id']))
def policy_ids(c): return tuple(p['id'] for p in policy_catalog(c))
def snapshot_ids(s): return tuple(p['id'] for p in s.get('policies',default_catalog()))
def snapshot_target(p,d,s):
    entry=next((x for x in s.get('policies',default_catalog()) if x['id']==p),None)
    if entry and d['id'] in entry['targets']: return entry['targets'][d['id']]
    return policy_target(p,d) if p in POLICIES else entry['target']

def policy_target(p,d):
    return d['proxy_target'] if p=='PROXY' else d.get({'BYEDPI':'byedpi_target','CLOUDFLARE':'cloudflare_target'}.get(p,''), TARGETS.get(p,p))
TYPES = ('DOMAIN','DOMAIN-SUFFIX','DOMAIN-KEYWORD')
STATUS = {}
SEM = asyncio.Semaphore(5)

def api_error(e):
    if isinstance(e,httpx.HTTPStatusError):
        # Avoid leaking URLs or authorization tokens from remote response bodies.
        from http import HTTPStatus
        code=e.response.status_code
        try:return f'HTTP {code} {HTTPStatus(code).phrase}'
        except ValueError:return f'HTTP {code}'
    return type(e).__name__

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def fail(msg, code=400): raise HTTPException(code,msg)
def crypt(): return Fernet(base64.urlsafe_b64encode(hashlib.sha256(('encryption:'+KEY).encode()).digest()))
def enc(s): return crypt().encrypt(s.encode()).decode() if s else ''
def dec(s): return crypt().decrypt(s.encode()).decode() if s else ''
def token(id, c=None):
    if c is None:
        with db() as conn: return token(id,conn)
    row=one(c,'SELECT token_nonce FROM devices WHERE id=?',(id,))
    nonce=row['token_nonce'] if row else ''
    return hmac.new(KEY.encode(),('provider:'+id+(':'+nonce if nonce else '')).encode(),hashlib.sha256).hexdigest()
def sign(s): return hmac.new(KEY.encode(),('session:'+s).encode(),hashlib.sha256).hexdigest()
@contextmanager
def db(write=False, timeout=10):
    c=sqlite3.connect(DATA/'manager.db', timeout=timeout); c.row_factory=sqlite3.Row
    c.execute('PRAGMA trusted_schema=OFF'); c.execute('PRAGMA foreign_keys=ON'); c.execute(f'PRAGMA busy_timeout={int(timeout*1000)}')
    try:
        c.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
        yield c
        c.commit()
    except: c.rollback(); raise
    finally: c.close()
def db_busy(exc):
    return isinstance(exc, sqlite3.OperationalError) and ((getattr(exc, 'sqlite_errorcode', 0) & 255) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) or 'database is locked' in str(exc).lower())

def db_work(write, fn):
    with db(write) as c:
        return fn(c)

def rows(c,q,p=()): return [dict(x) for x in c.execute(q,p)]
def one(c,q,p=()):
    r=c.execute(q,p).fetchone(); return dict(r) if r else None
def audit(c,action,detail): c.execute('INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)',(now(),auth.actor.get() or 'system',action,str(detail)))
def init():
    if len(KEY)<32 or len(PASSWORD)<12 or KEY.startswith('CHANGE_ME') or PASSWORD.startswith('CHANGE_ME'): raise RuntimeError('Set SECRET_KEY (>=32 chars) and ADMIN_PASSWORD (>=12 chars)')
    if not valid_url(PUBLIC_URL): raise RuntimeError('Set PUBLIC_URL to a valid http(s) URL without path')
    if ADMIN_URL and not valid_url(ADMIN_URL): raise RuntimeError('Set ADMIN_URL to a valid http(s) URL without path')
    if POLL<15: raise RuntimeError('POLL_INTERVAL must be >=15')
    DATA.mkdir(parents=True,exist_ok=True)
    with closing(sqlite3.connect(DATA/'manager.db')) as c:
        from .storage import journal_mode
        mode = journal_mode(DATA)
        actual = c.execute('PRAGMA journal_mode=' + mode).fetchone()[0].upper()
        if actual != mode:
            raise RuntimeError('Could not set requested SQLite journal mode')
    os.chmod(DATA/'manager.db',0o600)
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS groups(id TEXT PRIMARY KEY,name TEXT UNIQUE NOT NULL);
        CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,name TEXT UNIQUE NOT NULL,group_id TEXT REFERENCES groups(id) ON DELETE RESTRICT,api_url TEXT NOT NULL,api_secret TEXT NOT NULL,proxy_target TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY AUTOINCREMENT,kind TEXT NOT NULL,domain TEXT NOT NULL,policy TEXT NOT NULL,scope TEXT NOT NULL,scope_id TEXT NOT NULL DEFAULT '',note TEXT NOT NULL DEFAULT '', UNIQUE(kind,domain,scope,scope_id));
        CREATE TABLE IF NOT EXISTS revisions(id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT NOT NULL,note TEXT NOT NULL,snapshot TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL);
        ''')
    with db(True) as c:
        if 'rule_format' not in {r['name'] for r in rows(c, 'PRAGMA table_info(devices)')}:
            c.execute("ALTER TABLE devices ADD COLUMN rule_format TEXT NOT NULL DEFAULT 'yaml'")
        if 'token_nonce' not in {r['name'] for r in rows(c,'PRAGMA table_info(devices)')}:
            c.execute("ALTER TABLE devices ADD COLUMN token_nonce TEXT NOT NULL DEFAULT ''")
        c.execute('''CREATE TABLE IF NOT EXISTS artifacts(revision_id INTEGER NOT NULL REFERENCES revisions(id), device_id TEXT NOT NULL, policy TEXT NOT NULL, format TEXT NOT NULL, content BLOB NOT NULL, rule_count INTEGER NOT NULL, sha256 TEXT NOT NULL, placeholder INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(revision_id,device_id,policy,format))''')
        c.execute("CREATE TABLE IF NOT EXISTS sources(id TEXT PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL, behavior TEXT NOT NULL, format TEXT NOT NULL, policy TEXT NOT NULL, scope TEXT NOT NULL, scope_id TEXT NOT NULL, interval INTEGER NOT NULL, content TEXT NOT NULL DEFAULT '[]', synced TEXT NOT NULL DEFAULT '', sha256 TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '', attempted REAL NOT NULL DEFAULT 0)")
        c.execute('CREATE TABLE IF NOT EXISTS catalog_cache(behavior TEXT PRIMARY KEY, items TEXT NOT NULL, updated REAL NOT NULL, attempted REAL NOT NULL, error TEXT NOT NULL)')
        if 'exclusions' not in {r['name'] for r in rows(c,'PRAGMA table_info(sources)')}:
            c.execute("ALTER TABLE sources ADD COLUMN exclusions TEXT NOT NULL DEFAULT '[]'")
        for column, default in [('byedpi_target','byedpi'),('cloudflare_target','CloudFlare')]:
            if column not in {r['name'] for r in rows(c,'PRAGMA table_info(devices)')}:
                c.execute(f"ALTER TABLE devices ADD COLUMN {column} TEXT NOT NULL DEFAULT '{default}'")
        if 'assignments' not in {r['name'] for r in rows(c,'PRAGMA table_info(sources)')}:
            c.execute("ALTER TABLE sources ADD COLUMN assignments TEXT NOT NULL DEFAULT '[]'")
        c.execute("CREATE TABLE IF NOT EXISTS routing_policies(id TEXT PRIMARY KEY,name TEXT NOT NULL,target TEXT NOT NULL,priority INTEGER NOT NULL,color TEXT NOT NULL,targets TEXT NOT NULL)")
        monitor.init(c)
        proxy.init(c)
        release81.init(c)
        migrate84(c)
        auth.init(c)
def migrate84(c):
    aliases={'BYDPI':'BYEDPI','IP-BYDPI':'IP-BYEDPI'}
    if one(c,"SELECT value FROM state WHERE key='migration_084'"): return
    # BYEDPI could previously have been a separate custom policy. Do not merge it silently.
    if one(c,"SELECT id FROM routing_policies WHERE id='BYEDPI'") or any(
        any(p['id']=='BYEDPI' for p in json.loads(r['snapshot']).get('policies',[]))
        for r in rows(c,'SELECT snapshot FROM revisions')):
        raise RuntimeError('Custom BYEDPI ID conflicts with v0.8.4 migration; restore v0.8.3 and resolve the conflicting policy before updating')
    def rename(v): return aliases.get(v,v)
    def assignments(raw):
        a=json.loads(raw)
        for item in a: item['policy']=rename(item['policy'])
        return json.dumps(a,ensure_ascii=False) if any(x['policy'] in aliases for x in json.loads(raw)) else raw
    for table in ('rules','sources','artifacts','monitor_receipts'):
        for old,new in aliases.items(): c.execute(f'UPDATE {table} SET policy=? WHERE policy=?',(new,old))
    for r in rows(c,'SELECT id,assignments FROM sources'):
        c.execute('UPDATE sources SET assignments=? WHERE id=?',(assignments(r['assignments']),r['id']))
    c.execute("UPDATE routing_policies SET id='BYEDPI' WHERE id='BYDPI'")
    for r in rows(c,'SELECT id,snapshot FROM revisions'):
        snap=json.loads(r['snapshot'])
        for item in snap.get('policies',[]): item['id']=rename(item['id'])
        for item in snap.get('rules',[]): item['policy']=rename(item['policy'])
        for item in snap.get('sources',[]):
            item['policy']=rename(item['policy'])
            if 'assignments' in item: item['assignments']=assignments(item['assignments'])
        for d,sets in snap.get('sets',{}).items(): snap['sets'][d]={rename(k):v for k,v in sets.items()}
        c.execute('UPDATE revisions SET snapshot=? WHERE id=?',(json.dumps(snap,ensure_ascii=False),r['id']))
    # Keep legacy tables for backup compatibility, but remove obsolete data and automation.
    for table in ('proxy_policies','proxy_auto_samples','proxy_switches'): c.execute('DELETE FROM '+table)
    c.execute('DELETE FROM proxy_samples AS p WHERE ts < (SELECT max(q.ts) FROM proxy_samples q WHERE q.device=p.device AND q.node=p.node)')
    c.execute("INSERT INTO state(key,value) VALUES('migration_084','1')")

def valid_url(s):
    try:
        u=network.parse_url(s); return u.scheme in ('http','https') and bool(u.hostname) and not u.username and not u.password and not u.query and not u.fragment and u.path in ('','/') and (u.port is None or 0<u.port<65536)
    except ValueError: return False

def current(c):
    return one(c,"SELECT r.* FROM revisions r JOIN state s ON s.key='active' AND r.id=CAST(s.value AS INTEGER)")
def effective_source(src,d):
    candidates=[{'scope':src['scope'],'scope_id':src['scope_id'],'policy':src['policy']},*json.loads(src.get('assignments','[]'))]
    matches=[a for a in candidates if a['scope']=='global' or (a['scope']=='group' and a['scope_id']==d['group_id']) or (a['scope']=='device' and a['scope_id']==d['id'])]
    return max(matches,key=lambda a: {'global':0,'group':1,'device':2}[a['scope']]) if matches else None

def snapshot(c):
    rules=rows(c,'SELECT * FROM rules ORDER BY id'); devices=rows(c,'SELECT id,name,group_id,proxy_target,rule_format,byedpi_target,cloudflare_target FROM devices ORDER BY name'); groups=rows(c,'SELECT * FROM groups ORDER BY name'); sets={}
    policies=policy_catalog(c); ids=tuple(p['id'] for p in policies)
    external=rows(c,'SELECT * FROM sources ORDER BY id')
    scoped={}
    for r in rules: scoped.setdefault((r['scope'],r['scope_id']),[]).append(r)
    selected_by_device={}
    for d in devices:
        selected={}
        applicable=sorted(scoped.get(('global',''),[])+scoped.get(('group',d['group_id']),[])+scoped.get(('device',d['id']),[]),key=lambda r:r['id'])
        for r in applicable:
            k=(r['kind'],r['domain']); rank={'global':0,'group':1,'device':2}[r['scope']]
            if k not in selected or rank>selected[k][0]: selected[k]=(rank,r)
        selected_by_device[d['id']]=selected
        sets[d['id']]={p:[] for p in ids}
        for _,r in selected.values():
            if r['policy'] in sets[d['id']]: sets[d['id']][r['policy']].append(r['kind']+','+r['domain'])
    # Parse each external source once, keeping only one decoded source in memory.
    for src in external:
        assignments=[(d,effective_source(src,d)) for d in devices]
        applicable=[(d,a) for d,a in assignments if a and a['policy']!='NONE']
        if not applicable: continue
        excluded=set(json.loads(src['exclusions']))
        content=json.loads(src['content'])
        if src['behavior']=='domain':
            items=[('DOMAIN-SUFFIX,'+v[2:]) if v.startswith('+.') else 'DOMAIN,'+v for v in content if v not in excluded]
            for d,a in applicable:
                selected=selected_by_device[d['id']]; dest=sets[d['id']][a['policy']]
                for item in items:
                    local=selected.get(tuple(item.split(',',1)))
                    if not local or local[1]['policy']=='NONE': dest.append(item)
        else:
            items=[v for v in content if v not in excluded]
            if items:
                for d,a in applicable: sets[d['id']].setdefault('IP-'+a['policy'],[]).extend(items)
    for d in devices:
        if d['rule_format']=='mrs':
            for p in ids: sets[d['id']].setdefault('IP-'+p,[])
        for k,items in sets[d['id']].items(): sets[d['id']][k]=list(dict.fromkeys(items))
    return {'policies':policies,'rules':rules,'devices':devices,'groups':groups,'sets':sets,'sources':[{k:v for k,v in x.items() if k not in ('error','attempted','synced')} for x in external]}
def read_snapshot(a):
    s=json.loads(a['snapshot'])
    for d in s['devices']:
        d.setdefault('rule_format','yaml'); d.setdefault('byedpi_target','byedpi'); d.setdefault('cloudflare_target','CloudFlare')
    s.setdefault('sources',[]); s.setdefault('policies',default_catalog())
    for src in s['sources']:
        src.setdefault('exclusions','[]'); src.setdefault('assignments','[]')
    return s

def publish(c,s,note,activate=True):
    if release81.active(c): fail("Finish active canary first",409)
    a=current(c)
    if a and read_snapshot(a)==s:
        return {'revision':a['id'],'changed':False}

    if any(not x['sha256'] for x in s.get('sources',[])): fail('Synchronize all new sources before publication',409)
    # All formats are materialized inside the same transaction as the active revision.
    for d in s['devices']:
        if d['rule_format']!='yaml':
            for p,items in s['sets'][d['id']].items():
                if p.startswith('IP-'): continue
                try: compiler.domain_rules(items)
                except compiler.CompileError as e: fail(f"{d['name']} / {p}: {e}. Select YAML or remove incompatible rules.",409)
    n=c.execute('INSERT INTO revisions(ts,note,snapshot) VALUES(?,?,?)',(now(),note,json.dumps(s,ensure_ascii=False))).lastrowid
    cache={}
    for d in s['devices']:
        for p,items in s['sets'][d['id']].items():
            if p.startswith('IP-'):
                outputs={'yaml':(compiler.yaml_bytes(items),False),'text':(compiler.text_bytes(items),False)}
                if (items and compiler.executable()) or d['rule_format']=='mrs':
                    try:
                        key=('ipcidr',*items)
                        if key not in cache: cache[key]=artifact_cache.compile("ipcidr",items or [sources.EMPTY_IP],sources.ip_mrs)
                        outputs['mrs']=(cache[key],not items)
                    except Exception as e: fail(f"{d['name']} / {p}: IP compilation failed ({type(e).__name__})",503)
                for fmt,(content,placeholder) in outputs.items():
                    c.execute('INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?)',(n,d['id'],p,fmt,content,len(items),hashlib.sha256(content).hexdigest(),int(placeholder)))
                continue
            outputs={'yaml':(compiler.yaml_bytes(items),False)}
            try: domains=compiler.domain_rules(items)
            except compiler.CompileError as e:
                if d['rule_format']!='yaml': fail(f"{d['name']} / {p}: {e}. Select YAML or remove incompatible rules.",409)
            else:
                outputs['text']=(compiler.text_bytes(domains),False)
                if compiler.executable() or d['rule_format']=='mrs':
                    try:
                        key=tuple(domains)
                        if key not in cache: cache[key]=artifact_cache.compile("domain",domains,compiler.compile_mrs)
                        outputs['mrs']=(cache[key],not domains)
                    except compiler.CompileError as e:
                        fail(f"{d['name']} / {p}: {e}. Previous revision unchanged.",503)
            for fmt,(content,placeholder) in outputs.items():
                c.execute('INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?)',(n,d['id'],p,fmt,content,len(items),hashlib.sha256(content).hexdigest(),int(placeholder)))
    if activate: c.execute("INSERT INTO state(key,value) VALUES('active',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(str(n),))
    audit(c,'publish' if activate else 'candidate',f'v{n}: {note}'); return {'revision':n,'changed':True}

def admin(request:Request):
    return auth.require(request)

def domain_normal(kind,domain):
    d=domain.strip().lower().rstrip('.')
    if kind=='DOMAIN-KEYWORD':
        if not re.fullmatch(r'[a-z0-9._-]{1,253}',d): fail('Invalid keyword')
        return d
    try: d=d.encode('idna').decode('ascii')
    except UnicodeError: fail('Invalid domain')
    if len(d)>253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',x) for x in d.split('.')) or '.' not in d: fail('Enter a domain without URL, path or wildcard')
    if d==compiler.EMPTY_DOMAIN: fail('Reserved internal domain')
    return d
class Login(BaseModel): username:str; password:str
class Group(BaseModel): name:str=Field(min_length=1,max_length=100)
class Device(BaseModel):
    name:str=Field(min_length=1,max_length=100); group_id:str|None=None; api_url:str=''; api_secret:str|None=None; proxy_target:str=Field(default='PROXY',min_length=1,max_length=100); rule_format:str='yaml'
    byedpi_target:str|None=Field(default=None,max_length=100); cloudflare_target:str|None=Field(default=None,max_length=100)
class NewDevice(Device):
    rule_format:str='mrs'
class Rule(BaseModel):
    kind:str='DOMAIN-SUFFIX'; domain:str; policy:str='PROXY'; scope:str='global'; scope_id:str=''; note:str=Field(default='',max_length=500)
class Bulk(BaseModel):
    domains:list[str]=Field(max_length=10000); kind:str='DOMAIN-SUFFIX'; policy:str='PROXY'; scope:str='global'; scope_id:str=''
class MRSImport(BaseModel):
    content:str=Field(max_length=1400000); policy:str='PROXY'; scope:str='global'; scope_id:str=''
class Publish(BaseModel):
    note:str=Field(default='',max_length=500)
    fingerprint:str|None=Field(default=None,max_length=64)

def normalize(c,r):
    if r.kind not in TYPES or r.policy not in (*policy_ids(c),'NONE') or r.scope not in ('global','group','device'): fail('Invalid rule type, policy or scope')
    if r.scope!='global' and not one(c, 'SELECT id FROM '+('groups' if r.scope=='group' else 'devices')+' WHERE id=?',(r.scope_id,)): fail('Scope not found')
    return (r.kind,domain_normal(r.kind,r.domain),r.policy,r.scope,'' if r.scope=='global' else r.scope_id,r.note)
def devcheck(c,d):
    if d.rule_format not in compiler.FORMATS: fail('Invalid rule format')
    if d.group_id and not one(c,'SELECT id FROM groups WHERE id=?',(d.group_id,)): fail('Group not found')
    if d.api_url and (not valid_url(d.api_url) or not network.management_allowed(d.api_url)): fail('Invalid API URL or outside MANAGEMENT_CIDRS')
    for target in (d.proxy_target,d.byedpi_target,d.cloudflare_target):
        if target is not None and (not target.strip() or ',' in target or any(ord(ch)<32 or ord(ch)==127 for ch in target)): fail('Invalid proxy target')
    if not d.name.strip() or not d.proxy_target.strip(): fail('Name and proxy target required')

async def call(d,method,path,body=None):
    if not d['api_url'] or not network.management_allowed(d['api_url']): raise ValueError('API not configured or outside MANAGEMENT_CIDRS')
    async with SEM, httpx.AsyncClient(timeout=10,trust_env=False,follow_redirects=False) as client:
        r=await client.request(method,d['api_url'].rstrip('/')+path,headers={'Authorization':'Bearer '+dec(d['api_secret'])},**({'json':body} if body is not None else {})); r.raise_for_status(); return r.json() if r.content else None
async def poll_one(d):
    if not d['api_url']: return
    try:
        v=await call(d,'GET','/version'); p=await call(d,'GET','/providers/rules')
        providers=p.get('providers',{}) if isinstance(p,dict) else {}
        STATUS[d['id']]={'state':'online','version':v.get('version','?'),'providers':{k:{'count':x.get('ruleCount'),'updated':x.get('updatedAt')} for k,x in providers.items() if isinstance(x,dict) and k.startswith('central-')},'checked':now()}
    except Exception as e: STATUS[d['id']]={'state':'error','error':api_error(e),'checked':now()}
async def loop():
    while True:
        try: await asyncio.to_thread(sync_due)
        except asyncio.CancelledError: raise
        except Exception:
            import logging
            logging.getLogger(__name__).exception("Source sync cycle failed")
        await asyncio.sleep(POLL)
@asynccontextmanager
async def lifespan(app):
    from .backup_io import limit_bytes
    limit_bytes()
    init(); restore.cleanup_temporary(); restore.apply_pending();
    with db(True) as c: migrate84(c); auth.init(c)
    tasks=[asyncio.create_task(loop()),asyncio.create_task(monitor.loop()),asyncio.create_task(proxy.loop()),asyncio.create_task(release81.loop())]
    try: yield
    finally:
        for task in tasks: task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)
app=FastAPI(title='Mihomo Manager',version='1.0.2',lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
app.mount('/static',StaticFiles(directory=Path(__file__).parent/'static'),name='static')
@app.exception_handler(sqlite3.IntegrityError)
async def integrity(request,exc): return JSONResponse({'detail':'Duplicate entry or item is in use'},409)
@app.exception_handler(HTTPException)
async def browser_auth_error(request,exc):
    if request.scope['path'].startswith('/auth/oidc/') and 'text/html' in request.headers.get('accept',''):
        detail=escape(str(exc.detail))
        return HTMLResponse('<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Ошибка SSO · Mihomo Manager</title><link rel="stylesheet" href="/static/style.css?v=1.0.2"></head><body class="auth-guest"><div class="login-shell"><section class="login-card"><div class="login-brand"><span class="logo">M</span><strong>Mihomo Manager</strong></div><h1>Не удалось войти</h1><p class="login-error">'+detail+'</p><p class="login-intro">Вернитесь на страницу входа и повторите авторизацию. При необходимости используйте локального администратора.</p><a class="login-sso" href="/">Вернуться к входу</a></section></div></body></html>',status_code=exc.status_code)
    return await http_exception_handler(request,exc)
@app.get('/')
def index(): return FileResponse(Path(__file__).parent/'static/index.html')
@app.get('/livez')
async def live():
    return {'status':'ok'}

@app.get('/healthz')
@app.get('/readyz')
def health():
    try:
        with db(timeout=1) as c: c.execute('SELECT count(*) FROM sqlite_master').fetchone()
    except (sqlite3.Error, OSError):
        return JSONResponse({'status':'not ready'},503)
    return {'status':'ok'}

@app.exception_handler(sqlite3.OperationalError)
async def sqlite_error(request, exc):
    if db_busy(exc):
        return JSONResponse({'detail':'Database busy; retry later'},503,headers={'Retry-After':'2'})
    raise exc
@app.post('/api/login')
def login(x:Login,request:Request):
    if not auth.login_origin_allowed(request):fail('Invalid login origin',403)
    if len(x.username)>200 or len(x.password)>4096: fail('Invalid credentials',401)
    return auth.local_login(x,request)
@app.get('/api/session')
def session(request:Request,csrf=Depends(admin)):
    s=request.state.auth_session
    return {'csrf':csrf,'username':s['username'],'name':s['name'],'picture':auth.profile_picture(s.get('picture','')),'provider':'oidc' if s['user_id'].startswith('oidc:') else 'local'}
@app.post('/api/logout')
def logout(request:Request,_=Depends(admin)):
    with db(True) as c:
        c.execute('DELETE FROM auth_sessions WHERE id=?',(request.state.auth_session['id'],)); audit(c,'logout', 'session revoked')
        cfg=auth.settings(c)
    url=auth.logout_url(cfg) if request.state.auth_session['user_id'].startswith('oidc:') else None
    r=JSONResponse({'ok':True,'logout_url':url}); r.delete_cookie('mm_session',path='/',secure=SECURE,httponly=True,samesite='lax'); return r
@app.get('/api/state')
def state(_=Depends(admin)):
    with db() as c:
        a=current(c); s=snapshot(c)
        ds=rows(c,'SELECT id,name,group_id,api_url,proxy_target,rule_format,byedpi_target,cloudflare_target FROM devices ORDER BY name')
        for d in ds:
            d['status']=STATUS.get(d['id'],{'state':'unknown' if d['api_url'] else 'disabled'})
            opts=one(c,'SELECT * FROM monitor_devices WHERE id=?',(d['id'],)) or {}
            if not opts.get('enabled',1): d['status']={'state':'disabled'}
            d['dashboard_url']=opts.get('dashboard') or (d['api_url'].rstrip('/')+'/ui/' if d['api_url'] and valid_url(d['api_url']) else '')
        return {'fingerprint':fingerprint(s),'policies':s['policies'],'rules':s['rules'],'sources':source_list(c),'groups':s['groups'],'devices':ds,'active':a['id'] if a else None,'compiler_available':bool(compiler.executable()),'dirty':not a or read_snapshot(a)!=s,'revisions':rows(c,'SELECT id,ts,note FROM revisions ORDER BY id DESC LIMIT 100'),'audit':rows(c,'SELECT * FROM audit ORDER BY id DESC LIMIT 100')}
@app.post('/api/groups')
def group_create(x:Group,_=Depends(admin)):
    with db(True) as c:
        id=secrets.token_hex(8); c.execute('INSERT INTO groups VALUES(?,?)',(id,x.name.strip())); audit(c,'group.create',x.name); return {'id':id}
@app.delete('/api/groups/{id}')
def group_delete(id:str,_=Depends(admin)):
    with db(True) as c:
        if any(a['scope']=='group' and a['scope_id']==id for src in rows(c,'SELECT assignments FROM sources') for a in json.loads(src['assignments'])): fail('Remove source assignments first',409)
        if one(c,"SELECT id FROM sources WHERE scope='group' AND scope_id=?",(id,)): fail('Remove scoped sources first',409)
        if one(c,"SELECT id FROM rules WHERE scope='group' AND scope_id=?",(id,)): fail('Remove scoped rules first',409)
        c.execute('DELETE FROM groups WHERE id=?',(id,)); audit(c,'group.delete',id); return {'ok':True}
@app.post('/api/devices')
def device_create(x:NewDevice,_=Depends(admin)):
    with db(True) as c:
        if release81.active(c): fail("Finish active canary first",409)
        devcheck(c,x); id=secrets.token_hex(12); c.execute('INSERT INTO devices(id,name,group_id,api_url,api_secret,proxy_target,rule_format,byedpi_target,cloudflare_target) VALUES(?,?,?,?,?,?,?,?,?)',(id,x.name.strip(),x.group_id or None,x.api_url.rstrip('/'),enc(x.api_secret),x.proxy_target.strip(),x.rule_format,(x.byedpi_target or TARGETS['BYEDPI']).strip(),(x.cloudflare_target or TARGETS['CLOUDFLARE']).strip())); audit(c,'device.create',x.name); return {'id':id}
@app.put('/api/devices/{id}')
def device_edit(id:str,x:Device,_=Depends(admin)):
    with db(True) as c:
        if release81.active(c): fail("Finish active canary first",409)
        old=one(c,'SELECT * FROM devices WHERE id=?',(id,));
        if not old: fail('Device not found',404)
        devcheck(c,x); c.execute('UPDATE devices SET name=?,group_id=?,api_url=?,api_secret=?,proxy_target=?,rule_format=?,byedpi_target=?,cloudflare_target=? WHERE id=?',(x.name.strip(),x.group_id or None,x.api_url.rstrip('/'),enc(x.api_secret) if x.api_secret is not None else old['api_secret'],x.proxy_target.strip(),x.rule_format,x.byedpi_target.strip() if x.byedpi_target is not None else old['byedpi_target'],x.cloudflare_target.strip() if x.cloudflare_target is not None else old['cloudflare_target'],id)); audit(c,'device.edit',id); STATUS.pop(id,None); monitor.LIVE.pop(id,None); return {'ok':True}
@app.delete('/api/devices/{id}')
def device_delete(id:str,_=Depends(admin)):
    with db(True) as c:
        if release81.active(c): fail("Finish active canary first",409)
        if any(a['scope']=='device' and a['scope_id']==id for src in rows(c,'SELECT assignments FROM sources') for a in json.loads(src['assignments'])): fail('Remove source assignments first',409)
        if one(c,"SELECT id FROM sources WHERE scope='device' AND scope_id=?",(id,)): fail('Remove scoped sources first',409)
        if one(c,"SELECT id FROM rules WHERE scope='device' AND scope_id=?",(id,)): fail('Remove scoped rules first',409)
        for p in rows(c,'SELECT id,targets FROM routing_policies'):
            targets=json.loads(p['targets'])
            if id in targets:
                del targets[id]; c.execute('UPDATE routing_policies SET targets=? WHERE id=?',(json.dumps(targets,sort_keys=True),p['id']))
        c.execute('DELETE FROM devices WHERE id=?',(id,)); audit(c,'device.delete',id); STATUS.pop(id,None); monitor.LIVE.pop(id,None); return {'ok':True}
@app.post('/api/rules')
def rule_create(x:Rule,_=Depends(admin)):
    with db(True) as c:
        v=normalize(c,x); id=c.execute('INSERT INTO rules(kind,domain,policy,scope,scope_id,note) VALUES(?,?,?,?,?,?)',v).lastrowid; audit(c,'rule.create',v[1]); return {'id':id}
@app.put('/api/rules/{id}')
def rule_edit(id:int,x:Rule,_=Depends(admin)):
    with db(True) as c:
        v=normalize(c,x)
        if not c.execute('UPDATE rules SET kind=?,domain=?,policy=?,scope=?,scope_id=?,note=? WHERE id=?',(*v,id)).rowcount: fail('Rule not found',404)
        audit(c,'rule.edit',v[1]); return {'ok':True}
@app.delete('/api/rules/{id}')
def rule_delete(id:int,_=Depends(admin)):
    with db(True) as c:
        c.execute('DELETE FROM rules WHERE id=?',(id,)); audit(c,'rule.delete',id); return {'ok':True}
@app.post('/api/import')
def bulk(x:Bulk,_=Depends(admin)):
    count=0
    with db(True) as c:
        for line in x.domains:
            if not line.strip() or line.lstrip().startswith('#'): continue
            v=normalize(c,Rule(kind=x.kind,domain=line,policy=x.policy,scope=x.scope,scope_id=x.scope_id))
            count+=c.execute('INSERT INTO rules(kind,domain,policy,scope,scope_id,note) VALUES(?,?,?,?,?,?) ON CONFLICT(kind,domain,scope,scope_id) DO NOTHING',v).rowcount
        audit(c,'rule.import',f'{count} new rules'); return {'added':count}
@app.post('/api/import-mrs')
def import_mrs(x:MRSImport,_=Depends(admin)):
    try: data=base64.b64decode(x.content,validate=True)
    except (ValueError,TypeError): fail('Invalid base64 file')
    try: items=compiler.decode_mrs(data)
    except compiler.CompileError as e: fail(str(e))
    count=0
    with db(True) as c:
        for kind,domain in items:
            v=normalize(c,Rule(kind=kind,domain=domain,policy=x.policy,scope=x.scope,scope_id=x.scope_id))
            count+=c.execute('INSERT INTO rules(kind,domain,policy,scope,scope_id,note) VALUES(?,?,?,?,?,?) ON CONFLICT(kind,domain,scope,scope_id) DO NOTHING',v).rowcount
        audit(c,'rule.import-mrs',f'{count} new rules'); return {'added':count}
@app.post('/api/publish')
def deploy(x:Publish,_=Depends(admin)):
    with db(True) as c:
        s=snapshot(c)
        if x.fingerprint is not None and x.fingerprint!=fingerprint(s): fail('Draft changed after preview; reopen publication',409)
        return publish(c,s,x.note or 'Publish')
@app.post('/api/rollback/{id}')
def rollback(id:int,_=Depends(admin)):
    with db(True) as c:
        r=one(c,'SELECT * FROM revisions WHERE id=?',(id,))
        if not r: fail('Revision not found',404)
        s=read_snapshot(r); draft=snapshot(c)
        if [{k:v for k,v in d.items() if k!='rule_format'} for d in s['devices']]!=[{k:v for k,v in d.items() if k!='rule_format'} for d in draft['devices']] or s['groups']!=draft['groups']: fail('Topology changed; rollback requires identical device/group configuration',409)
        if s==draft: return publish(c,draft,f'Rollback to v{id}')
        for d in s['devices']: c.execute('UPDATE devices SET rule_format=? WHERE id=?',(d['rule_format'],d['id']))
        c.execute('DELETE FROM routing_policies')
        for p in s['policies']:
            c.execute('INSERT INTO routing_policies VALUES(?,?,?,?,?,?)',(p['id'],p['name'],p['target'],p['priority'],p['color'],json.dumps(p['targets'],sort_keys=True)))
        c.execute('DELETE FROM sources')
        for src in s['sources']:
            keys=list(src); c.execute('INSERT INTO sources('+','.join(keys)+') VALUES('+','.join('?' for _ in keys)+')',tuple(src.values()))
        c.execute('DELETE FROM rules')
        for v in s['rules']: c.execute('INSERT INTO rules(id,kind,domain,policy,scope,scope_id,note) VALUES(?,?,?,?,?,?,?)',tuple(v[k] for k in ('id','kind','domain','policy','scope','scope_id','note')))
        return publish(c,snapshot(c),f'Rollback to v{id}')
@app.get('/providers/{id}/{policy}.{ext}')
def provider(id:str,policy:str,ext:str,request:Request):
    p=policy.upper(); p={"BYDPI":"BYEDPI","IP-BYDPI":"IP-BYEDPI"}.get(p,p); fmt={'yaml':'yaml','txt':'text','mrs':'mrs'}.get(ext)
    if not re.fullmatch(r'(?:IP-)?[A-Z][A-Z0-9_]{0,31}',p) or not fmt: fail('Not found',404)
    # Read the digest before the BLOB: conditional requests avoid reading large MRS files.
    with db() as c:
        if not hmac.compare_digest(request.headers.get('authorization','').encode(),('Bearer '+token(id,c)).encode()): fail('Unauthorized',401)
        if not one(c,'SELECT id FROM devices WHERE id=?',(id,)): fail('Device not found',404)
        revision=release81.device_revision_id(c,id)
        if revision is None: fail('Publish rules first',404)
        args=(revision,id,p,fmt)
        artifact=one(c,'SELECT sha256 FROM artifacts WHERE revision_id=? AND device_id=? AND policy=? AND format=?',args)
        content=None
        if artifact: digest=artifact['sha256']
        else:
            a=one(c,'SELECT * FROM revisions WHERE id=?',(revision,))
            sets=read_snapshot(a)['sets'].get(id,{}) if a else {}
            if fmt!='yaml' or p not in sets: fail('Format unavailable for active revision. Publish compatible rules first.',404)
            content=compiler.yaml_bytes(sets[p]); digest=hashlib.sha256(content).hexdigest()
        etag='"'+digest+'"'
        validators=[v.strip() for v in request.headers.get('if-none-match','').split(',')]
        matches=any(v==etag or v=='W/'+etag for v in validators)
        unchanged=matches or '*' in validators
        if not unchanged and content is None:
            content=one(c,'SELECT content FROM artifacts WHERE revision_id=? AND device_id=? AND policy=? AND format=?',args)['content']
    # A matching ETag is evidence of a client-reported cached representation, not application.
    # Wildcard-only requests cannot establish which representation is cached.
    if not unchanged or matches:
        # Receipt is observational: do not stall provider delivery behind publication.
        try:
            with db(True, timeout=0.1) as c:
                if one(c,'SELECT id FROM devices WHERE id=?',(id,)) and release81.device_revision_id(c,id)==revision:
                    monitor.receipt(c,id,p,fmt,revision,digest)
        except sqlite3.OperationalError as exc:
            if not db_busy(exc): raise
    headers={'Cache-Control':'private, no-cache','ETag':etag,'Vary':'Authorization','X-Rule-Revision':str(revision),'X-Content-SHA256':digest}
    if unchanged: return Response(status_code=304,headers=headers)
    return Response(content,media_type={'yaml':'application/yaml','text':'text/plain','mrs':'application/octet-stream'}[fmt],headers=headers)

@app.get('/api/devices/{id}/artifacts')
def artifacts(id:str,_=Depends(admin)):
    with db() as c:
        if not one(c,'SELECT id FROM devices WHERE id=?',(id,)): fail('Device not found',404)
        a=release81.device_revision(c,id)
        if not a or id not in read_snapshot(a)['sets']: return {'revision':None,'files':[]}
        files=rows(c,'SELECT policy,format,length(content) AS bytes,rule_count,sha256,placeholder FROM artifacts WHERE revision_id=? AND device_id=? ORDER BY policy,format',(a['id'],id))
        if not files:
            for p,items in read_snapshot(a)['sets'][id].items():
                content=compiler.yaml_bytes(items); files.append(dict(policy=p,format='yaml',bytes=len(content),rule_count=len(items),sha256=hashlib.sha256(content).hexdigest(),placeholder=0))
        return {'revision':a['id'],'files':files}

@app.get('/api/devices/{id}/config')
def config(id:str,_=Depends(admin)):
    with db() as c: d=one(c,'SELECT * FROM devices WHERE id=?',(id,)); a=release81.device_revision(c,id); s=read_snapshot(a) if a else {'policies':policy_catalog(c)}
    if not d: fail('Device not found',404)
    providers={}; rules=[]
    fmt=d['rule_format']; ext=compiler.FORMATS[fmt]
    for p in snapshot_ids(s):
        if p not in BASE_POLICIES and (not a or p not in read_snapshot(a)['sets'].get(id,{})): continue
        n='central-'+provider_slug(p); providers[n]={'type':'http','behavior':'classical' if fmt=='yaml' else 'domain','format':fmt,'url':f'{PUBLIC_URL}/providers/{id}/{provider_slug(p)}.{ext}','path':f'./rules/{n}.{ext}','interval':60,'proxy':'DIRECT','header':{'Authorization':['Bearer '+token(id)]}}; rules.append('RULE-SET,'+n+','+snapshot_target(p,d,s))
    for p in snapshot_ids(s):
        k='IP-'+p
        if not a or k not in read_snapshot(a)['sets'].get(id,{}):
            if fmt!='mrs' or p not in BASE_POLICIES: continue
        if fmt!='mrs' and (not a or not read_snapshot(a)['sets'].get(id,{}).get(k)): continue
        n='central-ip-'+provider_slug(p); providers[n]={'type':'http','behavior':'ipcidr','format':fmt,'url':f'{PUBLIC_URL}/providers/{id}/{provider_slug(k)}.{ext}','path':f'./rules/{n}.{ext}','interval':60,'proxy':'DIRECT','header':{'Authorization':['Bearer '+token(id)]}}
        rules.append('RULE-SET,'+n+','+snapshot_target(p,d,s)+',no-resolve')
    return {'yaml':yaml.safe_dump({'rule-providers':providers,'rules':rules},sort_keys=False,allow_unicode=True)}
@app.post('/api/devices/{id}/refresh')
async def refresh(id:str,_=Depends(admin)):
    d,a=await asyncio.to_thread(db_work,False,lambda c:(one(c,'SELECT * FROM devices WHERE id=?',(id,)),release81.device_revision(c,id)))
    if not d: fail('Device not found',404)
    if not d['api_url']: fail('API not configured')
    if not a or id not in json.loads(a['snapshot'])['sets']: fail('Publish first')
    results={}
    active_sets=read_snapshot(a)['sets'][id]
    for p in (k for k in active_sets if not k.startswith('IP-') or d['rule_format']=='mrs' or active_sets[k]):
        try: await call(d,'PUT','/providers/rules/central-'+provider_slug(p)); results[p]='ok'
        except Exception as e: results[p]=api_error(e)
    cfg=await asyncio.to_thread(db_work,False,monitor.settings)
    await monitor.poll(d,cfg)
    await asyncio.to_thread(db_work,True,lambda c:audit(c,'device.refresh',f'{id}: {results}'))
    return {'results':results,'revision_requested':a['id']}
@app.get('/api/devices/{id}/lookup')
def lookup(id:str,domain:str,_=Depends(admin)):
    try: ip=ipaddress.ip_address(domain)
    except ValueError: ip=None
    d=domain if ip else domain_normal('DOMAIN',domain)
    with db() as c:
        a=release81.device_revision(c,id); s=read_snapshot(a) if a else {'sets':{}}; sets=s['sets'].get(id)
    if sets is None: fail('No published rules for device',404)
    if ip:
        for p in snapshot_ids(s):
            for item in sets.get('IP-'+p,[]):
                if ip in ipaddress.ip_network(item): return {'policy':p,'rule':item,'revision':a['id']}
        return {'policy':None,'rule':None,'revision':a['id']}
    for p in snapshot_ids(s):
        for item in sets.get(p,[]):
            k,v=item.split(',',1)
            if (k=='DOMAIN' and d==v) or (k=='DOMAIN-SUFFIX' and (d==v or d.endswith('.'+v))) or (k=='DOMAIN-KEYWORD' and v in d): return {'policy':p,'rule':item,'revision':a['id']}
    return {'policy':None,'rule':None,'revision':a['id']}
@app.get('/api/backup')
def backup(compressed:bool=False,_=Depends(admin)):
    from .backup_io import snapshot,download
    return download(snapshot(DATA),'mihomo-manager.db',compressed,temporary=True)


class Source(BaseModel):
    name:str=Field(min_length=1,max_length=100)
    url:str=Field(default='',max_length=2000)
    catalog:str=''
    behavior:str='domain'
    format:str='mrs'
    policy:str='PROXY'
    scope:str='global'
    scope_id:str=''
    interval:int=Field(default=86400,ge=0,le=2592000)

def source_list(c):
    return [{**{k:v for k,v in x.items() if k!='content'},'count':len(json.loads(x['content']))} for x in rows(c,'SELECT * FROM sources ORDER BY name')]

def source_values(c,x):
    if x.behavior not in ('domain','ipcidr') or x.format not in compiler.FORMATS or x.policy not in policy_ids(c) or x.scope not in ('global','group','device'): fail('Invalid source parameters')
    if x.interval and x.interval<300: fail('Minimum interval 300 seconds, or 0 for manual')
    if x.scope!='global' and not one(c,'SELECT id FROM '+('groups' if x.scope=='group' else 'devices')+' WHERE id=?',(x.scope_id,)): fail('Scope not found')
    url=x.url
    if x.catalog:
        if not re.fullmatch(r'[a-zA-Z0-9_@.-]{1,120}',x.catalog) or x.catalog in ('.','..'): fail('Invalid catalog name')
        url=sources.BASE+('geosite' if x.behavior=='domain' else 'geoip')+'/'+x.catalog+'.'+compiler.FORMATS[x.format]
    try:
        if not network.source_allowed(url): raise ValueError()
    except ValueError: fail('Source URL must use HTTPS and an approved SOURCE_ALLOWED_HOSTS hostname')
    return (x.name,url,x.behavior,x.format,x.policy,x.scope,'' if x.scope=='global' else x.scope_id,x.interval)

@app.post('/api/sources')
def add_source(x:Source,_=Depends(admin)):
    with db(True) as c:
        id=secrets.token_hex(12); c.execute('INSERT INTO sources(id,name,url,behavior,format,policy,scope,scope_id,interval) VALUES(?,?,?,?,?,?,?,?,?)',(id,*source_values(c,x))); audit(c,'source.create',x.name)
    return {'id':id}

class SourceAssignment(BaseModel):
    exclusions:list[str]|None=Field(default=None,max_length=10000)
    policy:str
    scope:str
    scope_id:str=''

@app.put('/api/sources/{id}')
def edit_source(id:str,x:SourceAssignment,_=Depends(admin)):
    with db(True) as c:
        old=one(c,'SELECT * FROM sources WHERE id=?',(id,))
        if not old: fail('Source not found',404)
        if x.policy not in policy_ids(c) or x.scope not in ('global','group','device'): fail('Invalid policy or scope')
        if x.scope!='global' and not one(c,'SELECT id FROM '+('groups' if x.scope=='group' else 'devices')+' WHERE id=?',(x.scope_id,)): fail('Scope not found')
        scope_id='' if x.scope=='global' else x.scope_id
        if any(a['scope']==x.scope and a['scope_id']==scope_id for a in json.loads(old['assignments'])): fail('Remove conflicting assignment first',409)
        c.execute('UPDATE sources SET policy=?,scope=?,scope_id=? WHERE id=?',(x.policy,x.scope,scope_id,id))
        if x.exclusions is not None:
            vals=sorted(set(v.strip().lower() for v in x.exclusions if v.strip()))
            if not set(vals)<=(set(json.loads(old['content']))|set(json.loads(old['exclusions']))): fail('Exclusions must exactly match downloaded entries')
            c.execute('UPDATE sources SET exclusions=? WHERE id=?',(json.dumps(vals,ensure_ascii=False),id))
        audit(c,'source.edit',f"{id}: {old['policy']} / {old['scope']}:{old['scope_id']} -> {x.policy} / {x.scope}:{scope_id}")
    return {'ok':True}

class AssignmentItem(BaseModel):
    policy:str
    scope:str
    scope_id:str=''

class AssignmentBatch(BaseModel):
    assignments:list[AssignmentItem]=Field(max_length=10000)

@app.put('/api/sources/{id}/assignments')
def set_assignments(id:str,x:AssignmentBatch,_=Depends(admin)):
    with db(True) as c:
        src=one(c,'SELECT * FROM sources WHERE id=?',(id,))
        if not src: fail('Source not found',404)
        seen={(src['scope'],src['scope_id'])}; out=[]
        for a in x.assignments:
            if a.policy not in (*policy_ids(c),'NONE') or a.scope not in ('global','group','device'): fail('Invalid assignment')
            sid='' if a.scope=='global' else a.scope_id
            if a.scope!='global' and not one(c,'SELECT id FROM '+('groups' if a.scope=='group' else 'devices')+' WHERE id=?',(sid,)): fail('Scope not found')
            if (a.scope,sid) in seen: fail('Duplicate scope or base assignment')
            seen.add((a.scope,sid)); out.append({'scope':a.scope,'scope_id':sid,'policy':a.policy})
        out.sort(key=lambda a:(a['scope'],a['scope_id']))
        encoded=json.dumps(out,ensure_ascii=False)
        if encoded!=src['assignments']:
            c.execute('UPDATE sources SET assignments=? WHERE id=?',(encoded,id)); audit(c,'source.assignments',id)
        return {'ok':True}

@app.delete('/api/sources/{id}')
def delete_source(id:str,_=Depends(admin)):
    with db(True) as c: c.execute('DELETE FROM sources WHERE id=?',(id,)); audit(c,'source.delete',id)
    return {'ok':True}

SOURCE_LOCKS=[threading.Lock() for _ in range(32)]

def sync_source(id):
    with SOURCE_LOCKS[hash(id)%len(SOURCE_LOCKS)]:
        return _sync_source(id)

def _sync_source(id):
    with db(True) as c:
        src=one(c,'SELECT * FROM sources WHERE id=?',(id,))
        if not src: return False
        c.execute('UPDATE sources SET attempted=? WHERE id=?',(time.time(),id))
    try:
        items=sources.fetch(src['url'],src['behavior'],src['format'])
        with db() as c: release81.guard(c,json.loads(src['content']),items)
        content=json.dumps(items,ensure_ascii=False); digest=hashlib.sha256(content.encode()).hexdigest()
    except Exception as e:
        with db(True) as c:
            error=type(e).__name__+': '+str(e)[:200] if isinstance(e,ValueError) else type(e).__name__
            prev=one(c,'SELECT error FROM sources WHERE id=?',(id,))
            c.execute('UPDATE sources SET error=? WHERE id=?',(error,id))
            if prev and not prev['error']: monitor.event(c,'source:'+id,'source','error',src['name']+': '+type(e).__name__)
        return False
    with db(True) as c:
        prev=one(c,'SELECT error FROM sources WHERE id=?',(id,))
        if prev and prev['error']: monitor.event(c,'source:'+id,'source','recovery',src['name'])
        c.execute("UPDATE sources SET content=?,sha256=?,synced=?,error='' WHERE id=?",(content,digest,now(),id)); audit(c,'source.sync',f'{id}: {len(items)} rules')
    return True

def sync_due():
    with db() as c: ids=[x['id'] for x in rows(c,'SELECT id FROM sources WHERE interval>0 AND attempted+interval<=?',(time.time(),))]
    if ids:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=3) as pool:
            for _ in pool.map(sync_source,ids): pass

@app.post('/api/sources/{id}/sync')
def source_sync(id:str,_=Depends(admin)):
    if not sync_source(id): fail('Source update failed; last working copy retained',502)
    return {'ok':True}

class FormatBatch(BaseModel):
    ids:list[str]=Field(min_length=1,max_length=1000)
    rule_format:str

@app.post('/api/devices/formats')
def formats_batch(x:FormatBatch,_=Depends(admin)):
    if x.rule_format not in compiler.FORMATS: fail('Invalid format')
    with db(True) as c:
        if release81.active(c): fail("Finish active canary first",409)
        ids=set(x.ids)
        if not ids <= {d['id'] for d in rows(c,'SELECT id FROM devices')}: fail('Device not found',404)
        c.executemany('UPDATE devices SET rule_format=? WHERE id=?',[(x.rule_format,i) for i in ids])
        if x.rule_format!='yaml':
            s=snapshot(c)
            for i in ids:
                for p in snapshot_ids(s):
                    try: compiler.domain_rules(s['sets'][i][p])
                    except compiler.CompileError as e: fail(str(e),409)
        audit(c,'devices.format',f'{len(ids)} devices: {x.rule_format}')
    return {'updated':len(ids)}

@app.post('/api/devices/{id}/rotate-token')
def rotate_token(id:str,_=Depends(admin)):
    with db(True) as c:
        if not one(c,'SELECT id FROM devices WHERE id=?',(id,)): fail('Device not found',404)
        c.execute('UPDATE devices SET token_nonce=? WHERE id=?',(secrets.token_hex(32),id))
        audit(c,'device.token.rotate',id)
    return {'ok':True}

@app.get('/api/sources/{id}/entries')
def source_entries(id:str,q:str='',offset:int=0,limit:int=100,_=Depends(admin)):
    with db() as c: src=one(c,'SELECT * FROM sources WHERE id=?',(id,))
    if not src: fail('Source not found',404)
    return entry_page(json.loads(src['content']),q,offset,limit)

def entry_page(items,q,offset,limit):
    if offset<0 or not 1<=limit<=500 or len(q)>253: fail('Invalid pagination')
    found=[x for x in items if q.lower() in x.lower()]
    return {'items':found[offset:offset+limit],'total':len(found),'offset':offset,'limit':limit}

@app.get('/api/devices/{id}/entries')
def provider_entries(id:str,policy:str='PROXY',q:str='',offset:int=0,limit:int=100,_=Depends(admin)):
    with db() as c:
        a=current(c); sets=read_snapshot(a)['sets'].get(id) if a else None
    if sets is None: fail('No published rules for device',404)
    if policy not in sets: fail('Invalid policy')
    return entry_page(sets.get(policy,[]),q,offset,limit)

CATALOG_LOCKS={k:threading.Lock() for k in ('domain','ipcidr')}

def catalog_result(q,behavior,fmt,offset,limit,refresh=False):
    if behavior not in CATALOG_LOCKS or fmt not in compiler.FORMATS: fail('Invalid catalog parameters')
    if offset<0 or not 1<=limit<=500 or len(q)>253: fail('Invalid pagination')
    with CATALOG_LOCKS[behavior]:
        with db() as c: cached=one(c,'SELECT * FROM catalog_cache WHERE behavior=?',(behavior,))
        ts=time.time()
        if not cached or ((refresh or ts-cached['updated']>3600) and ts-cached['attempted']>(5 if refresh else 300)):
            try:
                items=catalog_service.fetch(behavior)
                cached=dict(items=json.dumps(items),updated=time.time(),attempted=time.time(),error='')
            except Exception as exc:
                cached=dict(items=cached['items'] if cached else '[]',updated=cached['updated'] if cached else 0,attempted=time.time(),error=catalog_service.diagnostic(exc))
            with db(True) as c:
                c.execute('INSERT OR REPLACE INTO catalog_cache VALUES(?,?,?,?,?)',(behavior,cached['items'],cached['updated'],cached['attempted'],cached['error']))
    suffix='.'+compiler.FORMATS[fmt]
    fallback=not cached['updated']
    names=sorted(catalog_service.FALLBACK[behavior]) if fallback else sorted({x[:-len(suffix)] for x in json.loads(cached['items']) if x.endswith(suffix)})
    # Bundled suggestions are not verified against the live repository.
    return {**entry_page(names,q,offset,limit),'stale':fallback or bool(cached['error']) or time.time()-cached['updated']>3600,'truncated':False,'fallback':fallback,'error':cached['error'],'updated':datetime.fromtimestamp(cached['updated'],timezone.utc).isoformat() if cached['updated'] else None}

@app.get('/api/catalog')
def catalog(q:str='',behavior:str='domain',fmt:str='mrs',offset:int=0,limit:int=100,_=Depends(admin)):
    return catalog_result(q,behavior,fmt,offset,limit)

@app.post('/api/catalog/refresh')
def catalog_refresh(q:str='',behavior:str='domain',fmt:str='mrs',offset:int=0,limit:int=100,_=Depends(admin)):
    return catalog_result(q,behavior,fmt,offset,limit,True)

def fingerprint(s): return hashlib.sha256(json.dumps(s,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()

@app.get('/api/diff')
def revision_diff(base:int|None=None,target:int|None=None,_=Depends(admin)):
    with db() as c:
        a=one(c,'SELECT * FROM revisions WHERE id=?',(base,)) if base is not None else current(c)
        b=one(c,'SELECT * FROM revisions WHERE id=?',(target,)) if target is not None else None
        if (base is not None and not a) or (target is not None and not b): fail('Revision not found',404)
        before=read_snapshot(a) if a else {'sets':{},'rules':[],'sources':[],'devices':[],'groups':[],'policies':[]}
        after=read_snapshot(b) if b else snapshot(c)
    changes={}
    for kind in ('rules','sources','devices','groups','policies'):
        old={x['id']:x for x in before[kind]}; new={x['id']:x for x in after[kind]}
        def brief(x): return {**{k:v for k,v in x.items() if k not in ('content','exclusions')},**({'exclusion_count':len(json.loads(x['exclusions'])),'exclusion_examples':json.loads(x['exclusions'])[:20]} if 'exclusions' in x else {})}
        added=sorted(new.keys()-old.keys()); removed=sorted(old.keys()-new.keys()); changed=sorted(k for k in old.keys()&new.keys() if old[k]!=new[k])
        changes[kind]={'added':len(added),'removed':len(removed),'changed':len(changed),'details':([{'action':'+','after':brief(new[k])} for k in added[:100]]+[{'action':'-','before':brief(old[k])} for k in removed[:100]]+[{'action':'~','before':brief(old[k]),'after':brief(new[k])} for k in changed[:100]])}
    devices=[]
    names={x['id']:x['name'] for x in before['devices']+after['devices']}
    for id in sorted(before['sets'].keys()|after['sets'].keys()):
        old=before['sets'].get(id,{}); new=after['sets'].get(id,{})
        delta=[]
        for p in sorted(old.keys()|new.keys()):
            o=set(old.get(p,[])); n=set(new.get(p,[])); plus=n-o; minus=o-n
            if plus or minus or (p in old)!=(p in new): delta.append({'policy':p,'added':len(plus),'removed':len(minus),'examples_added':sorted(plus)[:20],'examples_removed':sorted(minus)[:20]})
        if delta or next((d for d in before['devices'] if d['id']==id),None)!=next((d for d in after['devices'] if d['id']==id),None): devices.append({'id':id,'name':names.get(id,id),'changes':delta})
    return {'base':a['id'] if a else None,'target':b['id'] if b else None,'changed':before!=after,'fingerprint':fingerprint(after),'changes':changes,'devices':devices}

@app.get('/api/conflicts')
def conflicts(_=Depends(admin)):
    with db() as c: s=snapshot(c)
    results=[]
    for d in s['devices']:
        sets=s['sets'][d['id']]; matches=[]; count=0
        domains={p:{tuple(x.split(',',1)) for x in sets[p]} for p in snapshot_ids(s)}
        for i,p in enumerate(snapshot_ids(s)):
            for other in snapshot_ids(s)[i+1:]:
                # Exact duplicates and domain/suffix overlaps; keywords are not exhaustively expanded.
                for a,bb in ((p,other),(other,p)):
                    suffix={v for k,v in domains[bb] if k=='DOMAIN-SUFFIX'}
                    for k,v in domains[a]:
                        if k=='DOMAIN-KEYWORD': continue
                        candidates=[v]+[v[j+1:] for j,ch in enumerate(v) if ch=='.']
                        for candidate in candidates:
                            if candidate in suffix:
                                if a==other and k=='DOMAIN-SUFFIX' and candidate==v: continue
                                count+=1
                                if len(matches)<100: matches.append({'rule':k+','+v,'other':'DOMAIN-SUFFIX,'+candidate,'policies':[a,bb],'winner':p})
                        if a==p and (k,v) in domains[bb] and k!='DOMAIN-SUFFIX':
                            count+=1
                            if len(matches)<100: matches.append({'rule':k+','+v,'other':k+','+v,'policies':[p,other],'winner':p})
                # Sorted IP intervals; report at least one overlap per lower-priority network.
                for version in (4,6):
                    nets=lambda policy: sorted((int(n.network_address),int(n.broadcast_address),str(n)) for n in map(ipaddress.ip_network,sets.get('IP-'+policy,[])) if n.version==version)
                    high=nets(p); low=nets(other); import bisect
                    starts=[n[0] for n in high]; prefix=[]
                    for n in high: prefix.append(n if not prefix or n[1]>prefix[-1][1] else prefix[-1])
                    for start,end,label in low:
                        j=bisect.bisect_right(starts,end)-1
                        best=prefix[j] if j>=0 else None
                        if best is not None and best[1]>=start and best[0]<=end:
                            count+=1
                            if len(matches)<100: matches.append({'rule':best[2],'other':label,'policies':[p,other],'winner':p})
        if count: results.append({'id':d['id'],'name':d['name'],'count':count,'examples':matches})
    return {'devices':results,'limitations':'Keyword overlaps and local rules are not fully analyzed; IP examples are bounded.'}

@app.get('/api/dirty')
def dirty(_=Depends(admin)):
    with db() as c:
        a=current(c); return {'active':a['id'] if a else None,'dirty':not a or read_snapshot(a)!=snapshot(c)}

from . import monitor

from . import proxy

from . import fqdn
from . import release8

from . import release81

from . import restore

from . import release83

from . import auth
from .security import BodyLimit, envelope_error
from starlette.datastructures import MutableHeaders
from starlette.requests import ClientDisconnect


class SecurityMiddleware:
    """Pure ASGI middleware: a disconnected client need not receive a response."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        disconnected = False

        async def receive_checked():
            nonlocal disconnected
            message = await receive()
            if message['type'] == 'http.disconnect':
                disconnected = True
            return message

        request = Request(scope, receive=receive_checked)
        request.state.auth_session = None
        path = scope['path']

        async def send_secured(message):
            if message['type'] == 'http.response.start':
                headers = MutableHeaders(scope=message)
                headers['X-Content-Type-Options'] = 'nosniff'
                headers['X-Frame-Options'] = 'DENY'
                headers['Referrer-Policy'] = 'no-referrer'
                headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
                if SECURE:
                    headers['Strict-Transport-Security'] = 'max-age=31536000'
                if not path.startswith('/static/') and not (path.startswith('/providers/') and message['status'] in (200, 304)):
                    headers['Cache-Control'] = 'no-store'
            await send(message)

        rejected = envelope_error(scope)
        if rejected:
            return await rejected(scope, receive_checked, send_secured)
        # Deny by default for all administrative routes, including future endpoints.
        if path.startswith('/api/') and path not in ('/api/login', '/api/auth/public'):
            try:
                request.state.auth_session = await asyncio.to_thread(auth.resolve, request)
            except sqlite3.OperationalError as exc:
                if not db_busy(exc): raise
                return await JSONResponse({'detail':'Database busy; retry later'},503,headers={'Retry-After':'2'})(scope, receive_checked, send_secured)
            if not request.state.auth_session:
                return await JSONResponse({'detail': 'Authentication required'}, 401)(scope, receive_checked, send_secured)
            if request.method not in ('GET', 'HEAD') and not auth.csrf_matches(request, request.state.auth_session):
                return await JSONResponse({'detail': 'Invalid CSRF token'}, 403)(scope, receive_checked, send_secured)
        session = request.state.auth_session
        ctx = auth.actor.set((session['username'] + ' @ ' + auth.client_ip(request)) if session else None)
        try:
            await self.app(scope, receive_checked, send_secured)
        except ClientDisconnect:
            # Request.stream() raises this on an interrupted upload. Only consume
            # an exception backed by an actual ASGI disconnect event.
            if not disconnected:
                raise
        finally:
            auth.actor.reset(ctx)


app.add_middleware(BodyLimit)
app.add_middleware(SecurityMiddleware)
