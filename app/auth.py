"""Single administrator role, revocable sessions and optional OIDC code flow."""
import hashlib, hmac, json, os, secrets, time, threading, re, logging, base64, binascii
from contextvars import ContextVar
from typing import Literal
from urllib.parse import urlencode, urlsplit
import httpx, jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import Request, Depends
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from . import main as m

actor=ContextVar('actor',default=None)
ph=PasswordHasher()
lock=threading.Lock()
attempts={}
logger=logging.getLogger("uvicorn.error")
SIGNING_ALGORITHMS={'RS256':'RSA','RS384':'RSA','RS512':'RSA','PS256':'RSA','PS384':'RSA','PS512':'RSA','ES256':'EC','ES384':'EC','ES512':'EC','EdDSA':'OKP'}
CURVES={'ES256':'P-256','ES384':'P-384','ES512':'P-521'}

def admin_url():
    return m.ADMIN_URL or m.PUBLIC_URL

def text_claim(claims,key):
    value=claims.get(key)
    return value.strip()[:200] if isinstance(value,str) else ''

def display_name(claims,order='auto'):
    given=text_claim(claims,'given_name'); family=text_claim(claims,'family_name')
    full=text_claim(claims,'name')
    parts=' '.join(x for x in ((given,family) if order=='given_first' else (family,given)) if x)
    return ((full or parts) if order=='auto' else (parts or full))[:200] or text_claim(claims,'preferred_username') or text_claim(claims,'sub')

def signing_key(header,keys,advertised=None):
    alg=header.get('alg')
    if header.get('crit') or header.get('b64') is False or not isinstance(alg,str):raise ValueError('Unsupported signing algorithm')
    if alg not in SIGNING_ALGORITHMS or (advertised is not None and alg not in advertised):
        raise ValueError('Unsupported signing algorithm')
    candidates=[k for k in keys if k.get('kid')==header.get('kid') and k.get('use','sig')=='sig' and k.get('alg',alg)==alg and k.get('kty')==SIGNING_ALGORITHMS[alg] and ('key_ops' not in k or 'verify' in k['key_ops'])]
    if alg in CURVES:candidates=[k for k in candidates if k.get('crv')==CURVES[alg]]
    if alg=='EdDSA':candidates=[k for k in candidates if k.get('crv') in ('Ed25519','Ed448')]
    if len(candidates)!=1:raise ValueError('Ambiguous signing key')
    key=jwt.PyJWK.from_dict(candidates[0],algorithm=alg).key
    if SIGNING_ALGORITHMS[alg]=='RSA' and key.key_size<2048:raise ValueError('RSA signing key too short')
    return alg,key


def init(c):
    c.execute('CREATE TABLE IF NOT EXISTS auth_users(id TEXT PRIMARY KEY, username TEXT NOT NULL, name TEXT NOT NULL, password TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, last_login REAL NOT NULL DEFAULT 0)')
    c.execute("CREATE TABLE IF NOT EXISTS auth_profiles(user_id TEXT PRIMARY KEY, picture TEXT NOT NULL DEFAULT '')")
    c.execute('CREATE TABLE IF NOT EXISTS auth_sessions(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, csrf TEXT NOT NULL, created REAL NOT NULL, seen REAL NOT NULL, ip TEXT NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS auth_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS auth_flow(id TEXT PRIMARY KEY, nonce TEXT NOT NULL, verifier TEXT NOT NULL, created REAL NOT NULL, config_hash TEXT NOT NULL)')
    credential=hmac.new(m.KEY.encode(),('emergency:'+m.ADMIN+'\0'+m.PASSWORD).encode(),hashlib.sha256).hexdigest()
    previous_credential=c.execute("SELECT value FROM auth_settings WHERE key='emergency_credential'").fetchone()
    if not previous_credential or previous_credential[0]!=credential:
        c.execute("DELETE FROM auth_sessions WHERE user_id='emergency'")
        c.execute("INSERT OR REPLACE INTO auth_settings VALUES('emergency_credential',?)",(credential,))
    transport=digest(json.dumps([admin_url(),m.SECURE,lab_http_enabled(),os.getenv('OIDC_ALLOWED_HOSTS','')]))
    previous=c.execute("SELECT value FROM auth_settings WHERE key='transport'").fetchone()
    if not previous or previous[0]!=transport:
        c.execute("DELETE FROM auth_sessions WHERE user_id LIKE 'oidc:%'")
        c.execute('DELETE FROM auth_flow')
        c.execute("INSERT OR REPLACE INTO auth_settings VALUES('transport',?)",(transport,))

def profile_picture(value):
    """Accept only HTTPS URLs or bounded raster data URIs from signed ID tokens.

    Never retrieve an arbitrary profile URL from the manager backend.
    """
    if not isinstance(value,str):return ''
    if value.startswith('data:'):
        if len(value)>350000:return ''
        match=re.fullmatch(r'data:image/(png|jpeg|webp|gif);base64,([A-Za-z0-9+/=]+)',value)
        if not match:return ''
        try: raw=base64.b64decode(match[2],validate=True)
        except (ValueError,binascii.Error):return ''
        if not raw or len(raw)>256*1024:return ''
        fmt=match[1]
        if not ((fmt=='png' and raw.startswith(b'\x89PNG\r\n\x1a\n')) or
                (fmt=='jpeg' and raw.startswith(b'\xff\xd8\xff')) or
                (fmt=='gif' and raw.startswith((b'GIF87a',b'GIF89a'))) or
                (fmt=='webp' and raw[:4]==b'RIFF' and raw[8:12]==b'WEBP')):return ''
        return value
    if len(value)>2048 or any(ch.isspace() or ord(ch)<32 or ord(ch)==127 for ch in value) or '\\' in value:return ''
    try:
        u=urlsplit(value)
        if u.scheme=='https' and u.hostname and u.username is None and u.password is None and (u.port is None or 0<u.port<=65535):return value
    except ValueError:pass
    return ''

def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def settings(c):
    row=m.one(c,"SELECT value FROM auth_settings WHERE key='config'")
    return {'enabled':False,'issuer':'','client_id':'','client_secret':'','group':'mihomo-admins','groups_claim':'groups','lifetime':86400,'idle':3600,'max_sessions':5,'name_order':'auto','single_logout':True,**(json.loads(row['value']) if row else {})}
def client_ip(req): return req.client.host if req.client else 'unknown'
def record(c,user,action,ip,detail=''):
    clean=lambda v: ''.join(ch if ord(ch)>=32 and ord(ch)!=127 else ' ' for ch in str(v))[:500]
    c.execute('INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)',(m.now(),clean(user),action,clean(ip+' '+detail)))
def throttle(req):
    ip=client_ip(req); t=time.monotonic()
    with lock:
        for k in list(attempts):
            if t-attempts[k][0]>60: del attempts[k]
        start,n=attempts.get(ip,(t,0))
        if n>=10 or len(attempts)>=10000 and ip not in attempts: m.fail('Too many login attempts',429)
        attempts[ip]=(start,n+1)
def resolve(req):
    raw=req.cookies.get('mm_session','')
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}',raw): return None
    # Validation is read-only. Only refresh the activity timestamp occasionally.
    with m.db() as c:
        s=m.one(c,"SELECT s.*,u.username,u.name,u.enabled,COALESCE(p.picture,'') AS picture FROM auth_sessions s JOIN auth_users u ON u.id=s.user_id LEFT JOIN auth_profiles p ON p.user_id=u.id WHERE s.id=?",(digest(raw),))
        if not s:return None
        cfg=settings(c)
    t=time.time()
    valid=bool(s['enabled']) and t-s['created']<cfg['lifetime'] and t-s['seen']<cfg['idle']
    if valid and s['user_id'].startswith('oidc:'):
        try:
            if not cfg['enabled']:raise ValueError('OIDC disabled')
            validate_transport(cfg)
        except ValueError:valid=False
    if not valid or t-s['seen']>=30:
        try:
            with m.db(True,timeout=0.1) as c:
                # A concurrent revoke or credential rotation must not resurrect a session.
                if not valid:c.execute('DELETE FROM auth_sessions WHERE id=? AND seen=?',(s['id'],s['seen']))
                else:c.execute('UPDATE auth_sessions SET seen=? WHERE id=? AND seen=?',(t,s['id'],s['seen']))
        except m.sqlite3.OperationalError as exc:
            if not m.db_busy(exc):raise
    return s if valid else None

def csrf_matches(req,s):
    return hmac.compare_digest(req.headers.get('x-csrf-token','').encode(),s['csrf'].encode())

def login_origin_allowed(req):
    supplied=req.headers.get('origin')
    if supplied:
        try:return origin(m.network.parse_url(supplied))==origin(m.network.parse_url(admin_url()))
        except ValueError:return False
    return req.headers.get('sec-fetch-site')!='cross-site'

def require(req):
    s=getattr(req.state,'auth_session',None)
    if not s: m.fail('Authentication required',401)
    if req.method not in ('GET','HEAD') and not csrf_matches(req,s):m.fail('Invalid CSRF token',403)
    return s['csrf']

def issue(c,user,req,redirect=False):
    cfg=settings(c); t=time.time(); raw=secrets.token_urlsafe(32); csrf=secrets.token_urlsafe(24)
    with lock: attempts.pop(client_ip(req),None)
    c.execute('DELETE FROM auth_sessions WHERE created<? OR seen<?',(t-cfg['lifetime'],t-cfg['idle']))
    c.execute('DELETE FROM auth_sessions WHERE user_id=? AND id NOT IN (SELECT id FROM auth_sessions WHERE user_id=? ORDER BY created DESC LIMIT ?)',(user['id'],user['id'],cfg['max_sessions']-1))
    c.execute('INSERT INTO auth_sessions VALUES(?,?,?,?,?,?)',(digest(raw),user['id'],csrf,t,t,client_ip(req)))
    c.execute('UPDATE auth_users SET last_login=? WHERE id=?',(t,user['id']))
    record(c,user['username'],'login.success',client_ip(req))
    r=RedirectResponse('/',303) if redirect else JSONResponse({'csrf':csrf})
    r.set_cookie('mm_session',raw,httponly=True,secure=m.SECURE,samesite='lax',max_age=cfg['lifetime'],path='/'); return r

def local_login(x,req):
    throttle(req)
    with m.db(True) as c:
        u=m.one(c,"SELECT * FROM auth_users WHERE username=? AND id LIKE 'local:%'",(x.username,))
        if hmac.compare_digest(x.username.encode(),m.ADMIN.encode()) and hmac.compare_digest(x.password.encode(),m.PASSWORD.encode()):
            c.execute('INSERT INTO auth_users VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET username=excluded.username,name=excluded.name,enabled=1',('emergency',m.ADMIN,m.ADMIN,'',1,0)); return issue(c,{'id':'emergency','username':m.ADMIN},req)
        if u and u['enabled']:
            try: ok=ph.verify(u['password'],x.password)
            except (VerificationError,ValueError):ok=False
            if ok:return issue(c,u,req)
        record(c,x.username[:100],'login.failed',client_ip(req))
    m.fail('Invalid credentials',401)

class Config(BaseModel):
    enabled:bool=False
    issuer:str=Field('',max_length=512)
    client_id:str=Field('',max_length=256)
    client_secret:str|None=Field(None,max_length=4096)
    group:str=Field('mihomo-admins',min_length=1,max_length=256)
    groups_claim:str=Field('groups',min_length=1,max_length=100)
    lifetime:int=Field(86400,ge=900,le=604800)
    idle:int=Field(3600,ge=60,le=86400)
    max_sessions:int=Field(5,ge=1,le=50)
    name_order:Literal['auto','family_first','given_first']='auto'
    single_logout:bool=True

def lab_http_enabled():
    return os.getenv('OIDC_ALLOW_HTTP','false').strip().lower() == 'true'

def oidc_url(s):
    p=m.network.parse_url(s)
    allowed=('https','http') if lab_http_enabled() else ('https',)
    if p.scheme not in allowed or not p.hostname or p.username or p.password or p.fragment or p.query:
        raise ValueError('OIDC requires HTTPS URLs (HTTP only with OIDC_ALLOW_HTTP=true)')
    # Validate explicit port even for a URL without a request yet.
    _=p.port
    return p

def origin(p):
    return (p.scheme,p.hostname,p.port or (443 if p.scheme=='https' else 80))

def validate_transport(cfg):
    p=oidc_url(cfg['issuer']); public=oidc_url(admin_url())
    if cfg['issuer'].endswith('/'):
        raise ValueError('Issuer URL must not end with a slash')
    if public.path not in ('','/'):
        raise ValueError('ADMIN_URL (or PUBLIC_URL fallback) must not contain a path')
    if m.SECURE != (public.scheme=='https'):
        raise ValueError('COOKIE_SECURE must match ADMIN_URL (or PUBLIC_URL fallback) scheme')
    if p.scheme=='http' and not os.getenv('OIDC_ALLOWED_HOSTS','').strip():
        raise ValueError('HTTP issuer requires explicit OIDC_ALLOWED_HOSTS')
    if not m.network.oidc_allowed(cfg['issuer']):
        raise ValueError('Issuer not in OIDC_ALLOWED_HOSTS')
    return p

def metadata(cfg):
    issuer=cfg['issuer']; p=validate_transport(cfg)
    with httpx.Client(timeout=10,follow_redirects=False,trust_env=False) as client:
        r=client.get(issuer+'/.well-known/openid-configuration');r.raise_for_status(); d=r.json()
    if d.get('issuer')!=issuer:raise ValueError('Issuer mismatch')
    for k in ('authorization_endpoint','token_endpoint','jwks_uri'):
        q=oidc_url(d[k])
        if origin(q)!=origin(p):raise ValueError('OIDC endpoints must use issuer origin (scheme, host, port)')
    return d

def logout_endpoint(cfg,d):
    endpoint=d.get('end_session_endpoint')
    if not isinstance(endpoint,str):return None
    try:
        return endpoint if origin(oidc_url(endpoint))==origin(oidc_url(cfg['issuer'])) else None
    except ValueError:return None

def logout_url(cfg):
    if not cfg['enabled'] or not cfg['single_logout']:return None
    try:
        endpoint=logout_endpoint(cfg,metadata(cfg))
        if endpoint:return endpoint+'?'+urlencode({'client_id':cfg['client_id'],'post_logout_redirect_uri':admin_url()+'/'})
    except Exception:logger.warning('OIDC logout discovery unavailable; local session revoked')
    return None

@m.app.get('/api/auth/profile')
def profile(req:Request,_=Depends(m.admin)):
    session=req.state.auth_session
    with m.db() as c:
        row=m.one(c,'SELECT value FROM auth_settings WHERE key=?',('profile:'+session['user_id'],))
    return {'provider':'oidc' if session['user_id'].startswith('oidc:') else 'local','name':session['name'],'username':session['username'],'diagnostics':json.loads(row['value']) if row else None}

def cfg_hash(cfg):return digest(json.dumps([cfg,admin_url(),m.SECURE,lab_http_enabled()],sort_keys=True))
@m.app.get('/api/auth/public')
def public():
    with m.db() as c:cfg=settings(c)
    try:validate_transport(cfg)
    except ValueError:return {'oidc':False}
    return {'oidc':cfg['enabled']}
@m.app.get('/api/auth/settings')
def get_settings(_=Depends(m.admin)):
    with m.db() as c:
        cfg=settings(c); cfg['has_secret']=bool(cfg.pop('client_secret')); cfg['allow_http']=lab_http_enabled(); cfg['redirect_uri']=admin_url()+'/auth/oidc/callback'; cfg['admin_url']=admin_url(); cfg['public_url']=m.PUBLIC_URL; cfg['supported_algorithms']=list(SIGNING_ALGORITHMS); return cfg
@m.app.put('/api/auth/settings')
def put_settings(x:Config,_=Depends(m.admin)):
    cfg=x.model_dump();
    with m.db(True) as c:
        old=settings(c); cfg['client_secret']=old['client_secret'] if x.client_secret is None else m.enc(x.client_secret)
        if cfg['enabled']:
            try:
                validate_transport(cfg)
            except ValueError as e:m.fail(str(e))
            if not cfg['client_id'] or not cfg['client_secret']:m.fail('Client ID and secret required')
        c.execute("INSERT OR REPLACE INTO auth_settings VALUES('config',?)",(json.dumps(cfg),))
        if any(old[k]!=cfg[k] for k in ('enabled','issuer','client_id','client_secret','group','groups_claim')):
            c.execute("DELETE FROM auth_sessions WHERE user_id LIKE 'oidc:%'");c.execute('DELETE FROM auth_flow')
        m.audit(c,'auth.settings','updated')
    return {'ok':True}
@m.app.post('/api/auth/test')
def test_oidc(_=Depends(m.admin)):
    with m.db() as c:cfg=settings(c)
    try:d=metadata(cfg)
    except ValueError as e:m.fail('OIDC discovery failed: '+str(e),400)
    except httpx.HTTPStatusError as e:m.fail('OIDC discovery failed: HTTP '+str(e.response.status_code),400)
    except Exception as e:m.fail('OIDC discovery failed: '+type(e).__name__,400)
    return {'ok':True,'algorithms':[a for a in d.get('id_token_signing_alg_values_supported',[]) if a in SIGNING_ALGORITHMS],'logout_available':bool(logout_endpoint(cfg,d))}
@m.app.get('/auth/oidc/start')
def start(req:Request):
    throttle(req)
    with m.db() as c:cfg=settings(c)
    if not cfg['enabled']:m.fail('OIDC disabled',404)
    try:
        validate_transport(cfg);d=metadata(cfg)
    except Exception:m.fail('OIDC discovery unavailable',503)
    state=secrets.token_urlsafe(32); nonce=secrets.token_urlsafe(32); verifier=secrets.token_urlsafe(48)
    import base64
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    with m.db(True) as c:
        c.execute('DELETE FROM auth_flow WHERE created<?',(time.time()-600,));c.execute('INSERT INTO auth_flow VALUES(?,?,?,?,?)',(digest(state),nonce,verifier,time.time(),cfg_hash(cfg)))
    r=RedirectResponse(d['authorization_endpoint']+'?'+urlencode({'response_type':'code','scope':'openid profile email','client_id':cfg['client_id'],'redirect_uri':admin_url()+'/auth/oidc/callback','state':state,'nonce':nonce,'code_challenge':challenge,'code_challenge_method':'S256'}),303)
    r.set_cookie('mm_oidc',state,httponly=True,secure=m.SECURE,samesite='lax',max_age=600,path='/auth/oidc');return r
class OIDCFailure(ValueError):
    """Fixed, non-sensitive diagnostic message; never include token or claims."""


def oidc_failure(req, stage, reason, status=403):
    detail=f'OIDC {stage}: {reason}'
    logger.warning('%s',detail)
    with m.db(True) as c:record(c,'oidc','login.failed',client_ip(req),detail)
    m.fail(detail if lab_http_enabled() else 'OIDC login denied or IdP unavailable; see server logs',status)


def failure_reason(exc):
    if isinstance(exc,OIDCFailure):return str(exc)
    if isinstance(exc,httpx.HTTPStatusError):
        reason=f'HTTP {exc.response.status_code}'
        try: error=exc.response.json().get('error')
        except (ValueError,AttributeError):error=None
        if error in ('invalid_client','invalid_grant','unauthorized_client','invalid_request','unsupported_grant_type','invalid_scope','access_denied','server_error','temporarily_unavailable'):
            reason+=' ('+error+')'
        return reason
    if isinstance(exc,httpx.TimeoutException):return 'Connection or response timed out'
    if isinstance(exc,httpx.ConnectError):
        if 'CERTIFICATE_VERIFY_FAILED' in str(exc):return 'TLS certificate verification failed'
        return 'Connection failed (DNS, TCP or TLS)'
    if isinstance(exc,httpx.RequestError):return 'HTTP transport failure'
    if isinstance(exc,jwt.ExpiredSignatureError):return 'ID token expired'
    if isinstance(exc,jwt.ImmatureSignatureError):return 'ID token not yet valid; check clocks'
    if isinstance(exc,jwt.InvalidAudienceError):return 'ID token audience mismatch'
    if isinstance(exc,jwt.InvalidIssuerError):return 'ID token issuer mismatch'
    if isinstance(exc,jwt.InvalidSignatureError):return 'ID token signature invalid'
    if isinstance(exc,jwt.MissingRequiredClaimError):return 'ID token is missing a required claim'
    if isinstance(exc,jwt.PyJWTError):return 'ID token validation failed ('+type(exc).__name__+')'
    if isinstance(exc,ValueError) and str(exc) in ('Issuer mismatch','OIDC endpoints must use issuer origin (scheme, host, port)','Unsupported signing algorithm','Ambiguous signing key','Invalid token binding','RSA signing key too short'):
        return str(exc)
    return 'Unexpected or malformed response ('+type(exc).__name__+')'


@m.app.get('/auth/oidc/callback')
def callback(req:Request,state:str='',code:str='',error:str=''):
    cookie=req.cookies.get('mm_oidc','')
    if not state or not cookie or not hmac.compare_digest(state.encode(),cookie.encode()):
        reason='State parameter missing' if not state else 'OIDC flow cookie missing; use the configured ADMIN_URL' if not cookie else 'State mismatch; restart sign-in'
        oidc_failure(req,'state',reason,400)
    with m.db(True) as c:
        cfg=settings(c); flow=m.one(c,'SELECT * FROM auth_flow WHERE id=?',(digest(state),));c.execute('DELETE FROM auth_flow WHERE id=?',(digest(state),))
    if not cfg['enabled'] or not flow or time.time()-flow['created']>600 or flow['config_hash']!=cfg_hash(cfg):m.fail('Expired OIDC flow',400)
    if error or not code:
        reason=error if error in ('access_denied','login_required','interaction_required','consent_required','server_error','temporarily_unavailable','invalid_request') else 'Authorization code missing or IdP rejected request'
        oidc_failure(req,'authorization response',reason,400)
    stage='discovery'
    try:
        validate_transport(cfg);d=metadata(cfg)
        with httpx.Client(timeout=10,trust_env=False,follow_redirects=False) as client:
            stage='token exchange'
            r=client.post(d['token_endpoint'],data={'grant_type':'authorization_code','code':code,'redirect_uri':admin_url()+'/auth/oidc/callback','code_verifier':flow['verifier'],'client_id':cfg['client_id'],'client_secret':m.dec(cfg['client_secret'])});r.raise_for_status(); token=r.json().get('id_token')
            if not isinstance(token,str) or not token:raise OIDCFailure('Token response has no ID token')
            stage='JWKS'
            r=client.get(d['jwks_uri']);r.raise_for_status();keys=r.json()['keys']
        stage='ID token validation'
        header=jwt.get_unverified_header(token); alg,key=signing_key(header,keys,d.get('id_token_signing_alg_values_supported'))
        claims=jwt.decode(token,key,algorithms=[alg],audience=cfg['client_id'],issuer=cfg['issuer'],options={'require':['exp','iat','iss','aud','sub','nonce']},leeway=30)
        if claims['nonce']!=flow['nonce'] or ('azp' in claims and claims['azp']!=cfg['client_id']) or (isinstance(claims['aud'],list) and len(claims['aud'])>1 and claims.get('azp')!=cfg['client_id']):raise ValueError('Invalid token binding')
        stage='administrator group'
        if cfg['groups_claim'] not in claims:raise OIDCFailure('Group claim missing from ID token; enable Add to ID token in IdP mapper')
        groups=claims[cfg['groups_claim']]
        if not isinstance(groups,list):raise OIDCFailure('Group claim must be an array')
        if cfg['group'] not in groups:raise OIDCFailure('Required administrator group absent; check membership and Full group path')
    except Exception as exc:
        oidc_failure(req,stage,failure_reason(exc))
    uid='oidc:'+digest(cfg['issuer']+'\0'+claims['sub']); username=text_claim(claims,'preferred_username') or text_claim(claims,'sub'); name=display_name(claims,cfg['name_order'])
    with m.db(True) as c:
        if cfg_hash(settings(c))!=cfg_hash(cfg):m.fail('OIDC settings changed',409)
        c.execute('INSERT INTO auth_users VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET username=excluded.username,name=excluded.name',(uid,username,name,'',1,0))
        u=m.one(c,'SELECT * FROM auth_users WHERE id=?',(uid,))
        if not u['enabled']:m.fail('Account disabled',403)
        c.execute('INSERT INTO auth_profiles(user_id,picture) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET picture=excluded.picture',(uid,profile_picture(claims.get('picture'))))
        diag={'algorithm':alg,'claims':{k:bool(text_claim(claims,k)) for k in ('name','given_name','family_name','preferred_username','email')},'picture':bool(profile_picture(claims.get('picture'))),'administrator_group_verified':True}
        c.execute('INSERT OR REPLACE INTO auth_settings VALUES(?,?)',('profile:'+uid,json.dumps(diag)))
        response=issue(c,u,req,True)
    response.delete_cookie('mm_oidc',path='/auth/oidc',secure=m.SECURE,httponly=True,samesite='lax');return response

class User(BaseModel):
    username:str=Field(min_length=1,max_length=100,pattern=r'^[a-zA-Z0-9_.@-]+$')
    password:str=Field(min_length=12,max_length=256)
@m.app.get('/api/auth/users')
def users(_=Depends(m.admin)):
    with m.db() as c:return {'users':m.rows(c,'SELECT id,username,name,enabled,last_login FROM auth_users ORDER BY username'),'sessions':m.rows(c,'SELECT id,user_id,created,seen,ip FROM auth_sessions ORDER BY seen DESC')}
@m.app.post('/api/auth/users')
def create_user(x:User,_=Depends(m.admin)):
    if x.username==m.ADMIN:m.fail('Reserved account')
    with m.db(True) as c:
        if m.one(c,"SELECT id FROM auth_users WHERE username=? AND id LIKE 'local:%'",(x.username,)):m.fail('User exists',409)
        c.execute('INSERT INTO auth_users VALUES(?,?,?,?,?,?)',('local:'+secrets.token_hex(16),x.username,x.username,ph.hash(x.password),1,0));m.audit(c,'auth.user.create',x.username)
    return {'ok':True}
class UserEdit(BaseModel):
    enabled:bool
    password:str|None=Field(None,min_length=12,max_length=256)
@m.app.put('/api/auth/users/{uid}')
def edit_user(uid:str,x:UserEdit,_=Depends(m.admin)):
    if uid=='emergency':m.fail('Emergency account protected')
    with m.db(True) as c:
        u=m.one(c,'SELECT * FROM auth_users WHERE id=?',(uid,))
        if not u:m.fail('Not found',404)
        if x.password and not uid.startswith('local:'):m.fail('OIDC passwords managed by IdP')
        c.execute('UPDATE auth_users SET enabled=?,password=? WHERE id=?',(int(x.enabled),ph.hash(x.password) if x.password else u['password'],uid));c.execute('DELETE FROM auth_sessions WHERE user_id=?',(uid,));m.audit(c,'auth.user.edit',u['username'])
    return {'ok':True}
@m.app.delete('/api/auth/sessions/{sid}')
def revoke(sid:str,_=Depends(m.admin)):
    with m.db(True) as c:c.execute('DELETE FROM auth_sessions WHERE id=?',(sid,));m.audit(c,'auth.session.revoke','revoked')
    return {'ok':True}

@m.app.get('/api/auth/audit')
def audit_search(q:str='',action:str='',start:str='',end:str='',limit:int=200,_=Depends(m.admin)):
    limit=max(1,min(limit,1000)); where=[]; params=[]
    if q:
        where.append('(instr(lower(actor),lower(?))>0 OR instr(lower(detail),lower(?))>0)');params.extend([q[:200],q[:200]])
    if action:where.append('instr(lower(action),lower(?))>0');params.append(action[:100])
    if start:where.append('ts>=?');params.append(start[:40])
    if end:where.append('ts<=?');params.append(end[:40])
    with m.db() as c:return {'items':m.rows(c,'SELECT * FROM audit'+(' WHERE '+' AND '.join(where) if where else '')+' ORDER BY id DESC LIMIT ?',(*params,limit))}

@m.app.get('/api/auth/audit.csv')
def audit_csv(q:str='',action:str='',start:str='',end:str='',_=Depends(m.admin)):
    import csv,io
    from fastapi.responses import Response
    entries=audit_search(q,action,start,end,1000)['items'];buf=io.StringIO();out=csv.writer(buf);out.writerow(['id','ts','actor','action','detail'])
    def safe(v):
        v=str(v);return "'"+v if v.lstrip().startswith(('=','+','-','@')) or v.startswith(('\t','\r','\n')) else v
    for a in entries:out.writerow([safe(a[k]) for k in ('id','ts','actor','action','detail')])
    return Response('\ufeff'+buf.getvalue(),media_type='text/csv',headers={'Content-Disposition':'attachment; filename="mihomo-audit.csv"'})
