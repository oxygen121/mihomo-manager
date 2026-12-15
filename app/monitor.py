"""Bounded monitoring; observations are not cryptographic application attestations."""
import asyncio, json, time, os, hmac, math, shutil
from urllib.parse import quote, urlsplit
from fastapi import Depends, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from . import main as m
from . import traffic

DEFAULTS={'interval':30,'failures':3,'raw_hours':24,'aggregate_days':30,'event_days':90,'websocket':True}
LIVE={}

def init(c):
    for sql in [
        'CREATE TABLE IF NOT EXISTS monitor_summary(ts INTEGER PRIMARY KEY, online INTEGER NOT NULL, offline INTEGER NOT NULL, consistent INTEGER NOT NULL, connections REAL, download REAL, upload REAL)',
        'CREATE TABLE IF NOT EXISTS monitor_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL)',
        'CREATE TABLE IF NOT EXISTS monitor_devices(id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, enabled INTEGER NOT NULL DEFAULT 1, maintenance INTEGER NOT NULL DEFAULT 0, dashboard TEXT NOT NULL DEFAULT "")',
        'CREATE TABLE IF NOT EXISTS monitor_samples(device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,ts INTEGER NOT NULL,up INTEGER NOT NULL,latency REAL,connections INTEGER,memory INTEGER,download REAL,upload REAL,PRIMARY KEY(device,ts))',
        'CREATE TABLE IF NOT EXISTS monitor_aggregate(device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,ts INTEGER NOT NULL,up REAL,latency REAL,connections REAL,memory REAL,download REAL,upload REAL,PRIMARY KEY(device,ts))',
        'CREATE TABLE IF NOT EXISTS monitor_events(id INTEGER PRIMARY KEY,ts INTEGER NOT NULL,device TEXT NOT NULL,kind TEXT NOT NULL,level TEXT NOT NULL,message TEXT NOT NULL)',
        'CREATE TABLE IF NOT EXISTS monitor_receipts(device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,policy TEXT NOT NULL,format TEXT NOT NULL,revision INTEGER NOT NULL,sha256 TEXT NOT NULL,ts INTEGER NOT NULL,PRIMARY KEY(device,policy,format))',
    ]: c.execute(sql)

def settings(c):
    return {**DEFAULTS,**{r['key']:json.loads(r['value']) for r in m.rows(c,'SELECT * FROM monitor_settings')}}

def event(c,d,k,l,msg):
    c.execute('INSERT INTO monitor_events(ts,device,kind,level,message) VALUES(?,?,?,?,?)',(int(time.time()),d,k,l,msg))

def numeric(v):
    return v if isinstance(v,(float,int)) and not isinstance(v,bool) and math.isfinite(v) and 0<=v<2**63 else None

def receipt(c,d,p,f,r,digest):
    c.execute('INSERT INTO monitor_receipts VALUES(?,?,?,?,?,?) ON CONFLICT(device,policy,format) DO UPDATE SET revision=excluded.revision,sha256=excluded.sha256,ts=excluded.ts',(d,p,f,r,digest,int(time.time())))

async def optional(d,path):
    try:
        v=await m.call(d,'GET',path)
        return v if isinstance(v,dict) else {}
    except Exception: return {}

def routing_targets(raw):
    raw = raw if isinstance(raw,dict) else {}
    targets, groups = {}, {}
    for name, x in raw.items():
        if not isinstance(x,dict): continue
        group = isinstance(x.get('all'),list)
        selected = x.get('now') if group else name
        node = raw.get(selected,{}) if isinstance(selected,str) else {}
        if not isinstance(node,dict): node = {}
        history = node.get('history')
        last = history[-1] if isinstance(history,list) and history and isinstance(history[-1],dict) else {}
        delay = numeric(last.get('delay'))
        alive = node.get('alive')
        state = 'unavailable' if alive is False or delay == 0 else 'available' if delay is not None and delay > 0 else 'unknown'
        entry = {'type':str(x.get('type','')), 'now':selected or '', 'all':x['all'][:1000] if group else [], 'delay':delay or None,'state':state,'kind':'group' if group else 'proxy'}
        targets[name] = entry
        if group: groups[name] = entry
    return targets, groups

async def poll(d,cfg):
    id=d['id']; old=LIVE.get(id,{}); start=time.monotonic(); ts=int(time.time())
    try:
        v=await m.call(d,'GET','/version'); latency=time.monotonic()-start
        if not isinstance(v,dict): raise ValueError('Invalid version')
        p,conn,proxies,config=await asyncio.gather(*(optional(d,path) for path in ('/providers/rules','/connections','/proxies','/configs')))
        targets, groups = routing_targets(proxies.get('proxies'))
        providers={k:{'count':numeric(x.get('ruleCount')),'updated':x.get('updatedAt')} for k,x in p.get('providers',{}).items() if isinstance(x,dict) and k.startswith('central-')}
        totals=[numeric(conn.get(k)) for k in ('downloadTotal','uploadTotal')]; elapsed=time.monotonic()-old.get('monotonic',0); rates=[None,None]
        if old.get('totals') and old.get('state')=='online' and 0<elapsed<cfg['interval']*3:
            rates=[(a-b)/elapsed if a is not None and b is not None and a>=b else None for a,b in zip(totals,old['totals'])]
        result={'state':'online','failures':0,'checked':m.now(),'latency':latency,'version':str(v.get('version','?')),'providers':providers,'groups':groups,'targets':targets,'targets_known':isinstance(proxies.get('proxies'),dict),'mode':config.get('mode'),'connections':len(conn['connections']) if isinstance(conn.get('connections'),list) else None,'memory':numeric(conn.get('memory')),'download':rates[0],'upload':rates[1],'totals':totals,'monotonic':time.monotonic(),'ts':ts}
    except Exception as e:
        n=old.get('failures',0)+1; result={'state':'offline' if n>=cfg['failures'] else 'warning','failures':n,'checked':m.now(),'error':m.api_error(e),'ts':ts}
    if await asyncio.to_thread(store_poll,id,old,result,ts):
        LIVE[id]=result
        m.STATUS[id]={**result,'state':'online' if result['state']=='online' else 'error'}

def store_poll(id,old,result,ts):
    with m.db(True) as c:
        if not m.one(c,'SELECT id FROM devices WHERE id=?',(id,)): return False
        opts=m.one(c,'SELECT * FROM monitor_devices WHERE id=?',(id,)) or {}
        if not opts.get('enabled',1): return False
        if not opts.get('maintenance'):
            if result['state']!=old.get('state') and (result['state']=='offline' or old.get('state') in ('offline','warning') and result['state']=='online'):
                event(c,id,'availability','error' if result['state']=='offline' else 'recovery',result['state'])
            for k,g in result.get('groups',{}).items():
                prev=old.get('groups',{}).get(k,{}).get('now')
                if prev and prev!=g['now']: event(c,id,'proxy','info',f"{k}: {prev} → {g['now']}")
        c.execute('INSERT OR REPLACE INTO monitor_samples VALUES(?,?,?,?,?,?,?,?)',(id,ts,int(result['state']=='online'),*(result.get(k) for k in ('latency','connections','memory','download','upload'))))
    return True

def cleanup(c,cfg):
    now=int(time.time()); cutoff=now-now%300
    c.execute('INSERT OR REPLACE INTO monitor_aggregate SELECT device,ts-ts%300,avg(up),avg(latency),avg(connections),avg(memory),avg(download),avg(upload) FROM monitor_samples WHERE ts>=? AND ts<? GROUP BY device,ts-ts%300',(cutoff-cfg['raw_hours']*3600-300,cutoff))
    c.execute('DELETE FROM monitor_samples WHERE ts<?',(cutoff-cfg['raw_hours']*3600-300,))
    c.execute('DELETE FROM monitor_aggregate WHERE ts<?',(now-cfg['aggregate_days']*86400,))
    c.execute('DELETE FROM monitor_summary WHERE ts<?',(now-86400,))
    c.execute('DELETE FROM monitor_events WHERE ts<?',(now-cfg['event_days']*86400,))

async def loop():
    last=0; streams=traffic.Streams()
    try:
        while True:
            try:
                cfg,ds=await asyncio.to_thread(m.db_work,False,lambda c:(settings(c),m.rows(c,"SELECT d.* FROM devices d LEFT JOIN monitor_devices o ON o.id=d.id WHERE d.api_url<>'' AND coalesce(o.enabled,1)=1")))
                await streams.reconcile(ds if cfg['websocket'] else [])
                ids={d['id'] for d in ds}
                for id in list(LIVE):
                    if id not in ids: LIVE.pop(id,None); m.STATUS.pop(id,None)
                await asyncio.gather(*(poll(d,cfg) for d in ds))
                await asyncio.to_thread(m.db_work,True,record_summary)
                if time.monotonic()-last>300 or not last:
                    await asyncio.to_thread(m.db_work,True,lambda c:cleanup(c,cfg))
                    last=time.monotonic()
                await asyncio.sleep(cfg['interval'])
            except asyncio.CancelledError: raise
            except Exception:
                import logging; logging.getLogger(__name__).exception('Monitoring cycle failed'); await asyncio.sleep(30)
    finally: await streams.close()

def view(c,d,a):
    id=d['id']; a=m.release81.device_revision(c,id); opts=m.one(c,'SELECT * FROM monitor_devices WHERE id=?',(id,)) or {'enabled':1,'maintenance':0,'dashboard':''}; live=LIVE.get(id,{}) if opts['enabled'] and d['api_url'] else {}
    live=dict(live)
    if live.get('state')=='online':
        live['targets']={k:dict(v) for k,v in live.get('targets',{}).items()}
        for name,t in live['targets'].items():
            if t['kind']!='proxy': continue
            sample=m.one(c,'SELECT ts,delay FROM proxy_samples WHERE device=? AND node=? ORDER BY ts DESC LIMIT 1',(id,name))
            if sample and time.time()-sample['ts']<180:
                t.update(delay=sample['delay'],state='available' if sample['delay'] is not None else 'unavailable',sample_ts=sample['ts'])
    stream=traffic.LIVE.get(id) if settings(c)['websocket'] else None
    if live.get('state')=='online' and stream and time.monotonic()-stream['at']<15:
        live.update(download=stream['download'],upload=stream['upload'],traffic_source='websocket')
    elif live.get('state')=='online': live['traffic_source']='rest'
    expected=m.rows(c,'SELECT policy,format,rule_count,placeholder,sha256 FROM artifacts WHERE revision_id=? AND device_id=? AND format=?',(a['id'],id,d['rule_format'])) if a else []
    if a and not expected and d['rule_format']=='yaml':
        import hashlib
        for policy,items in m.read_snapshot(a)['sets'].get(id,{}).items():
            expected.append(dict(policy=policy,format='yaml',rule_count=len(items),placeholder=0,sha256=hashlib.sha256(m.compiler.yaml_bytes(items)).hexdigest()))
    checks=[]
    for f in expected:
        if f['policy'].startswith('IP-') and f['format']!='mrs' and not f['rule_count']: continue
        name='central-'+m.provider_slug(f['policy']); obs=live.get('providers',{}).get(name,{}); r=m.one(c,'SELECT revision,sha256,ts FROM monitor_receipts WHERE device=? AND policy=? AND format=?',(id,f['policy'],f['format']))
        issued=bool(r and r['sha256']==f['sha256']); count=f['rule_count']+int(bool(f['placeholder'])); observed=obs.get('count'); checks.append({**f,'name':name,'issued':issued,'receipt':r,'observed':observed,'updated':obs.get('updated'),'state':'consistent' if issued and live.get('state')=='online' and observed==count else 'unknown' if observed is None else 'pending'})
    snap=m.read_snapshot(a) if a else {'policies':m.policy_catalog(c)}
    routing={p['id']:m.snapshot_target(p['id'],d,snap) for p in snap['policies'] if p['id'] not in ('DIRECT','REJECT')}
    return {'routing_targets':routing,'id':id,'name':d['name'],'api_url':d['api_url'],'dashboard':opts['dashboard'] or (d['api_url'].rstrip('/')+'/ui/' if d['api_url'] else ''),'enabled':bool(opts['enabled']),'maintenance':bool(opts['maintenance']),'revision':a['id'] if a else None,'target':d['proxy_target'],'byedpi_target':m.policy_target('BYEDPI',d),'cloudflare_target':m.policy_target('CLOUDFLARE',d),'checks':checks,**{k:v for k,v in live.items() if k not in ('totals','monotonic')},'state':live.get('state','unknown') if opts['enabled'] and d['api_url'] else 'disabled'}

def record_summary(c):
    a=m.current(c)
    ds=[view(c,d,a) for d in m.rows(c,'SELECT * FROM devices')]
    live=[d for d in ds if d['state']=='online']
    def total(key):
        values=[d[key] for d in live if d.get(key) is not None]
        return sum(values) if values else None
    c.execute('INSERT OR REPLACE INTO monitor_summary VALUES(?,?,?,?,?,?,?)',
        (int(time.time()),len(live),sum(d['state']=='offline' for d in ds),
         sum(bool(d['checks']) and all(x['state']=='consistent' for x in d['checks']) for d in ds),
         total('connections'),total('download'),total('upload')))

@m.app.get('/api/monitor/summary-history')
def summary_history(_=Depends(m.admin)):
    with m.db() as c:
        return {'samples':m.rows(c,'SELECT * FROM monitor_summary WHERE ts>=? ORDER BY ts',(int(time.time())-3600,))}

class Settings(BaseModel):
    interval:int=Field(30,ge=10,le=600); failures:int=Field(3,ge=1,le=10); raw_hours:int=Field(24,ge=1,le=72); aggregate_days:int=Field(30,ge=1,le=90); event_days:int=Field(90,ge=1,le=365); websocket:bool=True
class Options(BaseModel):
    enabled:bool=True; maintenance:bool=False; dashboard:str=Field('',max_length=500)

@m.app.get('/api/monitor')
def overview(_=Depends(m.admin)):
    with m.db() as c:
        a=m.current(c); ds=[view(c,d,a) for d in m.rows(c,'SELECT * FROM devices ORDER BY name')]; return {'devices':ds,'settings':settings(c),'db_bytes':sum(p.stat().st_size for p in m.DATA.glob('manager.db*') if p.is_file()),'public_url_warning':urlsplit(m.PUBLIC_URL).hostname in ('localhost','127.0.0.1','::1'),'disk_free_bytes':shutil.disk_usage(m.DATA).free,'metrics_enabled':bool(os.getenv('MONITOR_TOKEN'))}
@m.app.put('/api/monitor/settings')
def update_settings(x:Settings,_=Depends(m.admin)):
    with m.db(True) as c:
        for k,v in x.model_dump().items(): c.execute('INSERT OR REPLACE INTO monitor_settings VALUES(?,?)',(k,json.dumps(v)))
        m.audit(c,'monitor.settings',x.model_dump())
    return {'ok':True}
@m.app.put('/api/monitor/devices/{id}')
def options(id:str,x:Options,_=Depends(m.admin)):
    if x.dashboard:
        try:
            u=urlsplit(x.dashboard)
            if u.scheme not in ('http','https') or not u.hostname or u.username or u.password or u.query or u.fragment: raise ValueError()
            _=u.port
        except ValueError: m.fail('Invalid dashboard URL')
    with m.db(True) as c:
        if not m.one(c,'SELECT id FROM devices WHERE id=?',(id,)): m.fail('Device not found',404)
        c.execute('INSERT OR REPLACE INTO monitor_devices VALUES(?,?,?,?)',(id,x.enabled,x.maintenance,x.dashboard)); m.audit(c,'monitor.device',id)
    return {'ok':True}
@m.app.get('/api/monitor/devices/{id}/history')
def history(id:str,hours:float=1,_=Depends(m.admin)):
    if not math.isfinite(hours) or not 0.25<=hours<=720: m.fail('Invalid period')
    with m.db() as c:
        if not m.one(c,'SELECT id FROM devices WHERE id=?',(id,)): m.fail('Device not found',404)
        t='monitor_samples' if hours<=settings(c)['raw_hours'] else 'monitor_aggregate'; return {'samples':m.rows(c,f'SELECT * FROM {t} WHERE device=? AND ts>=? ORDER BY ts LIMIT 11000',(id,int(time.time()-hours*3600))),'resolution':'raw' if t=='monitor_samples' else '5min'}
@m.app.get('/api/monitor/events')
def events(device:str='',level:str='',_ = Depends(m.admin)):
    with m.db() as c: return m.rows(c,'SELECT * FROM monitor_events WHERE (?=\'\' OR device=?) AND (?=\'\' OR level=?) ORDER BY id DESC LIMIT 500',(device,device,level,level))
def monitor_auth(request):
    token=os.getenv('MONITOR_TOKEN','')
    if not token or not hmac.compare_digest(request.headers.get('authorization','').encode(),('Bearer '+token).encode()): m.fail('Unauthorized',401)

@m.app.get('/metrics',response_class=PlainTextResponse)
def metrics(request:Request):
    monitor_auth(request)
    data=overview(None); ds=data['devices']; lines=['# TYPE mihomo_manager_devices_total gauge',f'mihomo_manager_devices_total {len(ds)}',f'mihomo_manager_devices_online {sum(d["state"]=="online" for d in ds)}']
    with m.db() as c:
        a=m.current(c); failed=c.execute("SELECT count(*) FROM sources WHERE error<>''").fetchone()[0]; lines += [f'mihomo_manager_revision {a["id"] if a else 0}',f'mihomo_manager_sources_failed {failed}',f'mihomo_manager_devices_offline {sum(d["state"]=="offline" for d in ds)}',f'mihomo_manager_pending_changes {int(not a or m.read_snapshot(a)!=m.snapshot(c))}']
    for d in ds:
        label='{device_id='+json.dumps(d['id'])+'}'
        for k,v in {'up':1 if d['state']=='online' else 0,'connections':d.get('connections'),'memory_bytes':d.get('memory'),'download_bytes_per_second':d.get('download'),'upload_bytes_per_second':d.get('upload'),'api_latency_seconds':d.get('latency'),'providers_expected':len(d['checks']),'providers_consistent':sum(x['state']=='consistent' for x in d['checks'])}.items():
            if v is not None: lines.append(f'mihomo_device_{k}{label} {v}')
    return '\n'.join(lines)+'\n'

class Delay(BaseModel):
    proxy:str=Field(min_length=1,max_length=512)
@m.app.post('/api/monitor/devices/{id}/delay')
async def delay(id:str,x:Delay,_=Depends(m.admin)):
    d=await asyncio.to_thread(m.db_work,False,lambda c:m.one(c,'SELECT * FROM devices WHERE id=?',(id,)))
    if not d or not d['api_url']: m.fail('API not configured',404)
    from . import proxy
    return {'delay':await proxy.probe(d,x.proxy)}

@m.app.get('/monitoring/zabbix')
def zabbix(request:Request):
    monitor_auth(request)
    data=overview(None)
    ds=data['devices']
    return {'discovery':[{'{#DEVICEID}':d['id'],'{#DEVICENAME}':d['name']} for d in ds if d['enabled'] and d['api_url']], 'devices':{d['id']:{'up':int(d['state']=='online'),'maintenance':int(d['maintenance']), 'connections':d.get('connections'), 'memory':d.get('memory'),'download':d.get('download'),'upload':d.get('upload'),'latency':d.get('latency'),'providers_expected':len(d['checks']),'providers_consistent':sum(x['state']=='consistent' for x in d['checks'])} for d in ds}}
