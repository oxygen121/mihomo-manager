"""Conservative source-only scheduled deployment, staged rollouts and backups."""
import asyncio, json, os, sqlite3, time
from contextlib import closing
from datetime import datetime, timezone
from fastapi import Depends
from pydantic import BaseModel, Field
from . import main as m
from .storage import backup_dir

class Settings(BaseModel):
    auto_publish:bool=False
    publish_hour:int=Field(4,ge=0,le=23)
    backup_enabled:bool=False
    backup_keep:int=Field(7,ge=1,le=30)
    max_drop:int=Field(30,ge=1,le=100)
    max_growth:int=Field(50,ge=1,le=10000)
    guard_enabled:bool=True

class Canary(BaseModel):
    devices:list[str]=Field(min_length=1,max_length=100)
    fingerprint:str
    observation:int=Field(300,ge=60,le=3600)
    auto_promote:bool=False


def init(c):
    c.execute('CREATE TABLE IF NOT EXISTS release_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS rollout(id INTEGER PRIMARY KEY CHECK(id=1), candidate INTEGER NOT NULL, base INTEGER NOT NULL, devices TEXT NOT NULL, started REAL NOT NULL, observation INTEGER NOT NULL, auto_promote INTEGER NOT NULL)')


def settings(c):
    return Settings(**json.loads((m.one(c,"SELECT value FROM release_settings WHERE key='settings'") or {'value':'{}'})['value']))


def active(c): return m.one(c,'SELECT * FROM rollout WHERE id=1')


def guard(c,old,new):
    if not new: raise ValueError('Empty source rejected')
    cfg=settings(c)
    if old and cfg.guard_enabled:
        delta=(len(new)-len(old))*100/len(old)
        if delta < -cfg.max_drop or delta > cfg.max_growth: raise ValueError(f'Source size anomaly: {len(old)} → {len(new)} ({delta:+.1f}%)')


def source_only(s):
    # Exclude only automatically generated fields. Source metadata and assignments remain compared.
    return {**{k:v for k,v in s.items() if k not in ('sets','sources')},'sources':[{k:v for k,v in x.items() if k not in ('content','sha256')} for x in s['sources']]}


def auto_publish(c):
    a=m.current(c)
    if not a or active(c): return False
    s=m.snapshot(c)
    if source_only(s)!=source_only(m.read_snapshot(a)): return False
    if m.one(c,"SELECT id FROM sources WHERE error!='' OR sha256='' LIMIT 1"): return False
    return m.publish(c,s,'Scheduled source update')['changed']


def backup_now():
    folder=backup_dir(m.DATA); folder.mkdir(mode=0o700,exist_ok=True)
    path=folder/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')+'-'+os.urandom(3).hex()+'.db')
    temp=path.with_suffix('.tmp')
    from .backup_io import snapshot
    import shutil
    local=snapshot(m.DATA)
    try:
        with closing(sqlite3.connect(local)) as dst:
            if dst.execute('PRAGMA quick_check').fetchone()[0]!='ok': raise RuntimeError('Backup integrity check failed')
        fd=os.open(temp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,'wb') as out, local.open('rb') as src:
            shutil.copyfileobj(src,out)
            out.flush(); os.fsync(out.fileno())
        temp.replace(path)
        with m.db(True) as c:
            keep=settings(c).backup_keep; m.audit(c,'backup.created',path.name)
        for p in sorted(folder.glob('*.db'),reverse=True)[keep:]: p.unlink()
        return path.name
    finally:
        temp.unlink(missing_ok=True); local.unlink(missing_ok=True)


def device_revision_id(c,id):
    r=active(c)
    if r and id in json.loads(r['devices']): return r['candidate']
    a=m.one(c,"SELECT r.id FROM revisions r JOIN state s ON s.key='active' AND r.id=CAST(s.value AS INTEGER)")
    return a['id'] if a else None


def device_revision(c,id):
    r=active(c)
    if r and id in json.loads(r['devices']): return m.one(c,'SELECT * FROM revisions WHERE id=?',(r['candidate'],))
    return m.current(c)


def evidence(c,r):
    result=[]
    for id in json.loads(r['devices']):
        d=m.one(c,'SELECT * FROM devices WHERE id=?',(id,))
        if not d: result.append({'id':id,'ready':False}); continue
        v=m.monitor.view(c,d,device_revision(c,id))
        ready=v['state']=='online' and not v['maintenance'] and v.get('ts',0)>=int(r['started']) and time.time()-v.get('ts',0)<max(90,m.monitor.settings(c)['interval']*3) and bool(v['checks']) and all(x['state']=='consistent' and x['receipt']['ts']>=int(r['started']) for x in v['checks'])
        result.append({'id':id,'ready':ready})
    return result


def finish(c,promote):
    r=active(c)
    if not r: m.fail('No active rollout',409)
    if promote:
        if time.time()-r['started']<r['observation'] or not all(v['ready'] for v in evidence(c,r)): m.fail('Observation or provider evidence incomplete',409)
        c.execute("UPDATE state SET value=? WHERE key='active'",(str(r['candidate']),))
    if not promote:
        cfg=settings(c); cfg.auto_publish=False
        c.execute("INSERT OR REPLACE INTO release_settings VALUES('settings',?)",(cfg.model_dump_json(),))
    c.execute('DELETE FROM rollout'); m.audit(c,'rollout.promote' if promote else 'rollout.abort',r['candidate'])


@m.app.get('/api/release81')
def status(_=Depends(m.admin)):
    with m.db() as c:
        r=active(c); return {'settings':settings(c).model_dump(),'rollout':{**r,'devices':json.loads(r['devices']),'evidence':evidence(c,r)} if r else None,'backups':sorted([p.name for p in (backup_dir(m.DATA)).glob('*.db')],reverse=True)}

@m.app.put('/api/release81')
def configure(x:Settings,_=Depends(m.admin)):
    with m.db(True) as c:
        c.execute("INSERT OR REPLACE INTO release_settings VALUES('settings',?)",(x.model_dump_json(),)); m.audit(c,'release.settings','updated')
    return {'ok':True}

@m.app.post('/api/release81/backup')
def backup(_=Depends(m.admin)): return {'file':backup_now()}

@m.app.post('/api/release81/canary')
def canary(x:Canary,_=Depends(m.admin)):
    with m.db(True) as c:
        a=m.current(c); s=m.snapshot(c)
        if not a or active(c): m.fail('Publish baseline first or finish active rollout',409)
        old=m.read_snapshot(a)
        if x.fingerprint!=m.fingerprint(s): m.fail('Draft changed',409)
        if any(s[k]!=old[k] for k in ('devices','groups','policies')): m.fail('Canary requires unchanged device topology and policy configuration',409)
        ds=set(x.devices)
        if len(ds)!=len(x.devices) or not ds < set(s['sets']): m.fail('Select a proper subset of devices')
        for id in ds:
            d=m.one(c,'SELECT * FROM devices WHERE id=?',(id,)); opts=m.one(c,'SELECT * FROM monitor_devices WHERE id=?',(id,)) or {}
            if not d['api_url'] or opts.get('maintenance') or not opts.get('enabled',1): m.fail('Canary devices require enabled API monitoring')
        # Non-MRS IP providers can appear/disappear, requiring local YAML edits.
        for d in s['devices']:
            if d['rule_format']!='mrs' and {k for k,v in s['sets'][d['id']].items() if k.startswith('IP-') and v}!={k for k,v in old['sets'][d['id']].items() if k.startswith('IP-') and v}: m.fail('Provider layout changed; publish manually')
        result=m.publish(c,s,'Canary candidate',activate=False)
        if not result['changed']: m.fail('No changes',409)
        c.execute('INSERT INTO rollout VALUES(1,?,?,?,?,?,?)',(result['revision'],a['id'],json.dumps(sorted(ds)),time.time(),x.observation,int(x.auto_promote)))
        return result

@m.app.post('/api/release81/finish/{action}')
def end(action:str,_=Depends(m.admin)):
    if action not in ('promote','abort'): m.fail('Invalid action')
    with m.db(True) as c: finish(c,action=='promote')
    return {'ok':True}


def tick():
    dt=datetime.now(timezone.utc); today=dt.date().isoformat()
    do_backup=False
    with m.db(True) as c:
        cfg=settings(c); r=active(c)
        if r and time.time()-r['started']>=r['observation']:
            if r['auto_promote'] and all(v['ready'] for v in evidence(c,r)): finish(c,True)
            elif time.time()-r['started']>=r['observation']+300: finish(c,False)
        if cfg.auto_publish and dt.hour==cfg.publish_hour and not active(c):
            last=m.one(c,"SELECT value FROM release_settings WHERE key='last_publish'")
            if not last or last['value']!=today:
                auto_publish(c)
                c.execute("INSERT OR REPLACE INTO release_settings VALUES('last_publish',?)",(today,))
        if cfg.backup_enabled:
            last=m.one(c,"SELECT value FROM release_settings WHERE key='last_backup'")
            do_backup=not last or last['value']!=today
    if do_backup:
        backup_now()
        with m.db(True) as c: c.execute("INSERT OR REPLACE INTO release_settings VALUES('last_backup',?)",(today,))

async def loop():
    while True:
        await asyncio.sleep(30)
        try:
            await asyncio.to_thread(tick)
            await asyncio.to_thread(m.release83.tick)
        except Exception as e:
            import logging
            logging.getLogger(__name__).exception('Release maintenance cycle failed')

import re
@m.app.get('/api/release81/backup/{name}')
def download(name:str,compressed:bool=False,_=Depends(m.admin)):
    if not re.fullmatch(r'\d{8}T\d{6}-[0-9a-f]{6}\.db',name): m.fail('Not found',404)
    p=backup_dir(m.DATA)/name
    if not p.is_file(): m.fail('Not found',404)
    from .backup_io import download as stream_download
    return stream_download(p,name,compressed)

class ServiceProbe(BaseModel):
    device:str
    target:str
    url:str=Field(max_length=1000)

@m.app.post('/api/release81/probe')
async def service_probe(x:ServiceProbe,_=Depends(m.admin)):
    from urllib.parse import urlsplit,quote
    if not m.network.probe_allowed(x.url):m.fail('HTTPS probe host not approved; configure PROBE_ALLOWED_HOSTS')
    d=await asyncio.to_thread(m.proxy.device,x.device)
    known=await m.proxy.groups(d)
    if x.target not in known: m.fail('Unknown target')
    try:
        r=await m.call(d,'GET','/proxies/'+m.proxy.segment(x.target)+'/delay?url='+quote(x.url,safe='')+'&timeout=5000')
        delay=m.monitor.numeric(r.get('delay'))
        return {'delay':delay or None,'ok':bool(delay)}
    except Exception as e: return {'ok':False,'error':m.api_error(e)}
