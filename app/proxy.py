"""Current proxy reachability and active connections; no historical quality or switching."""
import asyncio, time
from urllib.parse import quote
from fastapi import Depends
from pydantic import BaseModel, Field
from . import main as m, monitor

TEST_URL='https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204'

def init(c):
    c.execute('CREATE TABLE IF NOT EXISTS proxy_samples(device TEXT REFERENCES devices(id) ON DELETE CASCADE,node TEXT,ts INTEGER,delay REAL,PRIMARY KEY(device,node,ts))')
    c.execute('CREATE TABLE IF NOT EXISTS proxy_auto_samples(device TEXT REFERENCES devices(id) ON DELETE CASCADE,grp TEXT,node TEXT,ts INTEGER,delay REAL,PRIMARY KEY(device,grp,node,ts))')
    c.execute('CREATE TABLE IF NOT EXISTS proxy_switches(id INTEGER PRIMARY KEY,device TEXT REFERENCES devices(id) ON DELETE CASCADE,grp TEXT,previous TEXT,target TEXT,ts INTEGER)')
    c.execute('CREATE TABLE IF NOT EXISTS proxy_policies(device TEXT REFERENCES devices(id) ON DELETE CASCADE,grp TEXT,enabled INTEGER,preferred TEXT,reserves TEXT,failures INTEGER,cooldown INTEGER,PRIMARY KEY(device,grp))')

def segment(x):
    if not x or len(x)>512 or x in ('.','..') or '/' in x or '\\' in x or any(ord(a)<32 for a in x): m.fail('Unsupported name')
    return quote(x,safe='')

def device(id,automatic=False):
    with m.db() as c:
        d=m.one(c,'SELECT * FROM devices WHERE id=?',(id,)); o=m.one(c,'SELECT * FROM monitor_devices WHERE id=?',(id,)) or {}
    if not d or not d['api_url']: m.fail('API not configured',404)
    if automatic and (o.get('maintenance') or not o.get('enabled',1)): return None
    return d

async def groups(d):
    r=await m.call(d,'GET','/proxies'); return r.get('proxies',{})

async def probe(d,node,known=None):
    path='/proxies/'+segment(node)
    if known is None: known=await groups(d)
    if node not in known: m.fail('Unknown node')
    try:
        r=await m.call(d,'GET',path+'/delay?url='+TEST_URL+'&timeout=5000'); delay=monitor.numeric(r.get('delay'))
        if not delay: delay=None
    except Exception: delay=None
    def save(c):
        c.execute('DELETE FROM proxy_samples WHERE device=? AND node=?',(d['id'],node))
        c.execute('INSERT OR REPLACE INTO proxy_samples VALUES(?,?,?,?)',(d['id'],node,int(time.time()),delay))
    await asyncio.to_thread(m.db_work,True,save)
    return delay

async def sample_targets():
    # Only configured standalone targets, never switch them. Skip disabled/maintenance devices.
    ds=await asyncio.to_thread(m.db_work,False,lambda c:m.rows(c,"SELECT d.* FROM devices d LEFT JOIN monitor_devices o ON o.id=d.id WHERE d.api_url<>'' AND coalesce(o.enabled,1)=1 AND coalesce(o.maintenance,0)=0"))
    sem=asyncio.Semaphore(5)
    async def run(d):
        async with sem:
            live=monitor.LIVE.get(d['id'],{})
            if live.get('state')!='online': return
            targets=live.get('targets',{})
            names={m.policy_target(p,d) for p in ('PROXY','BYEDPI','CLOUDFLARE')}
            names={n for n in names if targets.get(n,{}).get('kind')=='proxy' and targets[n]['type'].lower() not in ('direct','reject','rejectdrop','pass','compatible')}
            if not names: return
            try: known=await groups(d)
            except Exception: return
            for n in names:
                if n in known and not isinstance(known[n].get('all'),list):
                    await probe(d,n,known)
    await asyncio.gather(*(run(d) for d in ds))

async def loop():
    while True:
        try:
            await sample_targets()
            await asyncio.to_thread(m.db_work,True,lambda c:c.execute('DELETE FROM proxy_samples WHERE ts<?',(int(time.time())-600,)))
        except asyncio.CancelledError: raise
        except Exception:
            import logging; logging.getLogger(__name__).exception('Proxy cycle failed')
        await asyncio.sleep(60)

@m.app.get('/api/proxy/connections/{id}')
async def connections(id:str,_=Depends(m.admin)):
    d=await asyncio.to_thread(device,id); r=await m.call(d,'GET','/connections'); return {'connections':r.get('connections',[])[:2000]}

class Close(BaseModel):
    ids:list[str]=Field(min_length=1,max_length=100)
@m.app.post('/api/proxy/connections/{id}/close')
async def close(id:str,x:Close,_=Depends(m.admin)):
    d=await asyncio.to_thread(device,id); result=[]
    for i in x.ids:
        try: await m.call(d,'DELETE','/connections/'+segment(i)); result.append({'id':i,'ok':True})
        except Exception as e: result.append({'id':i,'ok':False,'error':m.api_error(e)})
    await asyncio.to_thread(m.db_work,True,lambda c:m.audit(c,'connections.close',f'{id}: {sum(r["ok"] for r in result)}/{len(result)}'))
    return result
