"""Optional live traffic stream. No redirects or environment proxy for API credentials."""
import asyncio, json, time, math
from websockets.asyncio.client import connect
from . import main as m

LIVE={}
class DirectConnect(connect):
    def process_redirect(self, exc):
        return exc

def decode(message):
    x=json.loads(message)
    if not isinstance(x,dict): return None
    values=[x.get('down'),x.get('up')]
    if any(isinstance(v,bool) or not isinstance(v,(int,float)) or v<0 or v>=2**63 or not math.isfinite(v) for v in values): return None
    return {'download':values[0],'upload':values[1],'at':time.monotonic()}

async def stream(d):
    if not m.network.management_allowed(d['api_url']): return
    id=d['id']; backoff=5
    url=('wss' if d['api_url'].startswith('https:') else 'ws')+d['api_url'][d['api_url'].index(':'):].rstrip('/')+'/traffic'
    try:
        while True:
            try:
                async with DirectConnect(url,additional_headers={'Authorization':'Bearer '+m.dec(d['api_secret'])},proxy=None,open_timeout=5,close_timeout=2,max_size=65536,max_queue=4) as ws:
                    while True:
                        msg=await asyncio.wait_for(ws.recv(),timeout=15)
                        try: v=decode(msg)
                        except (ValueError,TypeError,OverflowError): continue
                        if v: LIVE[id]=v; backoff=5
            except asyncio.CancelledError: raise
            except Exception:
                LIVE.pop(id,None); await asyncio.sleep(backoff); backoff=min(backoff*2,60)
    finally: LIVE.pop(id,None)

class Streams:
    def __init__(self): self.tasks={}
    async def reconcile(self,ds):
        wanted={d['id']:d for d in ds}
        for id,(key,task) in list(self.tasks.items()):
            d=wanted.get(id)
            if not d or key!=(d['api_url'],d['api_secret']) or task.done():
                task.cancel(); await asyncio.gather(task,return_exceptions=True); self.tasks.pop(id)
        for id,d in wanted.items():
            if id not in self.tasks: self.tasks[id]=((d['api_url'],d['api_secret']),asyncio.create_task(stream(d)))
    async def close(self): await self.reconcile([])
