"""Maintenance and quality history, with no schema changes to existing backups."""
import json,time
from fastapi import Depends
from pydantic import BaseModel,Field
from . import main as m

class Retention(BaseModel):
    enabled:bool=False
    keep:int=Field(50,ge=2,le=1000)

def settings(c):
    row=m.one(c,"SELECT value FROM release_settings WHERE key='retention'")
    return Retention(**json.loads(row['value'])) if row else Retention()

def prune(c,keep):
    protected={r['id'] for r in m.rows(c,'SELECT id FROM revisions ORDER BY id DESC LIMIT ?',(keep,))}
    active=m.current(c)
    if active: protected.add(active['id'])
    rollout=m.release81.active(c)
    if rollout: protected.update((rollout['base'],rollout['candidate']))
    ids=[r['id'] for r in m.rows(c,'SELECT id FROM revisions') if r['id'] not in protected]
    for id in ids:
        c.execute('DELETE FROM artifacts WHERE revision_id=?',(id,))
        c.execute('DELETE FROM revisions WHERE id=?',(id,))
    if ids: m.audit(c,'retention.prune',f'{len(ids)} revisions')
    return len(ids)

def tick():
    with m.db(True) as c:
        cfg=settings(c)
        if cfg.enabled: prune(c,cfg.keep)

@m.app.get('/api/maintenance83')
def status(_=Depends(m.admin)):
    with m.db() as c:
        return {'settings':settings(c).model_dump(),'revisions':m.one(c,'SELECT count(*) AS n FROM revisions')['n'],'artifact_bytes':m.one(c,'SELECT coalesce(sum(length(content)),0) AS n FROM artifacts')['n'],'safety':m.restore.status(None)['safety']}

@m.app.put('/api/maintenance83')
def configure(x:Retention,_=Depends(m.admin)):
    with m.db(True) as c:
        c.execute("INSERT OR REPLACE INTO release_settings VALUES('retention',?)",(x.model_dump_json(),)); m.audit(c,'retention.settings','updated')
    return {'ok':True}

@m.app.post('/api/maintenance83/prune')
def cleanup(_=Depends(m.admin)):
    with m.db(True) as c: return {'removed':prune(c,settings(c).keep)}

@m.app.delete('/api/maintenance83/safety/{name}')
def delete_safety(name:str,_=Depends(m.admin)):
    if not name.startswith('before-') or not m.restore.NAME.fullmatch(name[7:]): m.fail('Not found',404)
    with m.restore.LOCK:
        if (m.restore.folder()/'pending.db').exists(): m.fail('Restore pending',409)
        p=m.restore.folder()/name
        if not p.is_file(): m.fail('Not found',404)
        p.unlink()
    with m.db(True) as c: m.audit(c,'backup.safety.delete',name)
    return {'ok':True}

@m.app.delete('/api/routing-policies/{id}')
def delete_policy(id:str,_=Depends(m.admin)):
    if id in m.POLICIES: m.fail('Built-in policy cannot be removed',409)
    with m.db(True) as c:
        if m.release81.active(c): m.fail('Finish active canary first',409)
        if not m.one(c,'SELECT id FROM routing_policies WHERE id=?',(id,)): m.fail('Unknown policy',404)
        if m.one(c,'SELECT id FROM rules WHERE policy=?',(id,)): m.fail('Policy is assigned to rules',409)
        for src in m.rows(c,'SELECT policy,assignments FROM sources'):
            if src['policy']==id or any(a['policy']==id for a in json.loads(src['assignments'])): m.fail('Policy is assigned to sources',409)
        c.execute('DELETE FROM routing_policies WHERE id=?',(id,)); m.audit(c,'routing_policy.delete',id)
    return {'ok':True}

class Copy(BaseModel):
    source:str
    target:str
    fingerprint:str
    include_fqdn:bool=True
    include_sources:bool=True

@m.app.post('/api/matrix/copy')
def copy(x:Copy,_=Depends(m.admin)):
    with m.db(True) as c:
        if m.fingerprint(m.snapshot(c))!=x.fingerprint: m.fail('Draft changed',409)
        a=m.one(c,'SELECT * FROM devices WHERE id=?',(x.source,)); b=m.one(c,'SELECT * FROM devices WHERE id=?',(x.target,))
        if not a or not b or a['id']==b['id']: m.fail('Choose two different devices')
        count=0
        for src in m.rows(c,'SELECT * FROM sources') if x.include_sources else []:
            effective=m.effective_source(src,a); policy=effective['policy'] if effective else 'NONE'
            if src['scope']=='device' and src['scope_id']==b['id']:
                if policy=='NONE': m.fail('Target has a device-specific base assignment; edit it first',409)
                c.execute('UPDATE sources SET policy=? WHERE id=?',(policy,src['id']))
            else:
                assignments=[v for v in json.loads(src['assignments']) if not (v['scope']=='device' and v['scope_id']==b['id'])]
                assignments.append({'scope':'device','scope_id':b['id'],'policy':policy})
                c.execute('UPDATE sources SET assignments=? WHERE id=?',(json.dumps(sorted(assignments,key=lambda v:(v['scope'],v['scope_id'])),ensure_ascii=False),src['id']))
            count+=1
        if x.include_fqdn:
            for (kind,domain),rules in m.fqdn.grouped(c).items():
                effective=m.fqdn.effective(rules,a)
                if effective or m.fqdn.effective(rules,b):
                    m.fqdn.device_assignment(c,kind,domain,b['id'],effective['policy'] if effective else 'NONE'); count+=1
        m.audit(c,'matrix.copy',f'{x.source} → {x.target}: {count}')
    return {'count':count}

