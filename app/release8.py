"""Routing policy catalogue and atomic matrix edits."""
import json,re
from fastapi import Depends
from pydantic import BaseModel, Field
from . import main as m

class Policy(BaseModel):
    id:str=Field(min_length=1,max_length=32)
    name:str=Field(min_length=1,max_length=100)
    target:str=Field(min_length=1,max_length=100)
    priority:int=Field(ge=0,le=10000)
    color:str='#60a5fa'
    targets:dict[str,str]=Field(default_factory=dict)

def valid_target(t):
    return bool(t.strip()) and ',' not in t and not any(ord(c)<32 or ord(c)==127 for c in t) and len(t)<=100

@m.app.put('/api/routing-policies')
def save_policy(x:Policy,_=Depends(m.admin)):
    if not re.fullmatch(r'[A-Z][A-Z0-9_]{0,31}',x.id) or x.id in ('NONE','BYDPI'): m.fail('Invalid stable policy ID')
    if not x.name.strip() or not re.fullmatch(r'#[0-9a-fA-F]{6}',x.color) or not valid_target(x.target) or any(not valid_target(t) for t in x.targets.values()): m.fail('Invalid target or color')
    if x.id in ('DIRECT','REJECT') and (x.target!=x.id or x.targets): m.fail('Built-in action cannot be redirected')
    with m.db(True) as c:
        if not set(x.targets)<={d['id'] for d in m.rows(c,'SELECT id FROM devices')}: m.fail('Unknown device')
        if x.id in m.POLICIES:
            # Existing targets are edited in router settings, as before.
            old=next(p for p in m.policy_catalog(c) if p['id']==x.id)
            if x.targets: m.fail('Edit existing device targets in router settings')
            if x.target!=old['target']: m.fail('Edit existing targets in router settings')
        if any(p['priority']==x.priority and p['id']!=x.id for p in m.policy_catalog(c)): m.fail('Priority already used')
        if len(m.policy_catalog(c))>=32 and x.id not in m.policy_ids(c): m.fail('Maximum 32 policies')
        c.execute('INSERT INTO routing_policies VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,target=excluded.target,priority=excluded.priority,color=excluded.color,targets=excluded.targets',(x.id,x.name.strip(),x.target.strip(),x.priority,x.color,json.dumps(x.targets,sort_keys=True)))
        m.audit(c,'routing_policy.save',x.id)
    return {'ok':True}

class Cell(BaseModel):
    source:str=''; device:str; policy:str
    rule_kind:str|None=None
    domain:str|None=None
class MatrixBatch(BaseModel):
    cells:list[Cell]=Field(min_length=1,max_length=2000)
    fingerprint:str

@m.app.post('/api/matrix')
def matrix(x:MatrixBatch,_=Depends(m.admin)):
    with m.db(True) as c:
        if m.fingerprint(m.snapshot(c))!=x.fingerprint: m.fail('Draft changed; refresh matrix',409)
        devices={d['id'] for d in m.rows(c,'SELECT id FROM devices')}; ids=set(m.policy_ids(c)); seen=set(); updated={}
        fqdn_cells=[]
        for cell in x.cells:
            if cell.rule_kind is not None or cell.domain is not None:
                if cell.source or cell.rule_kind is None or cell.domain is None: m.fail('Invalid FQDN cell')
                kind,domain=m.fqdn.validate_key(cell.rule_kind,cell.domain)
                key=('fqdn',kind,domain,cell.device)
                if key in seen or cell.device not in devices or cell.policy not in ids|{'NONE',''}: m.fail('Invalid or duplicate cell')
                if not m.one(c,'SELECT id FROM rules WHERE kind=? AND domain=?',(kind,domain)): m.fail('FQDN not found',404)
                seen.add(key); fqdn_cells.append((kind,domain,cell.device,cell.policy)); continue
            key=('source',cell.source,cell.device)
            if key in seen or cell.device not in devices or cell.policy not in ids|{'NONE',''}: m.fail('Invalid or duplicate cell')
            seen.add(key)
            src=updated.get(cell.source) or m.one(c,'SELECT * FROM sources WHERE id=?',(cell.source,))
            if not src: m.fail('Source not found',404)
            if src['scope']=='device' and src['scope_id']==cell.device:
                if cell.policy not in ids: m.fail('Change base assignment using source editor')
                src['policy']=cell.policy
            else:
                a=[v for v in json.loads(src['assignments']) if not (v['scope']=='device' and v['scope_id']==cell.device)]
                if cell.policy: a.append({'scope':'device','scope_id':cell.device,'policy':cell.policy})
                src['assignments']=json.dumps(sorted(a,key=lambda v:(v['scope'],v['scope_id'])),ensure_ascii=False)
            updated[cell.source]=src
        for args in fqdn_cells: m.fqdn.device_assignment(c,*args)
        for id,src in updated.items(): c.execute('UPDATE sources SET policy=?,assignments=? WHERE id=?',(src['policy'],src['assignments'],id))
        m.audit(c,'matrix.edit',f'{len(seen)} cells')
    return {'ok':True}
