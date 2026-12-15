"""Logical FQDN groups over the legacy scope rows (backup/revision compatible)."""
from fastapi import Depends
from pydantic import BaseModel, Field
from . import main as m

SCOPES = {'global': 0, 'group': 1, 'device': 2}

def effective(rules, device):
    return max((r for r in rules if r['scope']=='global' or
                (r['scope']=='group' and r['scope_id']==device['group_id']) or
                (r['scope']=='device' and r['scope_id']==device['id'])),
               key=lambda r: SCOPES[r['scope']], default=None)

def grouped(c):
    result={}
    for r in m.rows(c,'SELECT * FROM rules ORDER BY id'):
        result.setdefault((r['kind'],r['domain']),[]).append(r)
    return result

class Assignment(BaseModel):
    scope:str
    scope_id:str=''
    policy:str
    note:str=Field(default='',max_length=500)

class Edit(BaseModel):
    kind:str
    domain:str
    old_kind:str|None=None
    old_domain:str|None=None
    assignments:list[Assignment]=Field(max_length=10000)
    fingerprint:str=Field(min_length=64,max_length=64)

def validate_key(kind,domain):
    if kind not in m.TYPES: m.fail('Invalid rule type')
    return kind,m.domain_normal(kind,domain)

def device_assignment(c,kind,domain,device,policy):
    # Caller validates policy, target and logical key. Preserve existing comments.
    if not policy:
        c.execute("DELETE FROM rules WHERE kind=? AND domain=? AND scope='device' AND scope_id=?",(kind,domain,device))
    else:
        c.execute("INSERT INTO rules(kind,domain,policy,scope,scope_id,note) VALUES(?,?,?,'device',?,'') ON CONFLICT(kind,domain,scope,scope_id) DO UPDATE SET policy=excluded.policy WHERE policy<>excluded.policy",(kind,domain,policy,device))

@m.app.put('/api/fqdn/assignments')
def replace(x:Edit,_=Depends(m.admin)):
    with m.db(True) as c:
        if m.fingerprint(m.snapshot(c))!=x.fingerprint: m.fail('Draft changed; refresh FQDN rules',409)
        key=validate_key(x.kind,x.domain)
        if (x.old_kind is None)!=(x.old_domain is None): m.fail('Incomplete original rule key')
        old=validate_key(x.old_kind,x.old_domain) if x.old_kind is not None else None
        existing=m.rows(c,'SELECT * FROM rules WHERE kind=? AND domain=? ORDER BY id',old) if old else []
        if old and not existing: m.fail('FQDN rule not found',404)
        if old!=key and m.one(c,'SELECT id FROM rules WHERE kind=? AND domain=?',key): m.fail('FQDN already exists; edit its assignments',409)
        if not old and not x.assignments: m.fail('Select at least one assignment')
        entries={}
        for a in x.assignments:
            v=m.normalize(c,m.Rule(kind=key[0],domain=key[1],policy=a.policy,scope=a.scope,scope_id=a.scope_id,note=a.note))
            scope=(v[3],v[4])
            if scope in entries: m.fail('Duplicate assignment')
            entries[scope]=v
        previous={(r['scope'],r['scope_id']):r for r in existing}
        changed=False
        for scope,r in previous.items():
            if scope not in entries:
                c.execute('DELETE FROM rules WHERE id=?',(r['id'],)); changed=True
        for scope,v in entries.items():
            r=previous.get(scope)
            if r:
                if tuple(r[k] for k in ('kind','domain','policy','scope','scope_id','note'))!=v:
                    c.execute('UPDATE rules SET kind=?,domain=?,policy=?,scope=?,scope_id=?,note=? WHERE id=?',(*v,r['id'])); changed=True
            else:
                c.execute('INSERT INTO rules(kind,domain,policy,scope,scope_id,note) VALUES(?,?,?,?,?,?)',v); changed=True
        if changed: m.audit(c,'fqdn.assignments',f'{key[0]} {key[1]}: {len(entries)} assignments')
        return {'ok':True,'changed':changed}
