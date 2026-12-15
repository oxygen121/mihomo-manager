"""Bounded external rule ingestion. Fetches are separate from publication."""
import ipaddress, re, tempfile, subprocess, os
from pathlib import Path
from urllib.parse import urlsplit
import httpx, yaml
from . import compiler, network
from .catalog import proxy_options

class RuleLoader(yaml.SafeLoader):
    def compose_node(self,parent,index):
        if self.check_event(yaml.AliasEvent):raise ValueError('YAML aliases are not supported')
        if getattr(self,'depth',0)>=12:raise ValueError('YAML nesting limit exceeded')
        self.depth=getattr(self,'depth',0)+1
        try:return super().compose_node(parent,index)
        finally:self.depth-=1

EMPTY_IP="0.0.0.0/32"  # Reserved operational placeholder; not a true empty MRS.
LIMIT=16*1024*1024
MAX_RULES=500000
BASE='https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/'

def fetch(url,behavior,fmt):
    if not network.source_allowed(url):raise ValueError('Source host is not approved')
    with httpx.Client(timeout=30,follow_redirects=False,trust_env=False,**proxy_options()) as client:
        with client.stream('GET',url) as r:
            r.raise_for_status(); data=bytearray()
            for chunk in r.iter_bytes():
                data.extend(chunk)
                if len(data)>LIMIT: raise ValueError('Source exceeds 16 MiB')
    return parse(bytes(data),behavior,fmt)

def parse(data,behavior,fmt):
    if fmt=='mrs':
        binary=compiler.executable()
        if not binary or not data.startswith(b'\x28\xb5\x2f\xfd'): raise ValueError('Invalid MRS or compiler unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            a,b=Path(tmp)/'input.mrs',Path(tmp)/'output.txt'; a.write_bytes(data)
            r=subprocess.run([binary,'convert-ruleset',behavior,'mrs',str(a),str(b)],capture_output=True,timeout=60)
            if r.returncode or not b.is_file() or b.stat().st_size>64*1024*1024: raise ValueError('MRS decode failed or too large')
            lines=b.read_text().splitlines()
    elif fmt=='yaml':
        obj=yaml.load(data,Loader=RuleLoader); lines=obj.get('payload') if isinstance(obj,dict) else None
    else: lines=data.decode('utf-8-sig').splitlines()
    if not isinstance(lines,list) or len(lines)>MAX_RULES: raise ValueError('Invalid payload or too many rules')
    out=set()
    for value in lines:
        if not isinstance(value,str): raise ValueError('Non-string rule')
        v=value.strip().lower()
        if not v or v.startswith('#'): continue
        if behavior=='ipcidr': out.add(str(ipaddress.ip_network(v,strict=False)))
        else:
            if v.startswith('.'): v='+'+v
            prefix='+.' if v.startswith('+.') else ''; name=v[len(prefix):].rstrip('.')
            name=name.encode('idna').decode('ascii')
            if len(name)>253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',x) for x in name.split('.')): raise ValueError('Unsupported domain in source')
            out.add(prefix+name)
    if not out: raise ValueError('Empty source; previous data retained')
    return sorted(out)

def ip_mrs(items):
    binary=compiler.executable()
    if not binary: raise compiler.CompileError('Mihomo compiler unavailable')
    with tempfile.TemporaryDirectory() as tmp:
        a,b,d=[Path(tmp)/x for x in ('input.yaml','output.mrs','decoded.txt')]
        a.write_bytes(compiler.yaml_bytes(items))
        for args in [('yaml',a,b),('mrs',b,d)]:
            r=subprocess.run([binary,'convert-ruleset','ipcidr',args[0],str(args[1]),str(args[2])],capture_output=True,timeout=60)
            if r.returncode or not args[2].is_file(): raise compiler.CompileError('IP MRS conversion failed')
        def canonical(values):
            nets=[ipaddress.ip_network(x) for x in values]
            return {str(n) for v in (4,6) for n in ipaddress.collapse_addresses(x for x in nets if x.version==v)}
        if canonical(items)!=canonical(d.read_text().splitlines()): raise compiler.CompileError('IP MRS round-trip mismatch')
        return b.read_bytes()
