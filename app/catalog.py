"""Bounded GitHub tree discovery; no credentials sent to arbitrary hosts."""
import json, os, re
import httpx

ROOT = 'https://api.github.com/repos/MetaCubeX/meta-rules-dat/git/trees/'
NAME = re.compile(r'[a-zA-Z0-9_@.-]{1,120}\.(mrs|yaml|txt)')
FALLBACK = {'domain': ('google','youtube','telegram','github','category-ads-all','cn'), 'ipcidr': ('ru','cn','telegram','private','us')}

def proxy_options():
    proxy = os.getenv('SOURCE_HTTPS_PROXY','').strip()
    return {'proxy': proxy} if proxy else {}

def fetch(behavior):
    directory = 'geosite' if behavior == 'domain' else 'geoip'
    headers = {'Accept':'application/vnd.github+json','User-Agent':'Mihomo-Manager/0.5.1'}
    token = os.getenv('GITHUB_TOKEN','').strip()
    if token: headers['Authorization'] = 'Bearer '+token
    with httpx.Client(timeout=12, follow_redirects=False, trust_env=False, **proxy_options()) as client:
        def tree(ref):
            with client.stream('GET', ROOT+ref, headers=headers) as response:
                response.raise_for_status()
                data = bytearray()
                for chunk in response.iter_bytes():
                    data.extend(chunk)
                    if len(data)>16*1024*1024: raise ValueError('Catalog response too large')
            obj=json.loads(data)
            if obj.get('truncated'): raise ValueError('GitHub tree truncated')
            return obj['tree']
        def child(entries, name):
            for item in entries:
                if item.get('path')==name and item.get('type')=='tree' and re.fullmatch('[a-f0-9]{40}',item.get('sha','')): return item['sha']
            raise ValueError('Directory missing: '+name)
        entries=tree(child(tree(child(tree('meta'),'geo')),directory))
        names=sorted({x['path'] for x in entries if x.get('type')=='blob' and NAME.fullmatch(x.get('path',''))})
        if not names: raise ValueError('Empty catalog')
        return names

def diagnostic(exc):
    if isinstance(exc,httpx.HTTPStatusError):
        r=exc.response
        remaining=r.headers.get('x-ratelimit-remaining','')
        return f'GitHub HTTP {r.status_code}' + (' (rate limit exhausted)' if remaining=='0' else '')
    if isinstance(exc,ValueError) and not isinstance(exc,json.JSONDecodeError):
        # Only locally generated messages, never proxy configuration or remote content.
        if str(exc) in ('Catalog response too large','GitHub tree truncated','Empty catalog','Directory missing: geo','Directory missing: geosite','Directory missing: geoip'): return str(exc)
    return type(exc).__name__
