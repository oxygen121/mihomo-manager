"""Compile domain rule sets with the official Mihomo CLI; no shell involved."""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
import yaml

EMPTY_DOMAIN = 'mihomo-manager-empty.invalid'
FORMATS = {'yaml': 'yaml', 'text': 'txt', 'mrs': 'mrs'}

class CompileError(Exception):
    pass

def executable():
    return shutil.which(os.getenv('MIHOMO_BIN', 'mihomo'))

def domain_rules(items):
    result = []
    for item in items:
        kind, value = item.split(',', 1)
        if kind not in ('DOMAIN', 'DOMAIN-SUFFIX'):
            raise CompileError(f'{kind} is not supported by domain providers: {value}')
        result.append(('+.' if kind == 'DOMAIN-SUFFIX' else '') + value)
    return sorted(set(result))

def yaml_bytes(items):
    return yaml.safe_dump({'payload': items}, allow_unicode=True, sort_keys=False).encode()

def text_bytes(domains):
    return ('\n'.join(domains) + ('\n' if domains else '')).encode()

def compile_mrs(domains):
    binary = executable()
    if not binary:
        raise CompileError('Mihomo compiler not installed')
    # Mihomo cannot serialize an empty domain trie. Use one reserved exact
    # name (not a suffix); metadata still reports zero configured rules.
    with tempfile.TemporaryDirectory(prefix='mm-compile-') as tmp:
        source, target = Path(tmp)/'rules.yaml', Path(tmp)/'rules.mrs'
        source.write_bytes(yaml_bytes(domains or [EMPTY_DOMAIN]))
        try:
            r = subprocess.run([binary, 'convert-ruleset', 'domain', 'yaml', str(source), str(target)],
                               cwd=tmp, capture_output=True, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise CompileError('Mihomo compiler failed: '+type(e).__name__) from e
        if r.returncode or not target.is_file() or not target.stat().st_size:
            raise CompileError('Mihomo conversion failed: '+(r.stderr+r.stdout).decode(errors='replace')[-600:])
        data = target.read_bytes()
        if not data.startswith(b'\x28\xb5\x2f\xfd'):
            raise CompileError('Compiler output is not a Zstandard MRS stream')
        # Verify the generated binary using Mihomo's reverse converter, not just its magic.
        decoded = Path(tmp)/'decoded.txt'
        try:
            r = subprocess.run([binary, 'convert-ruleset', 'domain', 'mrs', str(target), str(decoded)],
                               cwd=tmp, capture_output=True, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise CompileError('MRS verification failed: '+type(e).__name__) from e
        if r.returncode or not decoded.is_file() or not decoded.stat().st_size:
            raise CompileError('Mihomo could not read generated MRS')
        def expanded(values):
            out=set()
            for v in values:
                if v.startswith('+.'): out.update((v[2:],v[1:]))
                else: out.add(v)
            return out
        actual=decoded.read_text(encoding='utf-8').splitlines()
        if expanded(actual)!=expanded(domains or [EMPTY_DOMAIN]):
            raise CompileError('MRS round-trip changed domain rules')
        return data


def decode_mrs(data):
    binary=executable()
    if not binary: raise CompileError('Mihomo compiler not installed')
    if not data.startswith(b'\x28\xb5\x2f\xfd') or len(data)>1024*1024:
        raise CompileError('Expected domain MRS file, maximum 1 MiB')
    with tempfile.TemporaryDirectory(prefix='mm-import-') as tmp:
        source,target=Path(tmp)/'rules.mrs',Path(tmp)/'decoded.txt'
        source.write_bytes(data)
        try:
            r=subprocess.run([binary,'convert-ruleset','domain','mrs',str(source),str(target)],cwd=tmp,capture_output=True,timeout=30,check=False)
        except (OSError,subprocess.TimeoutExpired) as e: raise CompileError('MRS decode failed: '+type(e).__name__) from e
        if r.returncode or not target.is_file() or target.stat().st_size>4*1024*1024:
            raise CompileError('Cannot decode domain MRS (invalid or too large)')
        try: lines=target.read_text(encoding='utf-8').splitlines()
        except UnicodeError as e: raise CompileError('Invalid decoded domain list') from e
    if len(lines)>10000: raise CompileError('Maximum 10000 imported rules')
    out=[]
    for line in lines:
        if line==EMPTY_DOMAIN: continue
        if line.startswith('+.'): kind,value='DOMAIN-SUFFIX',line[2:]
        else: kind,value='DOMAIN',line
        if not value or value.startswith('.') or '*' in value or '+' in value:
            raise CompileError('Unsupported domain wildcard: '+line[:253])
        out.append((kind,value))
    return out
