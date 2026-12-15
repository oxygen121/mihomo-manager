"""Stage a validated backup; apply exclusively at next single-worker startup."""
import os, re, sqlite3, tempfile, threading, shutil, hashlib, gzip, zlib
from contextlib import closing
from datetime import datetime, timezone
from fastapi import Depends, Request
from . import main as m
from .storage import backup_dir

from .backup_io import limit_bytes,expand,download as stream_download,CHUNK
UPLOAD_LOCK=threading.Lock()
LOCK=threading.Lock()
NAME=re.compile(r'\d{8}T\d{6}-[0-9a-f]{6}\.db')
def folder():
    p=m.DATA/'restore'; p.mkdir(mode=0o700,exist_ok=True); return p

def cleanup_temporary():
    # At exclusive single-worker startup only: incomplete transient files from a crash.
    for directory,patterns in ((folder(),('upload-*','expanded-*')),(m.DATA/'backups',('.download-*.tmp',))):
        for pattern in patterns:
            for path in directory.glob(pattern):
                if path.is_file(): path.unlink(missing_ok=True)

def schema(c):
    # Compare definitions as well as columns. table_info alone omits generated
    # columns and cannot detect changed constraints or injected indexes.
    result={}
    for kind,name,table,sql in c.execute("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name!='sqlite_sequence' AND NOT (type='index' AND sql IS NULL AND name GLOB 'sqlite_autoindex_*')"):
        if kind!='table' or not re.fullmatch(r'[a-z_]+',name) or not sql:
            raise ValueError('Unsupported schema objects')
        result[name]=(sql.strip(), tuple(tuple(r) for r in c.execute('PRAGMA table_xinfo('+name+')')))
    return result

def validate(path):
    if path.stat().st_size>limit_bytes(): raise ValueError('Backup exceeds BACKUP_MAX_MIB')
    with path.open('rb') as f:
        if f.read(16)!=b'SQLite format 3\x00': raise ValueError('Not a SQLite database')
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as c, closing(sqlite3.connect(m.DATA/'manager.db')) as live:
        c.execute('PRAGMA trusted_schema=OFF')
        c.execute('PRAGMA query_only=ON')
        if c.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]: raise ValueError('Integrity check failed')
        if c.execute('PRAGMA foreign_key_check').fetchone(): raise ValueError('Foreign key check failed')
        # Only the current application schema; reject executable schema objects and extra tables.
        if c.execute("SELECT 1 FROM sqlite_master WHERE type IN ('trigger','view') OR (type='table' AND sql LIKE 'CREATE VIRTUAL TABLE%')").fetchone(): raise ValueError('Unsupported schema objects')
        actual,expected=schema(c),schema(live)
        auth_tables={'auth_users','auth_sessions','auth_settings','auth_flow','auth_profiles'}
        if actual not in (expected,{k:v for k,v in expected.items() if k!='auth_profiles'},{k:v for k,v in expected.items() if k not in auth_tables}): raise ValueError('Incompatible database schema')
        if 'auth_settings' in actual:
            import json
            for (raw,) in c.execute("SELECT value FROM auth_settings WHERE key='config'"):
                secret=json.loads(raw).get('client_secret')
                if secret:
                    try: m.dec(secret)
                    except Exception: raise ValueError('SECRET_KEY does not match OIDC backup') from None
        if not c.execute("SELECT 1 FROM state WHERE key='migration_084'").fetchone():
            import json
            if c.execute("SELECT 1 FROM routing_policies WHERE id='BYEDPI'").fetchone() or any(any(p['id']=='BYEDPI' for p in json.loads(raw).get('policies',[])) for (raw,) in c.execute('SELECT snapshot FROM revisions')):
                raise ValueError('Custom BYEDPI ID conflicts with v0.8.4 migration')
        for (secret,) in c.execute('SELECT api_secret FROM devices'):
            if secret:
                try: m.dec(secret)
                except Exception: raise ValueError('SECRET_KEY does not match backup') from None
        if c.execute("SELECT 1 FROM state WHERE key='active' AND NOT EXISTS(SELECT 1 FROM revisions WHERE id=CAST(state.value AS INTEGER))").fetchone(): raise ValueError('Invalid active revision')
        # Verify all published artifacts, including historical revisions, without
        # loading the entire database (or even a large individual BLOB) into RAM.
        for rowid,expected in c.execute('SELECT rowid,sha256 FROM artifacts'):
            digest=hashlib.sha256()
            with c.blobopen('artifacts','content',rowid,readonly=True) as blob:
                while chunk:=blob.read(CHUNK): digest.update(chunk)
            if digest.hexdigest()!=expected: raise ValueError('Published artifact SHA-256 mismatch')
        return {'devices':c.execute('SELECT count(*) FROM devices').fetchone()[0],'revisions':c.execute('SELECT count(*) FROM revisions').fetchone()[0]}

def stage(path):
    with LOCK:
        p=folder()/'pending.db'
        if p.exists(): m.fail('A restore is already staged; cancel it first',409)
        try: info=validate(path)
        except ValueError as e: m.fail(str(e),400)
        except (sqlite3.Error,OSError): m.fail('Invalid or unreadable backup',400)
        os.chmod(path,0o600); os.replace(path,p)
        return {'pending':True,**info}

def apply_pending():
    p=folder()/'pending.db'
    if not p.exists(): return
    validate(p)
    # Keep a separate safety copy outside regular backup retention.
    safety=folder()/('before-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')+'-'+os.urandom(3).hex()+'.db')
    fd=os.open(safety,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600); os.close(fd)
    with closing(sqlite3.connect(m.DATA/'manager.db')) as live, closing(sqlite3.connect(safety)) as dst: live.backup(dst); dst.execute('PRAGMA journal_mode=DELETE')
    # Work on a private copy; never change the staged backup itself.
    fd,tmp=tempfile.mkstemp(dir=folder(),suffix='.tmp'); os.close(fd)
    try:
        shutil.copyfile(p,tmp)
        with closing(sqlite3.connect(tmp)) as src:
            src.execute('PRAGMA trusted_schema=OFF')
            src.execute('PRAGMA journal_mode=DELETE')
            m.auth.init(src)
            src.execute('DELETE FROM auth_sessions'); src.execute('DELETE FROM auth_flow')
            src.execute('DELETE FROM rollout'); src.execute('DELETE FROM monitor_receipts'); src.execute('DELETE FROM proxy_policies'); src.execute('DELETE FROM proxy_auto_samples'); src.execute('DELETE FROM proxy_switches')
            src.row_factory=sqlite3.Row
            cfg=m.release81.settings(src); cfg.auto_publish=False
            src.execute("INSERT OR REPLACE INTO release_settings VALUES('settings',?)",(cfg.model_dump_json(),))
            src.execute("DELETE FROM release_settings WHERE key='retention'")
            src.row_factory=sqlite3.Row
            m.audit(src,'backup.restored',safety.name); src.commit()
            with closing(sqlite3.connect(m.DATA/'manager.db')) as live: src.backup(live)
        p.unlink()
    finally: os.unlink(tmp)

@m.app.get('/api/restore')
def status(_=Depends(m.admin)):
    return {'pending':(folder()/'pending.db').exists(),'safety':sorted([p.name for p in folder().glob('before-*.db')],reverse=True)}

@m.app.post('/api/restore/local/{name}')
def local(name:str,_=Depends(m.admin)):
    if not NAME.fullmatch(name): m.fail('Invalid filename',400)
    source=backup_dir(m.DATA)/name
    if not source.is_file(): m.fail('Backup not found',404)
    fd,tmp=tempfile.mkstemp(dir=folder()); os.close(fd)
    from pathlib import Path
    p=Path(tmp)
    try:
        shutil.copyfile(source,p); return stage(p)
    finally: p.unlink(missing_ok=True)

@m.app.post('/api/restore/upload')
async def upload(request:Request,_=Depends(m.admin)):
    from pathlib import Path
    import asyncio
    if not UPLOAD_LOCK.acquire(blocking=False): m.fail('Another backup upload is in progress',409)
    p=raw=None
    try:
        if (folder()/'pending.db').exists(): m.fail('A restore is already staged; cancel it first',409)
        fd,tmp=tempfile.mkstemp(dir=folder(),prefix='upload-'); p=Path(tmp); size=0
        limit=limit_bytes()
        with os.fdopen(fd,'wb') as f:
            async for chunk in request.stream():
                size+=len(chunk)
                if size>limit: m.fail('Backup exceeds BACKUP_MAX_MIB',413)
                f.write(chunk)
        with p.open('rb') as f: compressed=f.read(2)==b'\x1f\x8b'
        if compressed:
            fd,tmp=tempfile.mkstemp(dir=folder(),prefix='expanded-'); os.close(fd); raw=Path(tmp)
            try: await asyncio.to_thread(expand,p,raw,limit)
            except (ValueError,EOFError,gzip.BadGzipFile,zlib.error): m.fail('Invalid gzip or decompressed backup exceeds BACKUP_MAX_MIB',400)
            return await asyncio.to_thread(stage,raw)
        return await asyncio.to_thread(stage,p)
    except OSError: m.fail('Cannot write backup; check free storage',507)
    finally:
        if p: p.unlink(missing_ok=True)
        if raw: raw.unlink(missing_ok=True)
        UPLOAD_LOCK.release()

@m.app.get('/api/backup/stats')
def stats(_=Depends(m.admin)):
    with m.db() as c:
        a=c.execute("SELECT count(*),coalesce(sum(length(content)),0),coalesce(sum(CASE WHEN format='mrs' THEN length(content) ELSE 0 END),0),coalesce(sum(CASE WHEN format='mrs' THEN 1 ELSE 0 END),0) FROM artifacts").fetchone()
        count=c.execute('SELECT count(*) FROM revisions').fetchone()[0]
    def size(p):
        try:return p.stat().st_size
        except FileNotFoundError:return 0
    return {'db_bytes':size(m.DATA/'manager.db'),'wal_bytes':size(m.DATA/'manager.db-wal'),'artifact_bytes':a[1],'artifact_count':a[0],'mrs_bytes':a[2],'mrs_count':a[3],'revisions':count,'backup_bytes':sum(size(p) for p in backup_dir(m.DATA).glob('*.db')),'safety_bytes':sum(size(p) for p in folder().glob('before-*.db')),'free_bytes':shutil.disk_usage(m.DATA).free,'limit_bytes':limit_bytes()}

@m.app.delete('/api/restore')
def cancel(_=Depends(m.admin)):
    with LOCK: (folder()/'pending.db').unlink(missing_ok=True)
    return {'ok':True}

@m.app.get('/api/restore/safety/{name}')
def download(name:str,compressed:bool=False,_=Depends(m.admin)):
    if not name.startswith('before-') or not NAME.fullmatch(name[7:]): m.fail('Not found',404)
    p=folder()/name
    if not p.is_file(): m.fail('Not found',404)
    return stream_download(p,name,compressed)
