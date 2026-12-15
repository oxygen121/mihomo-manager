"""Disk-backed snapshots, bounded gzip restore and streaming downloads."""
import gzip
import os
import sqlite3
import tempfile
import zlib
from contextlib import closing
from pathlib import Path
from starlette.responses import StreamingResponse

CHUNK=1024*1024

def limit_bytes():
    value=int(os.getenv('BACKUP_MAX_MIB','1024'))
    if not 16 <= value <= 16384:
        raise RuntimeError('BACKUP_MAX_MIB must be between 16 and 16384')
    return value*CHUNK

def snapshot(data):
    folder=data/'backups'; folder.mkdir(mode=0o700,exist_ok=True)
    fd,name=tempfile.mkstemp(prefix='.download-',suffix='.tmp',dir=folder); os.close(fd)
    path=Path(name)
    try:
        with closing(sqlite3.connect(data/'manager.db')) as src, closing(sqlite3.connect(path)) as dst:
            src.backup(dst)
            dst.execute('PRAGMA journal_mode=DELETE')
        return path
    except BaseException:
        path.unlink(missing_ok=True); raise

def download(path, name, compressed=False, temporary=False):
    # Open before responding: retention may unlink a scheduled backup during download.
    try: f=path.open('rb')
    except BaseException:
        if temporary: path.unlink(missing_ok=True)
        raise
    from starlette.background import BackgroundTask
    def cleanup():
        f.close()
        if temporary: path.unlink(missing_ok=True)
    def stream():
        try:
            compressor=zlib.compressobj(level=6,wbits=31) if compressed else None
            while chunk:=f.read(CHUNK):
                out=compressor.compress(chunk) if compressor else chunk
                if out: yield out
            if compressor: yield compressor.flush()
        finally: cleanup()
    headers={'Content-Disposition':f'attachment; filename="{name}{".gz" if compressed else ""}"','Cache-Control':'no-store','X-Accel-Buffering':'no'}
    if not compressed: headers['Content-Length']=str(os.fstat(f.fileno()).st_size)
    return StreamingResponse(stream(),media_type='application/gzip' if compressed else 'application/octet-stream',headers=headers,background=BackgroundTask(cleanup))

def expand(source,destination,limit):
    """Return uncompressed byte count; reject bombs and corrupt/truncated gzip."""
    total=0
    with gzip.open(source,'rb') as src, destination.open('wb') as dst:
        while chunk:=src.read(CHUNK):
            total+=len(chunk)
            if total>limit: raise ValueError('Decompressed backup exceeds BACKUP_MAX_MIB')
            dst.write(chunk)
    return total
