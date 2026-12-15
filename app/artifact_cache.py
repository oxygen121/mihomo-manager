"""Bounded process-local cache of verified MRS compiler output."""
from collections import OrderedDict
from pathlib import Path
import hashlib,json,threading
from . import compiler

MAX_BYTES=32*1024*1024
MAX_ENTRIES=64
_cache=OrderedDict()
_size=0
_lock=threading.Lock()

def compile(behavior,items,build):
    global _size
    binary=compiler.executable()
    if not binary: return build(items)
    try:
        path=Path(binary).resolve(strict=True); stat=path.stat()
    except OSError: return build(items)
    key=(behavior,str(path),stat.st_ino,stat.st_size,stat.st_mtime_ns,
         hashlib.sha256(json.dumps(items,ensure_ascii=False,separators=(',',':')).encode()).digest())
    with _lock:
        if key in _cache:
            _cache.move_to_end(key); return _cache[key]
    data=build(items)
    if len(data)>MAX_BYTES: return data
    with _lock:
        if key in _cache: return _cache[key]
        while _cache and (_size+len(data)>MAX_BYTES or len(_cache)>=MAX_ENTRIES):
            _,old=_cache.popitem(last=False); _size-=len(old)
        _cache[key]=data; _size+=len(data)
    return data
