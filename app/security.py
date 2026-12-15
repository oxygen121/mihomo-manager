"""Early HTTP envelope limits and bounded request buffering (not backup uploads)."""
from starlette.responses import JSONResponse

BODY_LIMIT=8*1024*1024
from .backup_io import limit_bytes
UPLOAD='/api/restore/upload'


def envelope_error(scope):
    headers=scope.get('headers',[])
    if len(headers)>128 or sum(len(k)+len(v) for k,v in headers)>32768:
        return JSONResponse({'detail':'Request headers too large'},431)
    query=scope.get('query_string',b'')
    if len(query)>8192 or query.count(b'&')>63:
        return JSONResponse({'detail':'Query too large'},414)
    ranges=[v for k,v in headers if k.lower()==b'range']
    if len(ranges)>1 or any(len(v)>128 or b',' in v for v in ranges):
        return JSONResponse({'detail':'Multiple byte ranges not supported'},416)
    lengths=[v for k,v in headers if k.lower()==b'content-length']
    limit=limit_bytes() if scope.get('path')==UPLOAD else BODY_LIMIT
    if len(lengths)>1 or any(not v.isdigit() or len(v)>12 or int(v)>limit for v in lengths):
        return JSONResponse({'detail':'Request too large or invalid length'},413)
    return None


class BodyLimit:
    def __init__(self,app):self.app=app
    async def __call__(self,scope,receive,send):
        # Restore endpoint counts each streamed byte itself and must not buffer large backups.
        if scope['type']!='http' or (scope.get('path')==UPLOAD and scope.get('method')=='POST'):
            return await self.app(scope,receive,send)
        buf=bytearray()
        while True:
            msg=await receive()
            if msg['type']=='http.disconnect':return
            if msg['type']!='http.request':continue
            chunk=msg.get('body',b'')
            if len(buf)+len(chunk)>BODY_LIMIT:
                return await JSONResponse({'detail':'Request too large'},413)(scope,receive,send)
            buf.extend(chunk)
            if not msg.get('more_body'):break
        first=True
        async def replay():
            nonlocal first
            if first:
                first=False
                return {'type':'http.request','body':bytes(buf),'more_body':False}
            return await receive()
        await self.app(scope,replay,send)
