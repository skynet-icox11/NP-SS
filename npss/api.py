import asyncio
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from .engine import scan
BASE=Path(__file__).resolve().parent.parent
app=FastAPI(title='NP-SS Local Scanner',docs_url=None,redoc_url=None)
app.mount('/assets',StaticFiles(directory=BASE/'web'),name='assets')
class ScanRequest(BaseModel):
    target:str=Field(min_length=1,max_length=253)
    ports:str=Field(default='1-1024',max_length=1000)
    timeout:float=Field(default=.8,ge=.2,le=5)
    concurrency:int=Field(default=100,ge=1,le=250)
    grab_banner:bool=False
    authorized:bool=False
@app.middleware('http')
async def local_only(request:Request,call_next):
    host=request.headers.get('host','').split(':')[0].lower()
    if host not in {'127.0.0.1','localhost','[::1]'}:
        raise HTTPException(status_code=403,detail='Local browser requests only.')
    return await call_next(request)
@app.get('/')
async def home(): return FileResponse(BASE/'web'/'index.html')
@app.post('/api/scan')
async def run_scan(payload:ScanRequest):
    if not payload.authorized: raise HTTPException(status_code=403,detail='Confirm authorization for this target.')
    try: return await scan(payload.target,payload.ports,payload.timeout,payload.concurrency,payload.grab_banner)
    except ValueError as exc: raise HTTPException(status_code=422,detail=str(exc)) from exc
    except asyncio.CancelledError: raise
    except Exception as exc: raise HTTPException(status_code=500,detail='Scan failed safely; check target and local network.') from exc
