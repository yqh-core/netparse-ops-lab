from __future__ import annotations
from pathlib import Path
import json
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from .service import analyze_capture, analyze_capture_batch, analyze_packet_frame, MAX_CAPTURE_BYTES, MAX_BATCH_FILES, MAX_BATCH_BYTES, MAX_PACKET_FRAME_BYTES
from . import __version__

BASE=Path(__file__).resolve().parent.parent
app=FastAPI(title="NetParse Ops Lab",version=__version__,description="Operations-focused PCAP/PCAPNG analysis with TCP field decoding, session triage and multi-point capture comparison.")
app.mount("/static",StaticFiles(directory=BASE/"web"),name="static")

@app.get("/",response_class=HTMLResponse)
def index(): return (BASE/"web"/"index.html").read_text(encoding="utf-8")

@app.get("/api/health")
def health():
    return {"status":"ok","version":__version__,"engine":"built-in reference decoder (stdlib)","tshark_available":_has_tshark(),"multi_capture":True,"ui_languages":["zh-CN","en"]}

def _has_tshark():
    # Use the same resolver as the adapter so standard Windows installs outside
    # PATH are reflected accurately by the health endpoint.
    from .engines.tshark import available
    return available()

@app.post("/api/analyze")
async def analyze(file: UploadFile=File(...), capture_point: str=Form("Unspecified observation point"), capture_role: str=Form("unknown"), tcp_mode: str=Form("full"), packet_detail_mode: str=Form("inline")):
    filename=file.filename or "capture.pcap"
    try:
        file.file.seek(0, 2)
        file_size = file.file.tell()
        file.file.seek(0)
    except (OSError, ValueError) as e:
        raise HTTPException(400, f"Could not seek uploaded capture: {e}")
    if file_size > MAX_CAPTURE_BYTES:
        raise HTTPException(413, f"Capture exceeds {MAX_CAPTURE_BYTES//(1024*1024)} MB limit")
    try: return JSONResponse(analyze_capture(file.file,filename,capture_point,capture_role,tcp_mode=tcp_mode,packet_detail_mode=packet_detail_mode))
    except ValueError as e: raise HTTPException(400,str(e))
    except Exception as e: raise HTTPException(400,f"Could not parse capture: {e}")

@app.post("/api/analyze-batch")
async def analyze_batch(files: list[UploadFile]=File(...), capture_points: str=Form("[]"), capture_roles: str=Form("[]"), tcp_mode: str=Form("full"), packet_detail_mode: str=Form("inline")):
    if len(files)>MAX_BATCH_FILES:
        raise HTTPException(413,f"At most {MAX_BATCH_FILES} capture files can be compared")
    try:
        points=json.loads(capture_points or "[]")
        roles=json.loads(capture_roles or "[]")
        if not isinstance(points,list) or not isinstance(roles,list):
            raise ValueError("capture_points and capture_roles must be JSON arrays")
    except (json.JSONDecodeError,ValueError) as e:
        raise HTTPException(400,f"Invalid capture-point metadata: {e}")
    captures=[]; total=0
    for index,upload in enumerate(files):
        try:
            upload.file.seek(0, 2)
            file_size = upload.file.tell()
            upload.file.seek(0)
        except (OSError, ValueError) as e:
            raise HTTPException(400, f"Could not seek {upload.filename or 'capture'}: {e}")
        if file_size>MAX_CAPTURE_BYTES:
            raise HTTPException(413,f"{upload.filename or 'capture'} exceeds {MAX_CAPTURE_BYTES//(1024*1024)} MB per-file limit")
        total+=file_size
        if total>MAX_BATCH_BYTES:
            raise HTTPException(413,f"Combined capture size exceeds {MAX_BATCH_BYTES//(1024*1024)} MB")
        captures.append({
            "filename":upload.filename or f"capture-{index+1}.pcap",
            "data":upload.file,
            "capture_point":str(points[index] if index<len(points) and points[index] else f"Observation point {index+1}"),
            "capture_role":str(roles[index] if index<len(roles) and roles[index] else "unknown"),
        })
    try: return JSONResponse(analyze_capture_batch(captures,tcp_mode=tcp_mode,packet_detail_mode=packet_detail_mode))
    except ValueError as e: raise HTTPException(400,str(e))
    except Exception as e: raise HTTPException(400,f"Could not compare captures: {e}")


@app.post("/api/packet-detail")
async def packet_detail(frame: UploadFile=File(...), packet_index: int=Form(...),
                        timestamp: float=Form(...), original_len: int=Form(...),
                        link_type: int=Form(...), interface_id: int | None=Form(None),
                        capture_warnings: str=Form("[]"), tcp_mode: str=Form("full"),
                        window_scale_shift: int | None=Form(None)):
    """Decode one selected raw frame; never persist or cache the uploaded capture."""
    raw=await frame.read(MAX_PACKET_FRAME_BYTES+1)
    if len(raw)>MAX_PACKET_FRAME_BYTES:
        raise HTTPException(413,f"Selected frame exceeds {MAX_PACKET_FRAME_BYTES//(1024*1024)} MB detail limit")
    try:
        warnings=json.loads(capture_warnings or "[]")
        if not isinstance(warnings,list) or any(not isinstance(item,str) for item in warnings):
            raise ValueError("capture_warnings must be a JSON array of strings")
        return JSONResponse(analyze_packet_frame(
            raw, packet_index, timestamp, original_len, link_type,
            tcp_mode=tcp_mode, interface_id=interface_id,
            capture_warnings=warnings, window_scale_shift=window_scale_shift,
        ))
    except ValueError as e:
        raise HTTPException(400,str(e))
    except Exception as e:
        raise HTTPException(400,f"Could not decode selected frame: {e}")

@app.get("/api/sample")
def sample(tcp_mode: str="full"):
    path=BASE/"samples"/"tcp_ops_lab.pcap"
    try: return JSONResponse(analyze_capture(path.read_bytes(),path.name,"Sample capture point","sample",tcp_mode=tcp_mode))
    except Exception as e: raise HTTPException(500,str(e))
