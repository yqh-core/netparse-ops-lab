from __future__ import annotations
from pathlib import Path
from typing import Any, Iterator
import json
import logging
import sqlite3
from itertools import chain
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from .service import analyze_capture, analyze_capture_batch, analyze_packet_frame, MAX_CAPTURE_BYTES, MAX_BATCH_FILES, MAX_BATCH_BYTES, MAX_PACKET_FRAME_BYTES
from .rtp_stop_service import RtpStopTrustRuntime
from .report_store import packet_report_store, ReportStoreError
from . import __version__

BASE=Path(__file__).resolve().parent.parent
logger = logging.getLogger(__name__)

app=FastAPI(title="NetParse Ops Lab",version=__version__,description="Operations-focused PCAP/PCAPNG analysis with TCP diagnostics and wired dispatch IMS communication evidence (SIP/SDP/RTP/RTCP/SCTP/Diameter POC).")
app.mount("/static",StaticFiles(directory=BASE/"web"),name="static")

# Only trusted host startup/bootstrap code may configure this object. No HTTP
# request, capture_context field or PCAP metadata can supply runtime providers.
app.state.rtp_stop_trust_runtime = None


def configure_rtp_stop_trust_runtime(runtime: RtpStopTrustRuntime | None) -> None:
    if runtime is not None and not isinstance(runtime, RtpStopTrustRuntime):
        raise TypeError("runtime must be a host-created RtpStopTrustRuntime or None")
    app.state.rtp_stop_trust_runtime = runtime


def _parse_capture_context_field(raw: str | None):
    # Direct internal calls to this FastAPI endpoint receive the Form marker as
    # the Python default; HTTP requests receive the decoded string value.
    if not isinstance(raw, str) or raw == "":
        return None
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid capture_context JSON: {exc}") from exc
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("capture_context must be a JSON object")
    return value


def _parse_include_observation_timeline(raw: Any) -> bool:
    """Treat an omitted FastAPI Form marker as false for direct callers."""
    if isinstance(raw, bool):
        return raw
    if not isinstance(raw, str):
        return False
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_include_sip_correlations(raw: Any) -> bool:
    """Treat an omitted FastAPI Form marker as false for direct callers."""
    if isinstance(raw, bool):
        return raw
    if not isinstance(raw, str):
        return False
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_capture_contexts_field(raw: str | None):
    # Preserve direct Python callers used by the TCP paging benchmark. FastAPI
    # replaces this marker with the submitted string for actual HTTP requests.
    if not isinstance(raw, str) or raw == "":
        return []
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid capture_contexts JSON: {exc}") from exc
    if not isinstance(value, list):
        raise ValueError("capture_contexts must be a JSON array")
    return value


@app.get("/",response_class=HTMLResponse)
def index(): return (BASE/"web"/"index.html").read_text(encoding="utf-8")

@app.get("/api/health")
def health():
    packet_report_store.cleanup()
    return {"status":"ok","version":__version__,"engine":"built-in reference decoder (stdlib)","tshark_available":_has_tshark(),"multi_capture":True,"server_side_packet_paging":True,"packet_page_size":200,"report_ttl_seconds":900,"ui_languages":["zh-CN","en"],"communication_analysis":True,"communication_protocols":["SIP/UDP","SIP/TCP (bounded stream framing)","SDP","RTP candidate","RTCP candidate","SCTP chunk","Diameter complete DATA chunk"]}

def _has_tshark():
    # Use the same resolver as the adapter so standard Windows installs outside
    # PATH are reflected accurately by the health endpoint.
    from .engines.tshark import available
    return available()

@app.post("/api/analyze")
async def analyze(file: UploadFile=File(...), capture_point: str=Form("Unspecified observation point"), capture_role: str=Form("unknown"), tcp_mode: str=Form("full"), packet_detail_mode: str=Form("inline"), capture_context: str=Form(""), include_observation_timeline: bool=Form(False)):
    filename=file.filename or "capture.pcap"
    try:
        file.file.seek(0, 2)
        file_size = file.file.tell()
        file.file.seek(0)
    except Exception:
        raise HTTPException(400, "Could not read uploaded capture.")
    if file_size > MAX_CAPTURE_BYTES:
        raise HTTPException(413, f"Capture exceeds {MAX_CAPTURE_BYTES//(1024*1024)} MB limit")
    analysis_id = None
    try:
        context_metadata = _parse_capture_context_field(capture_context)
        include_timeline = _parse_include_observation_timeline(include_observation_timeline)
        rtp_stop_trust_runtime = getattr(app.state, "rtp_stop_trust_runtime", None)
        if packet_detail_mode == "on_demand":
            analysis_id = packet_report_store.create()
            report = analyze_capture(
                file.file, filename, capture_point, capture_role,
                tcp_mode=tcp_mode, packet_detail_mode=packet_detail_mode,
                packet_summary_sink=lambda packet: packet_report_store.append_packet(analysis_id, 0, packet),
                capture_context=context_metadata,
                include_observation_timeline=include_timeline,
                rtp_stop_trust_runtime=rtp_stop_trust_runtime,
            )
            return JSONResponse(packet_report_store.save_report(analysis_id, report))
        return JSONResponse(analyze_capture(
            file.file, filename, capture_point, capture_role,
            tcp_mode=tcp_mode, packet_detail_mode=packet_detail_mode,
            capture_context=context_metadata,
            include_observation_timeline=include_timeline,
            rtp_stop_trust_runtime=rtp_stop_trust_runtime,
        ))
    except ReportStoreError as e:
        if analysis_id:
            packet_report_store.delete(analysis_id)
        raise HTTPException(507, str(e))
    except ValueError:
        if analysis_id:
            packet_report_store.delete(analysis_id)
        raise HTTPException(400, "Could not analyze capture. Check the capture format, request options and analysis limits.")
    except Exception:
        if analysis_id:
            packet_report_store.delete(analysis_id)
        raise HTTPException(400, "Could not analyze capture. Internal error details are withheld.")

# The RTP-stop host runtime is intentionally single-capture-only. A batch may
# contain unrelated captures, scopes or repeated protocol identities; until a
# per-capture trusted-record contract is implemented, batch requests stay
# not_assessed and must not reuse app.state.rtp_stop_trust_runtime.
@app.post("/api/analyze-batch")
async def analyze_batch(files: list[UploadFile]=File(...), capture_points: str=Form("[]"), capture_roles: str=Form("[]"), tcp_mode: str=Form("full"), packet_detail_mode: str=Form("inline"), capture_contexts: str=Form("[]"), include_observation_timeline: bool=Form(False), include_sip_correlations: bool=Form(False), include_sip_dialog_correlations: bool=Form(False), include_rtcp_correlations: bool=Form(False)):
    if len(files)>MAX_BATCH_FILES:
        raise HTTPException(413,f"At most {MAX_BATCH_FILES} capture files can be compared")
    try:
        points=json.loads(capture_points or "[]")
        roles=json.loads(capture_roles or "[]")
        contexts=_parse_capture_contexts_field(capture_contexts)
        include_timeline = _parse_include_observation_timeline(include_observation_timeline)
        include_sip_links = _parse_include_sip_correlations(include_sip_correlations)
        include_sip_dialog_links = _parse_include_sip_correlations(include_sip_dialog_correlations)
        include_rtcp_links = _parse_include_sip_correlations(include_rtcp_correlations)
        if not isinstance(points,list) or not isinstance(roles,list) or not isinstance(contexts,list):
            raise ValueError("capture_points, capture_roles and capture_contexts must be JSON arrays")
        if len(contexts) > len(files):
            raise ValueError("capture_contexts cannot contain more entries than uploaded captures")
        if any(item is not None and not isinstance(item, dict) for item in contexts):
            raise ValueError("each capture_contexts entry must be a JSON object or null")
    except (json.JSONDecodeError,ValueError):
        raise HTTPException(400,"Invalid capture-point metadata. Expected JSON arrays and objects.")
    captures=[]; total=0
    for index,upload in enumerate(files):
        try:
            upload.file.seek(0, 2)
            file_size = upload.file.tell()
            upload.file.seek(0)
        except Exception:
            raise HTTPException(400, "Could not read uploaded capture.")
        if file_size>MAX_CAPTURE_BYTES:
            raise HTTPException(413, f"A capture exceeds the {MAX_CAPTURE_BYTES//(1024*1024)} MB per-file upload limit.")
        total+=file_size
        if total>MAX_BATCH_BYTES:
            raise HTTPException(413,f"Combined capture size exceeds {MAX_BATCH_BYTES//(1024*1024)} MB")
        captures.append({
            "filename":upload.filename or f"capture-{index+1}.pcap",
            "data":upload.file,
            "capture_point":str(points[index] if index<len(points) and points[index] else f"Observation point {index+1}"),
            "capture_role":str(roles[index] if index<len(roles) and roles[index] else "unknown"),
            "capture_context":contexts[index] if index<len(contexts) else None,
            "include_observation_timeline":include_timeline,
        })
    analysis_id = None
    try:
        if packet_detail_mode == "on_demand":
            analysis_id = packet_report_store.create()
            report = analyze_capture_batch(
                captures, tcp_mode=tcp_mode, packet_detail_mode=packet_detail_mode,
                packet_summary_sink=lambda capture_index, packet: packet_report_store.append_packet(analysis_id, capture_index, packet),
                include_sip_correlations=include_sip_links,
                include_sip_dialog_correlations=include_sip_dialog_links,
                include_rtcp_correlations=include_rtcp_links,
            )
            return JSONResponse(packet_report_store.save_report(analysis_id, report))
        return JSONResponse(analyze_capture_batch(
            captures,tcp_mode=tcp_mode,packet_detail_mode=packet_detail_mode,
            include_sip_correlations=include_sip_links,
            include_sip_dialog_correlations=include_sip_dialog_links,
            include_rtcp_correlations=include_rtcp_links,
        ))
    except ReportStoreError as e:
        if analysis_id:
            packet_report_store.delete(analysis_id)
        raise HTTPException(507, str(e))
    except ValueError:
        if analysis_id:
            packet_report_store.delete(analysis_id)
        raise HTTPException(400, "Could not compare captures. Check the capture files, request options and analysis limits.")
    except Exception:
        if analysis_id:
            packet_report_store.delete(analysis_id)
        raise HTTPException(400, "Could not compare captures. Internal error details are withheld.")


def _safe_export_stream(stream: Iterator[bytes]) -> Iterator[bytes]:
    """Keep post-header streaming failures out of response bodies and logs.

    Once StreamingResponse sends headers, an HTTP error status cannot be
    substituted. A failed stream is therefore terminated (the JSON document
    remains incomplete and clients must reject it); only a fixed diagnostic is
    logged, without exception text or traceback.
    """
    try:
        yield from stream
    except Exception:
        logger.error("Report JSON export stream terminated before completion; internal details withheld.")


@app.get("/api/analysis/{analysis_id}/captures/{capture_index}/packets")
def analysis_packet_page(analysis_id: str, capture_index: int, offset: int = 0, limit: int = 200,
                         search: str = "", protocol: str = "all"):
    try:
        return packet_report_store.get_page(
            analysis_id, capture_index, offset=offset, limit=limit,
            search=search, protocol=protocol,
        )
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ReportStoreError as e:
        raise HTTPException(400, str(e))
    except sqlite3.Error:
        raise HTTPException(500, "Packet page could not be read. Internal error details are withheld.")
    except Exception:
        raise HTTPException(500, "Packet page could not be read. Internal error details are withheld.")


@app.get("/api/analysis/{analysis_id}/export")
def export_analysis_report(analysis_id: str):
    try:
        packet_report_store.validate(analysis_id)
        # Prime the lazy generator before StreamingResponse sends HTTP headers.
        # SQLite/setup failures on the first read can still become a redacted 500;
        # later failures terminate the already-started JSON stream safely.
        stream = packet_report_store.iter_export(analysis_id)
        first_chunk = next(stream)
        stream = _safe_export_stream(chain((first_chunk,), stream))
        return StreamingResponse(
            stream, media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="netparse-ops-analysis.json"'},
        )
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ReportStoreError as e:
        raise HTTPException(400, str(e))
    except sqlite3.Error:
        raise HTTPException(500, "Report export could not be started. Internal error details are withheld.")
    except Exception:
        raise HTTPException(500, "Report export could not be started. Internal error details are withheld.")


@app.delete("/api/analysis/{analysis_id}")
def close_analysis_report(analysis_id: str):
    return {"closed": packet_report_store.delete(analysis_id)}


@app.post("/api/packet-detail")
async def packet_detail(frame: UploadFile=File(...), packet_index: int=Form(...),
                        timestamp: float | None=Form(None), original_len: int=Form(...),
                        link_type: int=Form(...), interface_id: int | None=Form(None),
                        capture_warnings: str=Form("[]"), tcp_mode: str=Form("full"),
                        window_scale_shift: int | None=Form(None),
                        timestamp_available: bool = Form(True)):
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
            timestamp_available=timestamp_available,
        ))
    except ValueError:
        raise HTTPException(400, "Could not decode selected frame. Check the frame metadata and capture data.")
    except Exception:
        raise HTTPException(400, "Could not decode selected frame. Internal error details are withheld.")

@app.get("/api/sample")
def sample(tcp_mode: str="full"):
    path=BASE/"samples"/"tcp_ops_lab.pcap"
    try: return JSONResponse(analyze_capture(path.read_bytes(),path.name,"Sample capture point","sample",tcp_mode=tcp_mode))
    except Exception: raise HTTPException(500, "Sample capture could not be analyzed. Internal error details are withheld.")
