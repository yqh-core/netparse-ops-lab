from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import resource
import statistics
import time
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi import UploadFile

import netparse.api as api
from netparse.report_store import PacketReportStore
from tools.tcp_scale_poc import write_pcap


MAX_FULL_EXPORT_SECONDS = 60.0
EXPORT_CHUNK_TARGET_BYTES = 16 * 1024


def rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    # Linux reports KiB; macOS reports bytes. CI is Ubuntu, but keep this helper explicit.
    return value if value > 10**10 else value * 1024


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


async def run_analysis(capture: Path):
    with capture.open("rb") as stream:
        upload = UploadFile(file=stream, filename=capture.name)
        return await api.analyze_batch(
            files=[upload],
            capture_points='["Benchmark"]',
            capture_roles='["span"]',
            tcp_mode="full",
            packet_detail_mode="on_demand",
        )


async def run_export(analysis_id: str, output_path: Path) -> tuple[int, int]:
    response = api.export_analysis_report(analysis_id)
    byte_count = 0
    chunk_count = 0
    with output_path.open("wb") as output:
        async for chunk in response.body_iterator:
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8")
            output.write(chunk)
            byte_count += len(chunk)
            chunk_count += 1
    return byte_count, chunk_count


async def main(args) -> int:
    args.output_dir.mkdir(parents=True, exist_ok=True)
    capture = args.output_dir / f"tcp-server-page-{args.size_mib}MiB.pcap"
    generated = write_pcap(capture, args.size_mib * 1024 * 1024, args.payload_size)
    actual_sha = sha256(capture)
    if actual_sha != generated["sha256"]:
        raise SystemExit(f"PCAP SHA mismatch: {actual_sha} != {generated['sha256']}")

    store = PacketReportStore(root=args.output_dir / "reports")
    original_store = api.packet_report_store
    api.packet_report_store = store
    analysis_id = None
    export_path = args.output_dir / "full-report.json"
    try:
        started = time.perf_counter()
        response = await run_analysis(capture)
        analysis_elapsed = time.perf_counter() - started
        if response.status_code != 200:
            raise RuntimeError(f"analyze-batch failed: {response.status_code}: {response.body[:2000]!r}")
        initial_bytes = bytes(response.body)
        initial = json.loads(initial_bytes)
        analysis_id = initial["analysis_id"]
        capture_report = initial["captures"][0]
        first_page_count = len(capture_report["packets"])
        if first_page_count > 200:
            raise SystemExit(f"initial response included {first_page_count} packets, expected <= 200")

        entry = store._entries[analysis_id]
        db_bytes = entry.path.stat().st_size
        rss_after_analysis = rss_bytes()

        page_latencies = []
        page_counts = []
        for offset in (0, 200, 400, 600, 800):
            started = time.perf_counter()
            page = api.analysis_packet_page(
                analysis_id, 0, offset=offset, limit=200, search="", protocol="all"
            )
            page_latencies.append((time.perf_counter() - started) * 1000)
            page_counts.append(len(page["packets"]))
        page_latency_median_ms = statistics.median(page_latencies)

        export_started = time.perf_counter()
        export_bytes, export_chunk_count = await run_export(analysis_id, export_path)
        export_elapsed = time.perf_counter() - export_started
        with export_path.open("rb") as stream:
            stream.seek(-1, 2)
            last_byte = stream.read(1)
        if last_byte != b"}":
            raise RuntimeError("full report export did not terminate with a JSON object close")

        summary = {
            "capture": {
                "size_bytes": generated["bytes"],
                "packets": generated["packets"],
                "sha256": actual_sha,
            },
            "analysis": {
                "analysis_elapsed_seconds": round(analysis_elapsed, 6),
                "initial_response_bytes": len(initial_bytes),
                "initial_packet_rows": first_page_count,
                "total_packets": initial["total_packets"],
                "total_sessions": initial["total_sessions_per_capture"],
                "multi_point_flow_count": initial["multi_point_flow_count"],
                "packet_detail_mode": initial["captures"][0]["packet_detail_mode"],
                "analysis_id_present": bool(analysis_id),
                "peak_rss_after_analysis_bytes": rss_after_analysis,
                "report_store_db_bytes": db_bytes,
            },
            "paging": {
                "page_size": 200,
                "page_offsets": [0, 200, 400, 600, 800],
                "page_row_counts": page_counts,
                "page_query_latency_ms": [round(x, 3) for x in page_latencies],
                "page_query_latency_median_ms": round(page_latency_median_ms, 3),
            },
            "export": {
                "full_json_bytes": export_bytes,
                "elapsed_seconds": round(export_elapsed, 6),
                "response_chunk_count": export_chunk_count,
                "maximum_allowed_chunk_count": max(100, math.ceil(export_bytes / EXPORT_CHUNK_TARGET_BYTES) + 100),
                "time_gate_seconds": MAX_FULL_EXPORT_SECONDS,
                "peak_rss_after_export_bytes": rss_bytes(),
                "valid_json_close_byte": last_byte.decode("ascii"),
                "spooled_path": str(export_path),
            },
            "boundaries": {
                "raw_capture_persisted": False,
                "payload_persisted": False,
                "server_page_limits_browser_rows_not_parser_internal_rss": True,
                "store_process_local": True,
            },
        }
        output = args.output_dir / "server-paging-benchmark.json"
        output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2))
        if export_elapsed > MAX_FULL_EXPORT_SECONDS:
            raise SystemExit(f"Full JSON export took {export_elapsed:.3f}s; gate is {MAX_FULL_EXPORT_SECONDS:.1f}s")
        max_chunks = max(100, math.ceil(export_bytes / EXPORT_CHUNK_TARGET_BYTES) + 100)
        if export_chunk_count > max_chunks:
            raise SystemExit(f"Full JSON export emitted {export_chunk_count} chunks; gate is {max_chunks}")
        expected_page_counts = [min(200, max(0, int(initial["total_packets"]) - offset)) for offset in (0, 200, 400, 600, 800)]
        if page_counts != expected_page_counts:
            raise SystemExit(f"Unexpected server page row counts: {page_counts}; expected {expected_page_counts}")
        if first_page_count != min(200, int(initial["total_packets"])):
            raise SystemExit(f"Initial page has {first_page_count} rows; expected {min(200, int(initial['total_packets']))}")
        return 0
    finally:
        if analysis_id:
            store.delete(analysis_id)
        api.packet_report_store = original_store


def parse_args():
    parser = argparse.ArgumentParser(description="Benchmark TCP server-side paging via the actual FastAPI service function.")
    parser.add_argument("--size-mib", type=int, default=100)
    parser.add_argument("--payload-size", type=int, default=1200)
    parser.add_argument("--output-dir", type=Path, default=Path("/tmp/netparse-server-paging"))
    return parser.parse_args()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main(parse_args())))
