#!/usr/bin/env python3
"""Measure full TCP reassembly vs payload-free sequence diagnostics.

The benchmark uses the same exact-size deterministic PCAP for both modes,
isolates each mode in a fresh subprocess, and measures the service-level report
that an API caller receives. It is a mode comparison, not a 500 MiB claim or
production-engine selection.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.tcp_scale_poc import machine_context, peak_rss_bytes, scenarios, tcp_frame


def write_exact_capture(path: Path, target_bytes: int, payload_size: int = 1200) -> dict:
    """Generate an exact-size deterministic PCAP without exceeding service cap."""
    target_bytes = int(target_bytes)
    payload_size = max(1, min(int(payload_size), 1400))
    header_size = 24
    record_overhead = 16 + 14 + 20 + 20
    if target_bytes < header_size + record_overhead + 1:
        raise ValueError("target size is too small for a PCAP packet")

    count = 0
    sha = hashlib.sha256()
    with path.open("wb") as handle:
        header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        handle.write(header)
        sha.update(header)
        ts = 1_700_000_000

        for src, dst, sp, dp, seq, ack, flags, payload in scenarios():
            frame = tcp_frame(src, dst, sp, dp, seq, ack, flags, payload, count + 1)
            record = struct.pack("<IIII", ts, count % 1_000_000, len(frame), len(frame)) + frame
            if handle.tell() + len(record) > target_bytes:
                raise ValueError("target size cannot contain deterministic edge-case prelude")
            handle.write(record)
            sha.update(record)
            count += 1

        base_seq = 200_000
        while handle.tell() < target_bytes:
            remaining = target_bytes - handle.tell()
            max_payload = remaining - record_overhead
            if max_payload <= 0:
                raise RuntimeError("exact-size generator reached an unfillable tail")
            current_payload_size = min(payload_size, max_payload)
            # Avoid a trailing fragment smaller than the PCAP record overhead:
            # extend this packet (up to Ethernet MTU budget) to fill the file exactly.
            leftover = max_payload - current_payload_size
            if 0 < leftover < record_overhead:
                extension = min(leftover, 1400 - current_payload_size)
                current_payload_size += extension
            payload = bytes(((count + offset) & 0xFF)
                            for offset in range(current_payload_size))
            flow = count % 64
            src = f"10.20.{flow // 16}.{flow % 16 + 1}"
            dst = f"198.51.{flow // 16}.{flow % 16 + 1}"
            src_port = 20000 + flow
            dst_port = 443
            seq = (base_seq + ((count // 64) * payload_size)) & 0xFFFFFFFF
            frame = tcp_frame(src, dst, src_port, dst_port, seq, 0, 0x18,
                              payload, count + 1)
            record = struct.pack("<IIII", ts + count, count % 1_000_000,
                                 len(frame), len(frame)) + frame
            if handle.tell() + len(record) > target_bytes:
                raise RuntimeError("exact-size generator would exceed target")
            handle.write(record)
            sha.update(record)
            count += 1

        if handle.tell() != target_bytes:
            raise RuntimeError(f"generated {handle.tell()} bytes, expected {target_bytes}")

    return {
        "bytes": path.stat().st_size,
        "packets": count,
        "sha256": sha.hexdigest(),
        "payload_size": payload_size,
    }


def _non_stream_finding_counts(report: dict) -> dict:
    counts: Counter[str] = Counter()
    for session in report.get("sessions", []):
        for finding in session.get("findings", []):
            code = str(finding.get("code", ""))
            if not code.startswith("TCP_STREAM_"):
                counts[code] += 1
    return dict(sorted(counts.items()))


def semantic_summary(report: dict) -> dict:
    sessions = sorted(report.get("sessions", []), key=lambda x: x.get("id", ""))
    session_contract = []
    duplicate_ack_frames = []
    geometry = []
    for session in sessions:
        session_contract.append({
            "id": session.get("id"),
            "connection_fingerprint": session.get("connection_fingerprint"),
            "packets": session.get("packets"),
            "handshake": session.get("handshake"),
            "directional_counters": session.get("directional_counters"),
            "fin_capture_order_reversed": session.get("fin_capture_order_reversed", []),
            "data_after_fin_candidates": session.get("data_after_fin_candidates", []),
        })
        for event in session.get("duplicate_ack_events", []):
            duplicate_ack_frames.append({
                "session": session.get("id"),
                "packet": event.get("packet"),
                "ack": event.get("ack"),
                "duplicate_reason": event.get("duplicate_reason"),
            })
        for direction_name, direction in sorted(
            (session.get("stream_analysis", {}).get("directions") or {}).items()
        ):
            geometry.append({
                "session": session.get("id"),
                "direction": direction_name,
                "payload_bytes_received": direction.get("payload_bytes_received"),
                "unique_bytes": direction.get("unique_bytes"),
                "gap_regions_total": direction.get("gap_regions_total"),
                "gap_bytes_total": direction.get("gap_bytes_total"),
                "overlap_regions_total": direction.get("overlap_regions_total"),
                "overlapping_bytes": direction.get("overlapping_bytes"),
                "out_of_order_packets": direction.get("out_of_order_packets", []),
                "ambiguous_sequence_packets": direction.get("ambiguous_sequence_packets", []),
            })
    return {
        "packet_count": report.get("packet_count"),
        "session_count": report.get("session_count"),
        "protocol_counts": report.get("protocol_counts"),
        "diagnostic_counts": report.get("diagnostic_counts"),
        "session_contract": session_contract,
        "duplicate_ack_frames": duplicate_ack_frames,
        "non_stream_finding_counts": _non_stream_finding_counts(report),
        "sequence_geometry": geometry,
    }


def compare_semantics(full: dict, diagnostics: dict) -> dict:
    left = semantic_summary(full)
    right = semantic_summary(diagnostics)
    mismatches = [
        key for key in left
        if left[key] != right[key]
    ]
    return {
        "passed": not mismatches,
        "compared": sorted(left),
        "mismatches": mismatches,
        "full": left if mismatches else None,
        "diagnostics_only": right if mismatches else None,
    }


def _worker(mode: str, capture_path: Path) -> dict:
    from netparse.service import analyze_capture

    started = time.perf_counter()
    capture_data = capture_path.read_bytes()
    report = analyze_capture(capture_data, capture_path.name, tcp_mode=mode)
    response = json.dumps(report, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    elapsed = time.perf_counter() - started
    summary = semantic_summary(report)
    return {
        "mode": mode,
        "elapsed_seconds": round(elapsed, 6),
        "peak_rss_bytes": peak_rss_bytes(),
        "report_json_bytes": len(response),
        "packet_count": report["packet_count"],
        "session_count": report["session_count"],
        "tcp_packet_count": report.get("protocol_counts", {}).get("TCP", 0),
        "summary": summary,
    }


def run_isolated(mode: str, capture_path: Path, timeout: int) -> dict:
    command = [
        sys.executable, str(Path(__file__).resolve()),
        "--worker", "--mode", mode, "--input", str(capture_path),
    ]
    process = subprocess.run(command, capture_output=True, text=True,
                             timeout=timeout + 30, check=False)
    if process.returncode:
        raise RuntimeError(process.stderr.strip() or process.stdout.strip()
                           or f"worker exited {process.returncode}")
    return json.loads(process.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes-mib", nargs="+", type=int, default=[10, 100])
    parser.add_argument("--output", type=Path,
                        default=Path("artifacts/tcp-mode-benchmark/report.json"))
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--mode", choices=("full", "diagnostics_only"))
    parser.add_argument("--input", type=Path)
    args = parser.parse_args()

    if args.worker:
        if not args.mode or not args.input:
            parser.error("--worker requires --mode and --input")
        print(json.dumps(_worker(args.mode, args.input), ensure_ascii=False))
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    results = []
    all_passed = True
    for size in args.sizes_mib:
        if size <= 0 or size > 100:
            parser.error("benchmark size must be between 1 and 100 MiB (service upload limit)")
        target_bytes = size * 1024 * 1024
        with tempfile.TemporaryDirectory(prefix="tcp-mode-", dir=args.output.parent) as temp_dir:
            capture_path = Path(temp_dir) / f"tcp-mode-{size}MiB.pcap"
            generated = write_exact_capture(capture_path, target_bytes)
            modes = {}
            for mode in ("full", "diagnostics_only"):
                modes[mode] = run_isolated(mode, capture_path, args.timeout)
            parity = compare_semantics(modes["full"]["summary"], modes["diagnostics_only"]["summary"])
            result = {
                "target_size_mib": size,
                "capture": generated,
                "modes": modes,
                "semantic_parity": parity,
            }
            results.append(result)
            if not parity["passed"]:
                all_passed = False

    output = {
        "benchmark": "TCP-MODE-RESOURCE-01",
        "python": sys.version,
        "platform": sys.platform,
        "machine": machine_context(),
        "interpretation": (
            "Same exact PCAP was analyzed in isolated processes. Full and diagnostics-only "
            "must preserve packet/session, TCP counters, ACK events, non-stream findings and "
            "sequence geometry. This benchmark does not measure >100 MiB because the service "
            "upload limit is 100 MiB, and does not claim full file-backed streaming."
        ),
        "results": results,
    }
    args.output.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8")
    print(json.dumps({
        "report": str(args.output),
        "semantic_parity_all_sizes": all_passed,
        "results": [
            {
                "size_mib": row["target_size_mib"],
                "sha256": row["capture"]["sha256"],
                "full": {k: row["modes"]["full"][k]
                         for k in ("elapsed_seconds", "peak_rss_bytes", "report_json_bytes")},
                "diagnostics_only": {k: row["modes"]["diagnostics_only"][k]
                                     for k in ("elapsed_seconds", "peak_rss_bytes", "report_json_bytes")},
                "semantic_parity": row["semantic_parity"]["passed"],
                "mismatches": row["semantic_parity"]["mismatches"],
            }
            for row in results
        ],
    }, ensure_ascii=False, indent=2))
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
