#!/usr/bin/env python3
"""Deterministic TCP PCAP scale POC.

Generates classic Ethernet/IPv4/TCP PCAP without third-party dependencies and
benchmarks the current in-memory NetParse path against TShark -T fields streaming.
This is an ingestion/performance harness, not a production engine selector.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

try:
    import resource
except ImportError:  # Windows
    resource = None

ROOT = Path(os.environ.get("NETPARSE_BENCHMARK_SOURCE_ROOT", Path(__file__).resolve().parents[1])).resolve()
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def checksum16(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def tcp_frame(src_ip: str, dst_ip: str, src_port: int, dst_port: int,
              seq: int, ack: int, flags: int, payload: bytes,
              ident: int) -> bytes:
    import ipaddress

    src = ipaddress.IPv4Address(src_ip).packed
    dst = ipaddress.IPv4Address(dst_ip).packed
    tcp_len = 20 + len(payload)
    tcp0 = struct.pack("!HHIIHHHH", src_port, dst_port, seq & 0xFFFFFFFF,
                       ack & 0xFFFFFFFF, 5 << 12 | flags, 64240, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, tcp_len)
    tcp_sum = checksum16(pseudo + tcp0 + payload)
    tcp = struct.pack("!HHIIHHHH", src_port, dst_port, seq & 0xFFFFFFFF,
                      ack & 0xFFFFFFFF, 5 << 12 | flags, 64240, tcp_sum, 0)
    total_len = 20 + tcp_len
    ip0 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ident & 0xFFFF,
                      0x4000, 64, 6, 0, src, dst)
    ip_sum = checksum16(ip0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ident & 0xFFFF,
                     0x4000, 64, 6, ip_sum, src, dst)
    eth = bytes.fromhex("0200000000020200000000010800")
    return eth + ip + tcp + payload


def scenarios():
    """Small deterministic edge-case prelude, followed by bulk long-flow data."""
    a, b = ("192.0.2.10", "198.51.100.20")
    pa, pb = 51000, 443
    out = [
        # Three-way handshake.
        (a, b, pa, pb, 1000, 0, 0x02, b""),
        (b, a, pb, pa, 9000, 1001, 0x12, b""),
        (a, b, pa, pb, 1001, 9001, 0x10, b""),
        # Payload, duplicate retransmission, and out-of-order data.
        (a, b, pa, pb, 1001, 9001, 0x18, b"A" * 64),
        (a, b, pa, pb, 1001, 9001, 0x18, b"A" * 64),
        (a, b, pa, pb, 1129, 9001, 0x18, b"C" * 64),
        (a, b, pa, pb, 1065, 9001, 0x18, b"B" * 64),
        # FIN is observed before an earlier sequence-space payload.
        (a, b, pa, pb, 1193, 9001, 0x11, b""),
        (a, b, pa, pb, 1193, 9001, 0x18, b"D" * 32),
        (b, a, pb, pa, 9001, 1226, 0x10, b""),
        # Reset and a new connection generation reusing the same 4-tuple.
        (a, b, pa, pb, 5000, 0, 0x02, b""),
        (b, a, pb, pa, 7000, 5001, 0x12, b""),
        (a, b, pa, pb, 5001, 7001, 0x10, b""),
        (b, a, pb, pa, 7001, 5001, 0x14, b""),
    ]
    return out


def write_pcap(path: Path, target_bytes: int, payload_size: int = 1200) -> dict:
    """Write a reproducible PCAP; generation is streaming and bounded-memory."""
    target_bytes = max(int(target_bytes), 24 + 16 + 54)
    payload_size = max(1, min(int(payload_size), 1400))
    count = 0
    sha = hashlib.sha256()
    with path.open("wb") as f:
        header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        f.write(header)
        sha.update(header)  # The digest must cover the complete PCAP, including its global header.
        ts = 1_700_000_000
        for src, dst, sp, dp, seq, ack, flags, payload in scenarios():
            frame = tcp_frame(src, dst, sp, dp, seq, ack, flags, payload, count + 1)
            record = struct.pack("<IIII", ts, count % 1_000_000, len(frame), len(frame)) + frame
            f.write(record); sha.update(record); count += 1
        base_seq = 200_000
        # Spread the bulk across 64 stable 4-tuples to exercise session maps.
        # Keep the generated capture at or below the requested size. The
        # service enforces an exact 100 MiB upload cap; writing one final full
        # record after crossing the target would otherwise make --sizes-mib 100
        # exceed that cap by up to one Ethernet/TCP record.
        while f.tell() + 16 + 54 + payload_size <= target_bytes:
            flow = count % 64
            src = f"10.20.{flow // 16}.{flow % 16 + 1}"
            dst = f"198.51.{flow // 16}.{flow % 16 + 1}"
            src_port = 20000 + flow
            dst_port = 443
            payload = bytes(((count + i) & 0xFF) for i in range(payload_size))
            seq = (base_seq + ((count // 64) * payload_size)) & 0xFFFFFFFF
            frame = tcp_frame(src, dst, src_port, dst_port, seq, 0, 0x18,
                              payload, count + 1)
            record = struct.pack("<IIII", ts + count, count % 1_000_000,
                                 len(frame), len(frame)) + frame
            f.write(record); sha.update(record); count += 1
    return {"path": str(path), "bytes": path.stat().st_size,
            "packets": count, "sha256": sha.hexdigest(),
            "payload_size": payload_size}


def _windows_peak_working_set():
    """Peak working set of this process in bytes (Windows has no `resource`)."""
    try:
        import ctypes
        from ctypes import wintypes

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        handle = kernel32.GetCurrentProcess()
        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        for libname in ("kernel32", "psapi"):
            try:
                lib = ctypes.WinDLL(libname, use_last_error=True)
            except OSError:
                continue
            fn = getattr(lib, "GetProcessMemoryInfo", None) or getattr(lib, "K32GetProcessMemoryInfo", None)
            if fn is None:
                continue
            fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
            fn.restype = wintypes.BOOL
            if fn(handle, ctypes.byref(counters), counters.cb):
                return int(counters.PeakWorkingSetSize)
        return None
    except Exception:
        return None


def machine_context():
    """Capture enough machine context to make a benchmark comparable later."""
    context = {"cpu_count": os.cpu_count(), "platform": sys.platform}
    try:
        import psutil  # optional
        vm = psutil.virtual_memory()
        context["total_memory_bytes"] = int(vm.total)
        context["available_memory_bytes"] = int(vm.available)
    except Exception:
        try:
            import ctypes
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(stat)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                context["total_memory_bytes"] = int(stat.ullTotalPhys)
                context["available_memory_bytes"] = int(stat.ullAvailPhys)
        except Exception:
            pass
    return context


def peak_rss_bytes():
    if resource is not None:
        value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # Linux reports KiB; macOS reports bytes.
        return int(value if sys.platform == "darwin" else value * 1024)
    if sys.platform == "win32":
        return _windows_peak_working_set()
    return None


def json_size_bytes(value) -> int:
    encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"))
    return sum(len(chunk.encode("utf-8")) for chunk in encoder.iterencode(value))


def json_property_size_bytes(key: str, value) -> int:
    """Size one top-level JSON property, including its key and comma separator."""
    # Every measured report property is added to a non-empty object. Subtract
    # the wrapping braces and include the single property separator explicitly.
    return max(0, json_size_bytes({key: value}) - 2 + 1)


def correlated_flow_semantic_projection(flows: list[dict]) -> list[dict]:
    """Remove only D2.4 clock-interpretation metadata before semantic A/B parity."""
    projected = []
    for flow in flows:
        item = dict(flow)
        item.pop("time_comparability", None)
        visibility = []
        for segment in flow.get("segment_visibility", []) or []:
            segment_copy = dict(segment)
            segment_copy.pop("timestamp_spread_seconds", None)
            present_at = []
            for occurrence in segment.get("present_at", []) or []:
                occurrence_copy = dict(occurrence)
                occurrence_copy.pop("timestamp_basis", None)
                occurrence_copy.pop("timestamp_available", None)
                present_at.append(occurrence_copy)
            segment_copy["present_at"] = present_at
            visibility.append(segment_copy)
        item["segment_visibility"] = visibility
        projected.append(item)
    return projected


def batch_metadata_without_captures_json_bytes(api_report: dict) -> int:
    """Count all top-level batch metadata except the separately profiled captures array."""
    metadata = {key: value for key, value in api_report.items() if key != "captures"}
    # Exclude the object's braces; they are unchanged between baseline and PR.
    return max(0, json_size_bytes(metadata) - 2)


def correlated_flow_semantic_sha256(flows: list[dict]) -> str:
    canonical = json.dumps(
        correlated_flow_semantic_projection(flows),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def profile_report_components(report: dict) -> dict:
    """Estimate JSON component sizes without materializing another giant JSON string."""
    packets = report.get("packets", [])
    sessions = report.get("sessions", [])
    field_node_count = 0
    field_description_chars = 0
    field_raw_hex_chars = 0
    max_fields_per_packet = 0
    total_fields_per_packet = 0
    frame_preview_bytes = 0
    payload_preview_bytes = 0
    packet_metadata_bytes = 2
    field_tree_bytes = 2

    for index, packet in enumerate(packets):
        fields = packet.get("fields", [])
        total_fields_per_packet += len(fields)
        max_fields_per_packet = max(max_fields_per_packet, len(fields))
        packet_metadata = {key: value for key, value in packet.items() if key != "fields"}
        packet_metadata_bytes += json_size_bytes(packet_metadata) + (1 if index else 0)
        field_tree_bytes += json_size_bytes(fields) + (1 if index else 0)
        frame_preview_bytes += len(packet.get("frame_hex", "") or "") // 2
        payload_preview_bytes += len(packet.get("payload_hex", "") or "") // 2
        stack = list(fields)
        while stack:
            node = stack.pop()
            field_node_count += 1
            field_description_chars += len(node.get("description", "") or "")
            field_raw_hex_chars += len(node.get("raw_hex", "") or "")
            stack.extend(node.get("children", []) or [])

    communication_analysis_property_bytes = (
        json_property_size_bytes("communication_analysis", report["communication_analysis"])
        if "communication_analysis" in report else 0
    )
    ip_fragment_analysis_property_bytes = (
        json_property_size_bytes("ip_fragment_analysis", report["ip_fragment_analysis"])
        if "ip_fragment_analysis" in report else 0
    )
    capture_observation_property_bytes = (
        json_property_size_bytes("capture_observation", report["capture_observation"])
        if "capture_observation" in report else 0
    )
    timing_evidence_property_bytes = (
        json_property_size_bytes("timing_evidence", report["timing_evidence"])
        if "timing_evidence" in report else 0
    )
    transport_finding_budget_property_bytes = (
        json_property_size_bytes("transport_finding_budget", report["transport_finding_budget"])
        if "transport_finding_budget" in report else 0
    )

    return {
        "packet_count": len(packets),
        "session_count": len(sessions),
        "field_node_count": field_node_count,
        "average_top_level_fields_per_packet": round(total_fields_per_packet / len(packets), 3) if packets else 0,
        "max_top_level_fields_per_packet": max_fields_per_packet,
        "packet_json_bytes": json_size_bytes(packets),
        "packet_metadata_without_fields_json_bytes": packet_metadata_bytes,
        "field_tree_json_bytes": field_tree_bytes,
        "session_json_bytes": json_size_bytes(sessions),
        # Measure separately: the new communication_analysis top-level property,
        # and the value deltas of pre-existing capabilities/limitations. Counting
        # the full capability/limitation objects as new data would double-count
        # bytes that already existed in the baseline.
        "communication_analysis_property_json_bytes": communication_analysis_property_bytes,
        "ip_fragment_analysis_property_json_bytes": ip_fragment_analysis_property_bytes,
        "capture_observation_property_json_bytes": capture_observation_property_bytes,
        "timing_evidence_property_json_bytes": timing_evidence_property_bytes,
        "transport_finding_budget_property_json_bytes": transport_finding_budget_property_bytes,
        "capabilities_json_bytes": json_size_bytes(report.get("capabilities", {})),
        "capture_limitations_json_bytes": json_size_bytes(report.get("capture_limitations", [])),
        "diagnostic_json_bytes": json_size_bytes(report.get("diagnostic_counts", {})),
        "protocol_count_json_bytes": json_size_bytes(report.get("protocol_counts", {})),
        "frame_preview_bytes": frame_preview_bytes,
        "payload_preview_bytes": payload_preview_bytes,
        "field_description_characters": field_description_chars,
        "field_raw_hex_characters": field_raw_hex_chars,
        "field_tree_share_of_report_ratio": round(field_tree_bytes / max(json_size_bytes(report), 1), 6),
    }


def worker(engine: str, path: Path, timeout: int, packet_detail_mode: str = "inline") -> dict:
    started = time.perf_counter()
    if engine in {"python", "python_full", "python_diagnostics_only"}:
        from collections import Counter
        from netparse.service import analyze_capture_batch

        mode = "diagnostics_only" if engine == "python_diagnostics_only" else "full"
        # Mirror the API's file-backed UploadFile.file path. Keep the file open
        # for the full analysis and avoid preloading the whole capture via read_bytes().
        with path.open("rb") as capture_file:
            api_report = analyze_capture_batch(
                [{"data": capture_file, "filename": path.name, "capture_point": "Benchmark",
                  "capture_role": "unknown"}],
                tcp_mode=mode, packet_detail_mode=packet_detail_mode,
            )
        report = api_report["captures"][0]
        # Include JSON serialization in the measurement: this is part of the
        # real REST response path and can materially increase peak memory.
        serialized = json.dumps(api_report, ensure_ascii=False, separators=(",", ":"))
        findings = Counter(
            finding.get("code", "UNKNOWN")
            for session in report.get("sessions", [])
            for finding in session.get("findings", [])
        )
        stream_codes = {k: v for k, v in sorted(findings.items()) if k.startswith("TCP_STREAM_")}
        non_stream_codes = {k: v for k, v in sorted(findings.items()) if not k.startswith("TCP_STREAM_")}
        stream_summaries = [
            session.get("stream_analysis", {}).get("summary") or {}
            for session in report.get("sessions", [])
        ]
        lifecycle_state_counts = Counter(
            (session.get("capture_lifecycle") or {}).get("status", "missing")
            for session in report.get("sessions", [])
        )
        report_bytes = len(serialized.encode("utf-8"))
        measured_peak_rss = peak_rss_bytes()
        profile_started = time.perf_counter()
        report_components = profile_report_components(report)
        correlated_flows = api_report.get("correlated_flows", [])
        correlated_flow_json_bytes = json_size_bytes(correlated_flows)
        correlated_flow_semantic_sha256_value = correlated_flow_semantic_sha256(correlated_flows)
        report_components["batch_metadata_without_captures_json_bytes"] = (
            batch_metadata_without_captures_json_bytes(api_report)
        )
        component_profile_seconds = round(time.perf_counter() - profile_started, 6)
        result = {
            "packet_count": report["packet_count"],
            "session_count": report["session_count"],
            "tcp_packet_count": sum(1 for packet in report.get("packets", []) if packet.get("tcp")),
            "tcp_analysis_mode": mode,
            "packet_detail_mode": packet_detail_mode,
            "api_contract": "analyze_capture_batch_single_capture",
            "finding_count": sum(findings.values()),
            "non_stream_finding_counts": non_stream_codes,
            "stream_finding_counts": stream_codes,
            "report_bytes": report_bytes,
            "correlated_flow_json_bytes": correlated_flow_json_bytes,
            "correlated_flow_semantic_sha256": correlated_flow_semantic_sha256_value,
            "report_components": report_components,
            "component_profile_seconds": component_profile_seconds,
            "stream_gap_regions": sum(x.get("gap_regions", 0) or 0 for x in stream_summaries),
            "stream_overlap_bytes": sum(x.get("overlapping_bytes", 0) or 0 for x in stream_summaries),
            "capture_lifecycle_status_counts": dict(sorted(lifecycle_state_counts.items())),
            "_measured_peak_rss_bytes": measured_peak_rss,
        }
        del serialized, report, api_report, capture_file
    else:
        exe = None
        try:
            from netparse.engines.tshark import find_executable
            exe = find_executable()
        except Exception:
            exe = None
        exe = exe or shutil.which("tshark")
        if not exe:
            raise RuntimeError("TShark is not installed or not on PATH")
        version = subprocess.run([exe, "--version"], capture_output=True,
                                 text=True, timeout=10, check=True).stdout.splitlines()[0]
        # Stream one line per packet; tcp.stream is the conversation index and is
        # empty for non-TCP packets.  This keeps the parser memory-bounded and
        # yields the same three metrics the Python engine reports.
        proc = subprocess.Popen([exe, "-n", "-r", str(path), "-T", "fields",
                                 "-e", "frame.number", "-e", "tcp.stream"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, encoding="utf-8", errors="replace",
                                bufsize=1)
        packet_count = 0
        tcp_packet_count = 0
        streams = set()
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                line = line.rstrip("\n")
                if not line:
                    continue
                packet_count += 1
                parts = line.split("\t")
                if len(parts) >= 2 and parts[1]:
                    tcp_packet_count += 1
                    streams.add(parts[1])
            stderr = proc.communicate(timeout=timeout)[1]
            if proc.returncode:
                raise RuntimeError(f"TShark exit {proc.returncode}: {stderr[-2000:]}")
        except Exception:
            proc.kill()
            proc.wait()
            raise
        result = {"packet_count": packet_count, "session_count": len(streams),
                  "tcp_packet_count": tcp_packet_count, "tshark_version": version}
    elapsed = time.perf_counter() - started
    result.update({"engine": engine, "elapsed_seconds": round(elapsed - result.get("component_profile_seconds", 0), 6),
                   "packets_per_second": round(result["packet_count"] / (elapsed - result.get("component_profile_seconds", 0)), 2)
                   if elapsed > result.get("component_profile_seconds", 0) else None,
                   "peak_rss_bytes": result.pop("_measured_peak_rss_bytes", peak_rss_bytes())})
    return result


def run_isolated(engine: str, path: Path, timeout: int, packet_detail_mode: str = "inline") -> dict:
    cmd = [sys.executable, str(Path(__file__).resolve()), "--worker", engine,
           "--input", str(path), "--timeout", str(timeout),
           "--packet-detail-mode", packet_detail_mode]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 30)
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip())
    return json.loads(proc.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("artifacts/tcp-scale-poc"))
    parser.add_argument("--sizes-mib", nargs="+", type=int, default=[10, 100, 500])
    parser.add_argument("--payload-size", type=int, default=1200)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--mode-comparison", action="store_true", help="compare full vs payload-free TCP diagnostics using the same generated captures")
    parser.add_argument("--packet-detail-comparison", action="store_true", help="compare inline field trees with selected-frame on-demand details")
    parser.add_argument("--packet-detail-mode", choices=["inline", "on_demand"], default="inline")
    parser.add_argument("--worker", choices=["python", "python_full", "python_diagnostics_only", "tshark"])
    parser.add_argument("--input", type=Path)
    args = parser.parse_args()
    if args.worker:
        if not args.input:
            parser.error("--input is required in worker mode")
        print(json.dumps(worker(args.worker, args.input, args.timeout, args.packet_detail_mode)))
        return
    args.output_dir.mkdir(parents=True, exist_ok=True)
    report = {"poc": "TCP-SCALE-POC-01", "python": sys.version,
              "platform": sys.platform, "machine": machine_context(),
              "mode_comparison": args.mode_comparison,
              "packet_detail_comparison": args.packet_detail_comparison, "results": []}
    for size in args.sizes_mib:
        capture_path = args.output_dir / f"tcp-scale-{size}MiB.pcap"
        generated = write_pcap(capture_path, size * 1024 * 1024, args.payload_size)
        item = {"generated": generated, "engines": {}}
        if args.packet_detail_comparison:
            engine_runs = (
                ("python_full_inline", "python_full", "inline"),
                ("python_full_on_demand", "python_full", "on_demand"),
                ("python_diagnostics_inline", "python_diagnostics_only", "inline"),
                ("python_diagnostics_on_demand", "python_diagnostics_only", "on_demand"),
            )
        else:
            engine_runs = tuple((name, name, args.packet_detail_mode) for name in
                                (("python_full", "python_diagnostics_only", "tshark") if args.mode_comparison else ("python", "tshark")))
        for display_name, engine, detail_mode in engine_runs:
            try:
                item["engines"][display_name] = run_isolated(engine, capture_path, args.timeout, detail_mode)
            except Exception as exc:
                item["engines"][display_name] = {"status": "UNAVAILABLE_OR_FAILED",
                                                  "error": str(exc)}
        py = item["engines"].get("python_full_inline", item["engines"].get("python_full", item["engines"].get("python", {})))
        ts = item["engines"].get("tshark", {})
        if "packet_count" in py and "packet_count" in ts:
            item["packet_count_parity"] = py["packet_count"] == ts["packet_count"]
        if args.mode_comparison:
            full = item["engines"].get("python_full", {})
            diag = item["engines"].get("python_diagnostics_only", {})
            if "packet_count" in full and "packet_count" in diag:
                item["mode_comparison"] = {
                    "packet_count_parity": full["packet_count"] == diag["packet_count"],
                    "session_count_parity": full["session_count"] == diag["session_count"],
                    "tcp_packet_count_parity": full["tcp_packet_count"] == diag["tcp_packet_count"],
                    "non_stream_finding_parity": full["non_stream_finding_counts"] == diag["non_stream_finding_counts"],
                    "peak_rss_reduction_bytes": full["peak_rss_bytes"] - diag["peak_rss_bytes"],
                    "peak_rss_reduction_ratio": round((full["peak_rss_bytes"] - diag["peak_rss_bytes"]) / full["peak_rss_bytes"], 6) if full.get("peak_rss_bytes") else None,
                    "elapsed_reduction_seconds": round(full["elapsed_seconds"] - diag["elapsed_seconds"], 6),
                    "report_size_reduction_bytes": full["report_bytes"] - diag["report_bytes"],
                    "report_size_reduction_ratio": round((full["report_bytes"] - diag["report_bytes"]) / full["report_bytes"], 6) if full.get("report_bytes") else None,
                    "full_stream_findings": full.get("stream_finding_counts", {}),
                    "diagnostics_stream_findings": diag.get("stream_finding_counts", {}),
                    "full_stream_gap_regions": full.get("stream_gap_regions"),
                    "diagnostics_stream_gap_regions": diag.get("stream_gap_regions"),
                    "full_overlap_bytes": full.get("stream_overlap_bytes"),
                    "diagnostics_overlap_bytes": diag.get("stream_overlap_bytes"),
                }
        if args.packet_detail_comparison:
            item["packet_detail_comparison"] = {}
            for label, inline_key, lazy_key in (
                ("full", "python_full_inline", "python_full_on_demand"),
                ("diagnostics_only", "python_diagnostics_inline", "python_diagnostics_on_demand"),
            ):
                inline = item["engines"].get(inline_key, {})
                lazy = item["engines"].get(lazy_key, {})
                if "packet_count" in inline and "packet_count" in lazy:
                    item["packet_detail_comparison"][label] = {
                        "packet_count_parity": inline["packet_count"] == lazy["packet_count"],
                        "session_count_parity": inline["session_count"] == lazy["session_count"],
                        "tcp_packet_count_parity": inline["tcp_packet_count"] == lazy["tcp_packet_count"],
                        "non_stream_finding_parity": inline["non_stream_finding_counts"] == lazy["non_stream_finding_counts"],
                        "stream_finding_parity": inline["stream_finding_counts"] == lazy["stream_finding_counts"],
                        "report_size_reduction_bytes": inline["report_bytes"] - lazy["report_bytes"],
                        "report_size_reduction_ratio": round((inline["report_bytes"] - lazy["report_bytes"]) / inline["report_bytes"], 6) if inline.get("report_bytes") else None,
                        "peak_rss_reduction_bytes": inline["peak_rss_bytes"] - lazy["peak_rss_bytes"],
                        "peak_rss_reduction_ratio": round((inline["peak_rss_bytes"] - lazy["peak_rss_bytes"]) / inline["peak_rss_bytes"], 6) if inline.get("peak_rss_bytes") else None,
                        "field_nodes_inline": inline["report_components"]["field_node_count"],
                        "field_nodes_on_demand": lazy["report_components"]["field_node_count"],
                    }
        report["results"].append(item)
    report_path = args.output_dir / "report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"report": str(report_path), "results": report["results"]},
                     indent=2))


if __name__ == "__main__":
    main()
