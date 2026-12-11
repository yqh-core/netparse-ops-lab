from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.tcp_scale_poc import write_pcap
PARITY_KEYS = (
    "packet_count",
    "session_count",
    "tcp_packet_count",
    "finding_count",
    "non_stream_finding_counts",
    "stream_finding_counts",
    "correlated_flow_semantic_sha256",
    "stream_gap_regions",
    "stream_overlap_bytes",
    "packet_detail_mode",
)


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_worker(source_root: Path, capture: Path, timeout: int) -> dict:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(source_root) + os.pathsep + env.get("PYTHONPATH", "")
    # Use one benchmark harness for both revisions while importing the selected
    # source tree (baseline or PR head) as the application under test.
    env["NETPARSE_BENCHMARK_SOURCE_ROOT"] = str(source_root)
    command = [
        sys.executable,
        str(ROOT / "tools" / "tcp_scale_poc.py"),
        "--worker", "python",
        "--input", str(capture),
        "--timeout", str(timeout),
        "--packet-detail-mode", "on_demand",
    ]
    result = subprocess.run(
        command,
        cwd=source_root,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout + 30,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(
            f"worker failed at {source_root}: "
            f"{result.stderr[-4000:]} {result.stdout[-1000:]}"
        )
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"worker returned invalid JSON: {result.stdout[-2000:]}") from exc


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Same-runner/same-SHA A/B for TCP on-demand PacketSessionFact."
    )
    parser.add_argument("--baseline-root", type=Path, required=True)
    parser.add_argument("--baseline-ref", required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("/tmp/netparse-session-facts-ab"))
    parser.add_argument("--size-mib", type=int, default=100)
    parser.add_argument("--payload-size", type=int, default=1200)
    parser.add_argument("--repeats", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args()

    baseline_root = args.baseline_root.resolve()
    if not (baseline_root / "netparse" / "service.py").is_file():
        raise SystemExit(f"baseline source is missing: {baseline_root}")
    if not (ROOT / "netparse" / "service.py").is_file():
        raise SystemExit(f"head source is missing: {ROOT}")
    if args.repeats < 2:
        raise SystemExit("--repeats must be at least 2")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    capture = args.output_dir / f"tcp-facts-ab-{args.size_mib}MiB.pcap"
    generated = write_pcap(capture, args.size_mib * 1024 * 1024, args.payload_size)
    observed_sha = file_sha256(capture)
    if observed_sha != generated["sha256"]:
        raise SystemExit(f"generated capture SHA mismatch: {observed_sha} != {generated['sha256']}")

    runs = {"baseline": [], "head": []}
    # Alternate order to reduce systematic warm-cache / runner-load bias.
    order = ("baseline", "head")
    roots = {"baseline": baseline_root, "head": ROOT}
    for repeat in range(args.repeats):
        for label in (order if repeat % 2 == 0 else tuple(reversed(order))):
            result = run_worker(roots[label], capture, args.timeout)
            # Every child receives this identical, read-only file path. Hash once
            # before and after the A/B sequence to detect accidental modification.
            runs[label].append(result)

    final_sha = file_sha256(capture)
    if final_sha != observed_sha:
        raise SystemExit(f"benchmark input changed during A/B: {observed_sha} -> {final_sha}")

    baseline = runs["baseline"]
    head = runs["head"]
    parity = {
        key: all(row.get(key) == baseline[0].get(key) for row in head)
        and all(row.get(key) == baseline[0].get(key) for row in baseline)
        for key in PARITY_KEYS
    }
    parity["same_input_sha256"] = observed_sha == generated["sha256"] == final_sha
    def core_report_components(row: dict) -> dict:
        components = dict(row.get("report_components") or {})
        # TCP capture-lifecycle metadata is intentionally additive. Its bytes
        # are reported as a delta, while all pre-existing report components
        # must remain unchanged.
        components.pop("session_json_bytes", None)
        # IMS adds an explicit communication-analysis slot and updates advertised
        # decoder capabilities/limitations. Keep that additive product surface
        # separate from unchanged TCP core packet/session components.
        components.pop("communication_analysis_property_json_bytes", None)
        # D2.2 adds a compact IP-fragment evidence summary to every report.
        # Account for this new top-level property separately; it must not be
        # confused with a change in the pre-existing TCP packet/session payload.
        components.pop("ip_fragment_analysis_property_json_bytes", None)
        # D2.3 adds a capture-level observation manifest. Account for its
        # additive JSON bytes without relaxing packet/session/TCP evidence parity.
        components.pop("capture_observation_property_json_bytes", None)
        # D2.3.1 adds explicit timestamp completeness and chronology evidence;
        # account for that top-level JSON property as additive lifecycle metadata.
        components.pop("timing_evidence_property_json_bytes", None)
        # D2.4 adds top-level observation correlation/time-comparability metadata.
        # Its exact bytes are accounted separately; semantic flow parity uses a
        # projection that excludes only these additive clock-interpretation fields.
        components.pop("batch_metadata_without_captures_json_bytes", None)
        components.pop("capabilities_json_bytes", None)
        components.pop("capture_limitations_json_bytes", None)
        # These ratios use total report bytes as their denominator, so additive
        # metadata changes them even when the field tree itself is unchanged.
        components.pop("field_tree_share_of_report_ratio", None)
        return components

    parity["report_components_except_additive_lifecycle_metadata"] = all(
        core_report_components(row) == core_report_components(baseline[0])
        for row in head
    ) and all(
        core_report_components(row) == core_report_components(baseline[0])
        for row in baseline
    )
    head_lifecycle_counts = head[0].get("capture_lifecycle_status_counts", {})
    parity["capture_lifecycle_metadata_deterministic"] = bool(head_lifecycle_counts) and all(
        row.get("capture_lifecycle_status_counts") == head_lifecycle_counts
        and sum(row.get("capture_lifecycle_status_counts", {}).values()) == row.get("session_count")
        for row in head
    )

    def metric(rows: list[dict], key: str) -> float:
        return float(statistics.median(float(row[key]) for row in rows))

    baseline_rss = metric(baseline, "peak_rss_bytes")
    head_rss = metric(head, "peak_rss_bytes")
    baseline_elapsed = metric(baseline, "elapsed_seconds")
    head_elapsed = metric(head, "elapsed_seconds")
    lifecycle_session_bytes_delta = int(
        head[0]["report_components"].get("session_json_bytes", 0)
        - baseline[0]["report_components"].get("session_json_bytes", 0)
    )
    report_bytes_delta = int(head[0]["report_bytes"] - baseline[0]["report_bytes"])
    communication_analysis_bytes_delta = int(
        head[0]["report_components"].get("communication_analysis_property_json_bytes", 0)
        - baseline[0]["report_components"].get("communication_analysis_property_json_bytes", 0)
    )
    ip_fragment_analysis_bytes_delta = int(
        head[0]["report_components"].get("ip_fragment_analysis_property_json_bytes", 0)
        - baseline[0]["report_components"].get("ip_fragment_analysis_property_json_bytes", 0)
    )
    capture_observation_bytes_delta = int(
        head[0]["report_components"].get("capture_observation_property_json_bytes", 0)
        - baseline[0]["report_components"].get("capture_observation_property_json_bytes", 0)
    )
    timing_evidence_bytes_delta = int(
        head[0]["report_components"].get("timing_evidence_property_json_bytes", 0)
        - baseline[0]["report_components"].get("timing_evidence_property_json_bytes", 0)
    )
    batch_metadata_bytes_delta = int(
        head[0]["report_components"].get("batch_metadata_without_captures_json_bytes", 0)
        - baseline[0]["report_components"].get("batch_metadata_without_captures_json_bytes", 0)
    )
    capabilities_bytes_delta = int(
        head[0]["report_components"].get("capabilities_json_bytes", 0)
        - baseline[0]["report_components"].get("capabilities_json_bytes", 0)
    )
    capture_limitations_bytes_delta = int(
        head[0]["report_components"].get("capture_limitations_json_bytes", 0)
        - baseline[0]["report_components"].get("capture_limitations_json_bytes", 0)
    )
    expected_additive_report_bytes_delta = (
        lifecycle_session_bytes_delta + communication_analysis_bytes_delta
        + ip_fragment_analysis_bytes_delta + capture_observation_bytes_delta
        + timing_evidence_bytes_delta + batch_metadata_bytes_delta
        + capabilities_bytes_delta + capture_limitations_bytes_delta
    )
    parity["report_metadata_size_is_accounted_for"] = (
        report_bytes_delta == expected_additive_report_bytes_delta
    )
    summary = {
        "capture": generated,
        "capture_sha256_verified": observed_sha,
        "baseline_ref": args.baseline_ref,
        "api_contract": "analyze_capture_batch_single_capture",
        "mode": "full TCP + packet_detail_mode=on_demand",
        "repeats_each": args.repeats,
        "parity": parity,
        "capture_lifecycle_status_counts": head[0].get("capture_lifecycle_status_counts", {}),
        "baseline_median": {
            "peak_rss_bytes": int(baseline_rss),
            "elapsed_seconds": round(baseline_elapsed, 6),
            "packets_per_second": round(metric(baseline, "packets_per_second"), 2),
            "report_bytes": baseline[0]["report_bytes"],
        },
        "head_median": {
            "peak_rss_bytes": int(head_rss),
            "elapsed_seconds": round(head_elapsed, 6),
            "packets_per_second": round(metric(head, "packets_per_second"), 2),
            "report_bytes": head[0]["report_bytes"],
            "session_json_bytes": head[0]["report_components"].get("session_json_bytes"),
            "communication_analysis_property_json_bytes": head[0]["report_components"].get("communication_analysis_property_json_bytes"),
            "ip_fragment_analysis_property_json_bytes": head[0]["report_components"].get("ip_fragment_analysis_property_json_bytes"),
            "capture_observation_property_json_bytes": head[0]["report_components"].get("capture_observation_property_json_bytes"),
            "timing_evidence_property_json_bytes": head[0]["report_components"].get("timing_evidence_property_json_bytes"),
            "batch_metadata_without_captures_json_bytes": head[0]["report_components"].get("batch_metadata_without_captures_json_bytes"),
            "correlated_flow_json_bytes": head[0].get("correlated_flow_json_bytes"),
            "correlated_flow_semantic_sha256": head[0].get("correlated_flow_semantic_sha256"),
            "capabilities_json_bytes": head[0]["report_components"].get("capabilities_json_bytes"),
            "capture_limitations_json_bytes": head[0]["report_components"].get("capture_limitations_json_bytes"),
        },
        "delta": {
            "peak_rss_reduction_bytes": int(baseline_rss - head_rss),
            "peak_rss_reduction_ratio": round((baseline_rss - head_rss) / baseline_rss, 6),
            "elapsed_increase_seconds": round(head_elapsed - baseline_elapsed, 6),
            "elapsed_increase_ratio": round((head_elapsed - baseline_elapsed) / baseline_elapsed, 6),
            "report_bytes_delta": report_bytes_delta,
            "session_json_bytes_delta": lifecycle_session_bytes_delta,
            "communication_analysis_property_json_bytes_delta": communication_analysis_bytes_delta,
            "ip_fragment_analysis_property_json_bytes_delta": ip_fragment_analysis_bytes_delta,
            "capture_observation_property_json_bytes_delta": capture_observation_bytes_delta,
            "timing_evidence_property_json_bytes_delta": timing_evidence_bytes_delta,
            "batch_metadata_without_captures_json_bytes_delta": batch_metadata_bytes_delta,
            "correlated_flow_json_bytes_delta": int(head[0].get("correlated_flow_json_bytes", 0) - baseline[0].get("correlated_flow_json_bytes", 0)),
            "capabilities_json_bytes_delta": capabilities_bytes_delta,
            "capture_limitations_json_bytes_delta": capture_limitations_bytes_delta,
            "expected_additive_report_bytes_delta": expected_additive_report_bytes_delta,
            "unexplained_report_bytes_delta": report_bytes_delta - expected_additive_report_bytes_delta,
        },
        "raw_runs": runs,
        "acceptance": {
            "all_parity": all(parity.values()),
            "rss_improved": head_rss < baseline_rss,
            "elapsed_regression_within_15_percent": head_elapsed <= baseline_elapsed * 1.15,
        },
    }
    output = args.output_dir / "same-run-ab.json"
    output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "raw_runs"}, indent=2))

    if not summary["acceptance"]["all_parity"]:
        raise SystemExit("A/B parity failed; inspect same-run-ab.json")
    if not summary["acceptance"]["rss_improved"]:
        raise SystemExit("PacketSessionFact did not improve median peak RSS")
    if not summary["acceptance"]["elapsed_regression_within_15_percent"]:
        raise SystemExit("PacketSessionFact elapsed-time regression exceeded 15%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
