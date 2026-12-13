from __future__ import annotations

import argparse
import difflib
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

# All changed runtime modules under netparse/ and tools/ are conservatively
# treated as TCP-sensitive except the RTCP leaf parser and this A/B orchestrator.
# RTCP is imported by the shared decoder but is not executed by TCP-only captures;
# the orchestrator only measures the workers and is not part of their application.
# Any new runtime module is TCP-sensitive by default (safe failure).
NON_TCP_RUNTIME_EXEMPT_PATHS = {
    "netparse/protocols/rtcp.py",
    "tools/compare_tcp_session_facts.py",
}

# Exact non-TCP insertion scopes for RTCP-only code inside shared modules.
# Any other edit to these files remains TCP-sensitive by default.
_NON_TCP_SCOPED_INSERTIONS = {
    "netparse/communications.py": (
        "                        \"rtcp_packet_offset\": rtcp_packet.get(\"packet_offset\"),",
        "                        \"rtcp_packet_length\": rtcp_packet.get(\"length\"),",
    ),
    "netparse/decoder.py": (
        "                        for report_block in rtcp_packet.get(\"report_blocks\", []):",
        "                            try:",
        "                                report_offset = int(report_block[\"report_block_offset\"])",
        "                                report_index = int(report_block.get(\"report_block_index\", 0)) + 1",
        "                            except (KeyError, TypeError, ValueError):",
        "                                continue",
        "                            report_fields = (",
        "                                (\"Report Target SSRC\", 0, 32, \"ssrc\", None),",
        "                                (\"Fraction Lost\", 4, 8, \"fraction_lost\", \"1/256\"),",
        "                                (\"Cumulative Packets Lost\", 5, 24, \"cumulative_packets_lost\", \"packets\"),",
        "                                (\"Highest Extended Sequence\", 8, 32, \"highest_sequence\", \"sequence number\"),",
        "                                (\"Interarrival Jitter\", 12, 32, \"interarrival_jitter\", \"RTP clock ticks\"),",
        "                                (\"Last SR Timestamp\", 16, 32, \"lsr\", \"compact NTP\"),",
        "                                (\"Delay Since Last SR\", 20, 32, \"dlsr\", \"1/65536 seconds\"),",
        "                            )",
        "                            for label, relative_offset, bit_length, value_key, unit in report_fields:",
        "                                field_offset = report_offset + relative_offset",
        "                                field_size = bit_length // 8",
        "                                field_end = field_offset + field_size",
        "                                if field_offset < 0 or field_end > len(udp_payload):",
        "                                    continue",
        "                                raw = udp_payload[field_offset:field_end]",
        "                                add_field(",
        "                                    out.fields,",
        "                                    f\"RTCP Report Block {report_index} {label}\",",
        "                                    \"RTCP\", 0, abs_off + 8 + field_offset,",
        "                                    bit_length, raw, report_block.get(value_key),",
        "                                    unit=unit, spec=\"RFC 3550\",",
        "                                )",
    ),
}
_NON_TCP_SCOPED_CONTEXT = {
    "netparse/communications.py": (
        'for rtcp_packet in rtcp.get("packets", []):',
        'if name in {"SR", "RR"}:',
        'for block in rtcp_packet.get("report_blocks", []):',
    ),
    "netparse/decoder.py": (
        "if rtcp is not None:",
        "for rtcp_packet in rtcp_packets:",
    ),
}
RUNTIME_ROOTS = ("netparse", "tools")
RUNTIME_CONFIG_PATHS = (
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "setup.py",
    "setup.cfg",
)
NON_TCP_RSS_REGRESSION_BUDGET_RATIO = 0.05


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_declared_non_tcp_scoped_insertion(
    relative_path: str,
    baseline_text: str,
    head_text: str,
) -> bool:
    """Accept only a precise insertion inside a declared RTCP-only context."""
    expected = _NON_TCP_SCOPED_INSERTIONS.get(relative_path)
    context_markers = _NON_TCP_SCOPED_CONTEXT.get(relative_path)
    if expected is None or context_markers is None:
        return False

    baseline_lines = baseline_text.splitlines()
    head_lines = head_text.splitlines()
    matcher = difflib.SequenceMatcher(a=baseline_lines, b=head_lines, autojunk=False)
    changed_opcodes = [
        (tag, i1, i2, j1, j2)
        for tag, i1, i2, j1, j2 in matcher.get_opcodes()
        if tag != "equal"
    ]
    # One exact insertion only. Every other edit shape remains TCP-sensitive.
    if len(changed_opcodes) != 1:
        return False
    tag, _i1, _i2, j1, j2 = changed_opcodes[0]
    if tag != "insert" or tuple(head_lines[j1:j2]) != expected:
        return False

    prefix = head_lines[max(0, j1 - 120):j1]
    cursor = -1
    for marker in context_markers:
        found = next(
            (index for index in range(cursor + 1, len(prefix)) if marker in prefix[index]),
            None,
        )
        if found is None:
            return False
        cursor = found
    return True

def changed_tcp_pipeline_paths(baseline_root: Path, head_root: Path) -> list[str]:
    """Return changed runtime sources that can affect the shared TCP pipeline.

    The only leaf-parser exemption is protocols/rtcp.py: it is imported by the
    shared decoder but is not executed by a TCP-only capture. Any other changed
    or newly added Python module under netparse/ or tools/ is treated as
    TCP-sensitive by default, so newly introduced shared modules fail safely.
    """
    relative_paths: set[str] = set()
    for source_root in RUNTIME_ROOTS:
        for base in (baseline_root, head_root):
            root = base / source_root
            if root.exists():
                relative_paths.update(
                    path.relative_to(base).as_posix()
                    for path in root.rglob("*.py")
                    if "__pycache__" not in path.parts
                )
    relative_paths.update(RUNTIME_CONFIG_PATHS)

    changed: list[str] = []
    for relative in sorted(relative_paths):
        if relative in NON_TCP_RUNTIME_EXEMPT_PATHS:
            continue
        baseline_path = baseline_root / relative
        head_path = head_root / relative
        if baseline_path.is_file() != head_path.is_file():
            changed.append(relative)
            continue
        if not baseline_path.is_file():
            continue
        if file_sha256(baseline_path) != file_sha256(head_path):
            if _is_declared_non_tcp_scoped_insertion(
                relative,
                baseline_path.read_text(encoding="utf-8"),
                head_path.read_text(encoding="utf-8"),
            ):
                continue
            changed.append(relative)
    return changed


def evaluate_rss_acceptance(
    baseline_rss_bytes: float,
    head_rss_bytes: float,
    *,
    tcp_pipeline_changed: bool,
) -> dict:
    """Apply a scope-appropriate RSS gate without weakening TCP-path checks."""
    if baseline_rss_bytes <= 0 or head_rss_bytes <= 0:
        return {
            "mode": "invalid_measurement",
            "acceptable": False,
            "rss_improved": False,
            "regression_ratio": None,
            "budget_ratio": None,
        }
    regression_ratio = (head_rss_bytes - baseline_rss_bytes) / baseline_rss_bytes
    if tcp_pipeline_changed:
        improved = head_rss_bytes < baseline_rss_bytes
        return {
            "mode": "tcp_pipeline_improvement_required",
            "acceptable": improved,
            "rss_improved": improved,
            "regression_ratio": round(regression_ratio, 6),
            "budget_ratio": 0.0,
        }
    within_budget = head_rss_bytes <= (
        baseline_rss_bytes * (1.0 + NON_TCP_RSS_REGRESSION_BUDGET_RATIO)
    )
    return {
        "mode": "non_tcp_change_5_percent_rss_budget",
        "acceptable": within_budget,
        "rss_improved": head_rss_bytes < baseline_rss_bytes,
        "regression_ratio": round(regression_ratio, 6),
        "budget_ratio": NON_TCP_RSS_REGRESSION_BUDGET_RATIO,
    }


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
    changed_tcp_paths = changed_tcp_pipeline_paths(baseline_root, ROOT)
    tcp_pipeline_changed = bool(changed_tcp_paths)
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
    rss_gate = evaluate_rss_acceptance(
        baseline_rss,
        head_rss,
        tcp_pipeline_changed=tcp_pipeline_changed,
    )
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
        "changed_tcp_pipeline_paths": changed_tcp_paths,
        "tcp_pipeline_changed": tcp_pipeline_changed,
        "rss_acceptance_mode": rss_gate["mode"],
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
        "sample_metrics": {
            label: [
                {
                    "peak_rss_bytes": int(row["peak_rss_bytes"]),
                    "elapsed_seconds": round(float(row["elapsed_seconds"]), 6),
                    "report_bytes": int(row["report_bytes"]),
                }
                for row in rows
            ]
            for label, rows in runs.items()
        },
        "rss_acceptance": rss_gate,
        "acceptance": {
            "all_parity": all(parity.values()),
            "rss_improved": head_rss < baseline_rss,
            "rss_acceptable_for_change_scope": rss_gate["acceptable"],
            "elapsed_regression_within_15_percent": head_elapsed <= baseline_elapsed * 1.15,
        },
    }
    output = args.output_dir / "same-run-ab.json"
    output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "raw_runs"}, indent=2))

    if not summary["acceptance"]["all_parity"]:
        raise SystemExit("A/B parity failed; inspect same-run-ab.json")
    if not summary["acceptance"]["rss_acceptable_for_change_scope"]:
        raise SystemExit(
            "TCP session-facts RSS gate failed for change scope "
            f"{summary['rss_acceptance_mode']}; inspect sample_metrics and rss_acceptance"
        )
    if not summary["acceptance"]["elapsed_regression_within_15_percent"]:
        raise SystemExit("PacketSessionFact elapsed-time regression exceeded 15%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
