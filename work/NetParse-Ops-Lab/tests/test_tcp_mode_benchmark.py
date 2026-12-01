from pathlib import Path

from tools import tcp_mode_benchmark as benchmark


def test_exact_capture_generator_is_deterministic_and_hits_target_size(tmp_path: Path):
    first = tmp_path / "first.pcap"
    second = tmp_path / "second.pcap"
    a = benchmark.write_exact_capture(first, 32 * 1024, payload_size=512)
    b = benchmark.write_exact_capture(second, 32 * 1024, payload_size=512)

    assert first.stat().st_size == 32 * 1024
    assert second.stat().st_size == 32 * 1024
    assert a["sha256"] == b["sha256"]
    assert a["packets"] == b["packets"]
    assert a["sha256"] == benchmark.hashlib.sha256(first.read_bytes()).hexdigest()


def test_full_and_diagnostics_modes_preserve_tcp_diagnostic_semantics(tmp_path: Path):
    capture = tmp_path / "same-input.pcap"
    generated = benchmark.write_exact_capture(capture, 48 * 1024, payload_size=768)

    full = benchmark.run_isolated("full", capture, timeout=60)
    diagnostics = benchmark.run_isolated("diagnostics_only", capture, timeout=60)
    parity = benchmark.compare_semantics(full["summary"], diagnostics["summary"])

    assert parity["passed"] is True, parity
    assert full["packet_count"] == diagnostics["packet_count"] == generated["packets"]
    assert full["session_count"] == diagnostics["session_count"]
    assert full["report_json_bytes"] > 0
    assert diagnostics["report_json_bytes"] > 0
    assert full["peak_rss_bytes"] is not None
    assert diagnostics["peak_rss_bytes"] is not None


def test_compare_semantics_names_only_the_changed_contract():
    baseline = {
        "packet_count": 10,
        "session_count": 2,
        "protocol_counts": {"TCP": 10},
        "diagnostic_counts": {},
        "session_contract": [{"id": "flow-1", "handshake": "complete"}],
        "duplicate_ack_frames": [],
        "non_stream_finding_counts": {"TCP_HANDSHAKE_COMPLETE": 1},
        "sequence_geometry": [{"direction": "a", "gap_regions_total": 1}],
    }
    changed = dict(baseline)
    changed["sequence_geometry"] = [{"direction": "a", "gap_regions_total": 0}]

    result = benchmark.compare_semantics(baseline, changed)

    assert result["passed"] is False
    assert result["mismatches"] == ["sequence_geometry"]
