from pathlib import Path

from netparse.decoder import decode_packet
from netparse.pcap import read_capture
from netparse.sessions import analyze_sessions
from tools.tcp_scale_poc import scenarios, tcp_frame, write_pcap


def test_synthetic_tcp_frame_has_valid_ipv4_and_tcp_headers():
    frame = tcp_frame("192.0.2.1", "198.51.100.2", 12345, 443,
                      1000, 0, 0x18, b"hello", 1)
    packet = read_capture(
        b"\xd4\xc3\xb2\xa1" +
        (2).to_bytes(2, "little") + (4).to_bytes(2, "little") +
        bytes(8) + (65535).to_bytes(4, "little") + (1).to_bytes(4, "little") +
        (1).to_bytes(4, "little") + bytes(4) +
        len(frame).to_bytes(4, "little") + len(frame).to_bytes(4, "little") + frame
    )[0]
    parsed = decode_packet(packet)
    assert parsed.tcp is not None
    assert parsed.tcp["payload_length"] == 5
    assert parsed.ip["src"] == "192.0.2.1"
    assert "IPV4_CHECKSUM_MISMATCH" not in [d.code for d in parsed.diagnostics]


def test_edge_case_prelude_contains_same_sequence_payload_after_fin():
    # Deliberately invalid post-FIN overlap fixture. The valid FIN-overtakes-gap
    # case is asserted separately in test_stream_reassembly.py.
    items = scenarios()
    fin = next(i for i, item in enumerate(items) if item[6] == 0x11)
    later_payload = next(i for i, item in enumerate(items)
                         if i > fin and item[6] == 0x18 and item[4] == 1193)
    assert fin < later_payload
    assert items[fin][4] == items[later_payload][4]


def test_generated_capture_is_deterministic_and_decodable(tmp_path: Path):
    first = tmp_path / "first.pcap"
    second = tmp_path / "second.pcap"
    a = write_pcap(first, 32 * 1024, payload_size=256)
    b = write_pcap(second, 32 * 1024, payload_size=256)
    assert a["sha256"] == b["sha256"]
    assert a["packets"] == b["packets"]
    packets = read_capture(first.read_bytes())
    assert len(packets) == a["packets"]
    parsed = [decode_packet(packet) for packet in packets]
    assert all(packet.tcp is not None for packet in parsed)
    sessions = analyze_sessions(parsed)
    assert sessions
    assert any(len(session["findings"]) for session in sessions)

    # The generator intentionally reuses the original 4-tuple after a new SYN.
    reused = [
        session for session in sessions
        if 51000 in (session["endpoint_a"]["port"], session["endpoint_b"]["port"])
        and 443 in (session["endpoint_a"]["port"], session["endpoint_b"]["port"])
    ]
    assert len(reused) == 2
    assert [session["connection_generation"] for session in reused] == [1, 2]
    assert any(
        finding["code"] == "TCP_FOUR_TUPLE_REUSE"
        for finding in reused[1]["findings"]
    )
    assert reused[1]["reset_packets"]



def test_full_vs_diagnostics_benchmark_worker_compares_same_capture_modes(tmp_path: Path):
    from tools.tcp_scale_poc import worker

    capture = tmp_path / "mode-compare.pcap"
    generated = write_pcap(capture, 32 * 1024, payload_size=256)

    full = worker("python_full", capture, timeout=60)
    diagnostics = worker("python_diagnostics_only", capture, timeout=60)

    assert full["tcp_analysis_mode"] == "full"
    assert diagnostics["tcp_analysis_mode"] == "diagnostics_only"
    assert full["packet_count"] == diagnostics["packet_count"] == generated["packets"]
    assert full["session_count"] == diagnostics["session_count"]
    assert full["tcp_packet_count"] == diagnostics["tcp_packet_count"]
    assert full["non_stream_finding_counts"] == diagnostics["non_stream_finding_counts"]
    assert full["report_bytes"] > 0
    assert diagnostics["report_bytes"] > 0
    assert full["peak_rss_bytes"] > 0
    assert diagnostics["peak_rss_bytes"] > 0



def test_report_component_profiler_counts_nested_fields_without_losing_metadata():
    from tools.tcp_scale_poc import json_property_size_bytes, profile_report_components

    report = {
        "packets": [{
            "index": 1,
            "frame_hex": "aabbccdd",
            "payload_hex": "1122",
            "fields": [{
                "name": "TCP",
                "description": "transport",
                "raw_hex": "aabb",
                "children": [{
                    "name": "Window",
                    "description": "advertised window",
                    "raw_hex": "0010",
                    "children": [],
                }],
            }],
        }],
        "sessions": [{"findings": []}],
        "capture_observation": {
            "schema_version": "capture-observation-1",
            "packet_statistics": {"packet_count": 1, "truncated_packet_count": 0},
        },
        "timing_evidence": {
            "timestamp_completeness": "partial",
            "chronology_source": "capture_frame_order_fallback",
            "timing_metrics_status": "unavailable",
            "missing_timestamp_count": 1,
            "missing_timestamp_frames": [2],
            "caveat": "One packet has no capture timestamp.",
        },
        "diagnostic_counts": {"warning": 1},
        "protocol_counts": {"TCP": 1},
    }
    profile = profile_report_components(report)

    assert profile["packet_count"] == 1
    assert profile["session_count"] == 1
    assert profile["field_node_count"] == 2
    assert profile["field_description_characters"] == len("transport") + len("advertised window")
    assert profile["field_raw_hex_characters"] == 8
    assert profile["frame_preview_bytes"] == 4
    assert profile["payload_preview_bytes"] == 2
    assert profile["field_tree_json_bytes"] > 0
    assert profile["packet_metadata_without_fields_json_bytes"] > 0
    assert profile["capture_observation_property_json_bytes"] == json_property_size_bytes(
        "capture_observation", report["capture_observation"]
    )
    assert profile["timing_evidence_property_json_bytes"] == json_property_size_bytes(
        "timing_evidence", report["timing_evidence"]
    )
    assert 0 < profile["field_tree_share_of_report_ratio"] <= 1


def test_batch_metadata_profiler_accounts_all_top_level_fields_except_captures():
    from tools.tcp_scale_poc import batch_metadata_without_captures_json_bytes, json_size_bytes

    api_report = {
        "analysis_mode": "multi-point-capture-comparison",
        "captures": [{"packet_count": 1}],
        "correlated_flows": [{"time_comparability": {"status": "NOT_COMPARABLE"}}],
        "correlation_limitations": ["raw timestamps are not cross-clock comparable"],
        "multi_point_flow_count": 1,
    }
    expected = json_size_bytes({
        key: value for key, value in api_report.items() if key != "captures"
    }) - 2
    assert batch_metadata_without_captures_json_bytes(api_report) == expected


def test_correlated_flow_semantic_projection_ignores_only_clock_metadata():
    from tools.tcp_scale_poc import correlated_flow_semantic_projection

    baseline = [{
        "flow_key": "tcp-flow-a",
        "correlation_method": "exact_4tuple_and_initial_syn_isn",
        "time_comparability": None,
        "segment_visibility": [{
            "signature": "segment-a",
            "timestamp_spread_seconds": 30.0,
            "present_at": [{
                "capture_file": "a.pcap",
                "capture_point": "client",
                "timestamps": [10.0],
            }],
        }],
    }]
    current = [{
        "flow_key": "tcp-flow-a",
        "correlation_method": "exact_4tuple_and_initial_syn_isn",
        "time_comparability": {
            "status": "NOT_COMPARABLE",
            "reason_codes": ["CLOCK_DOMAIN_UNKNOWN", "CLOCK_MODEL_NOT_PROVIDED"],
        },
        "segment_visibility": [{
            "signature": "segment-a",
            "timestamp_spread_seconds": None,
            "present_at": [{
                "capture_file": "a.pcap",
                "capture_point": "client",
                "timestamps": [10.0],
                "timestamp_basis": "raw_capture_timestamp",
                "timestamp_available": [True],
            }],
        }],
    }]
    assert correlated_flow_semantic_projection(current) == correlated_flow_semantic_projection(baseline)

    changed = [{
        **current[0],
        "correlation_method": "ambiguous_candidate",
    }]
    assert correlated_flow_semantic_projection(changed) != correlated_flow_semantic_projection(baseline)


def test_inline_and_on_demand_packet_details_preserve_tcp_evidence_and_reduce_report():
    from pathlib import Path
    from tools.tcp_scale_poc import worker

    capture = Path("samples/tcp_ops_lab.pcap").resolve()
    for engine in ("python_full", "python_diagnostics_only"):
        inline = worker(engine, capture, timeout=60, packet_detail_mode="inline")
        on_demand = worker(engine, capture, timeout=60, packet_detail_mode="on_demand")
        assert inline["packet_count"] == on_demand["packet_count"]
        assert inline["session_count"] == on_demand["session_count"]
        assert inline["tcp_packet_count"] == on_demand["tcp_packet_count"]
        assert inline["non_stream_finding_counts"] == on_demand["non_stream_finding_counts"]
        assert inline["stream_finding_counts"] == on_demand["stream_finding_counts"]
        assert on_demand["report_bytes"] < inline["report_bytes"]
        assert inline["report_components"]["field_node_count"] > 0
        assert on_demand["report_components"]["field_node_count"] == 0


def test_scale_capture_generator_does_not_overshoot_service_limit(tmp_path):
    from tools.tcp_scale_poc import write_pcap

    target_bytes = 1024 * 1024
    metadata = write_pcap(tmp_path / "bounded.pcap", target_bytes)
    assert metadata["bytes"] <= target_bytes
    assert metadata["bytes"] > target_bytes - 1300


def test_cli_honors_packet_detail_mode_for_single_engine_runs(monkeypatch, tmp_path):
    import sys
    import tools.tcp_scale_poc as poc

    calls = []
    monkeypatch.setattr(sys, "argv", [
        "tcp_scale_poc.py", "--sizes-mib", "1",
        "--packet-detail-mode", "on_demand",
        "--output-dir", str(tmp_path),
    ])
    monkeypatch.setattr(poc, "run_isolated",
        lambda engine, path, timeout, packet_detail_mode="inline":
            calls.append((engine, packet_detail_mode)) or {})
    poc.main()
    assert calls == [("python", "on_demand"), ("tshark", "on_demand")]


def test_scale_capture_sha256_covers_the_complete_pcap_file(tmp_path):
    import hashlib
    from tools.tcp_scale_poc import write_pcap

    capture = tmp_path / "complete-hash.pcap"
    metadata = write_pcap(capture, 1024 * 1024)
    assert metadata["sha256"] == hashlib.sha256(capture.read_bytes()).hexdigest()



def test_file_backed_classic_pcap_iterator_matches_bytes_and_preserves_cursor(tmp_path):
    from netparse.pcap import iter_capture
    from tools.tcp_scale_poc import write_pcap

    capture = tmp_path / "classic-stream.pcap"
    metadata = write_pcap(capture, 128 * 1024, payload_size=512)
    raw = capture.read_bytes()
    expected = list(iter_capture(raw))

    with capture.open("rb") as source:
        source.seek(7)
        actual = list(iter_capture(source))
        assert source.tell() == 7

    assert metadata["packets"] == len(actual) == len(expected)
    assert [
        (p.index, p.timestamp, p.captured_len, p.original_len, p.link_type, p.data_offset, p.data)
        for p in actual
    ] == [
        (p.index, p.timestamp, p.captured_len, p.original_len, p.link_type, p.data_offset, p.data)
        for p in expected
    ]


def test_file_backed_pcapng_iterator_matches_bytes_for_enhanced_packet_block():
    import io
    import struct
    from netparse.pcap import iter_capture
    from tools.tcp_scale_poc import tcp_frame

    frame = tcp_frame("192.0.2.10", "198.51.100.20", 12345, 443, 1000, 0, 0x18, b"stream", 1)
    shb = (
        b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 28)
        + b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1)
        + struct.pack("<I", 28)
    )
    idb = b"\x01\x00\x00\x00" + struct.pack("<IHHI", 20, 1, 0, 65535) + struct.pack("<I", 20)
    padded = frame + bytes((-len(frame)) % 4)
    epb_length = 32 + len(padded)
    epb = (
        b"\x06\x00\x00\x00" + struct.pack("<I", epb_length)
        + struct.pack("<IIIII", 0, 0, 1_000_000, len(frame), len(frame))
        + padded + struct.pack("<I", epb_length)
    )
    capture = shb + idb + epb

    expected = list(iter_capture(capture))
    actual = list(iter_capture(io.BytesIO(capture)))
    assert len(actual) == len(expected) == 1
    assert actual[0].data == expected[0].data == frame
    assert actual[0].data_offset == expected[0].data_offset


def test_service_accepts_file_backed_capture_for_single_and_batch_analysis():
    import io
    from pathlib import Path
    from netparse.service import analyze_capture, analyze_capture_batch

    capture_path = Path("samples/tcp_ops_lab.pcap")
    raw = capture_path.read_bytes()
    single_bytes = analyze_capture(raw, capture_path.name, packet_detail_mode="on_demand")
    single_stream = analyze_capture(io.BytesIO(raw), capture_path.name, packet_detail_mode="on_demand")
    assert single_stream["capture_sha256"] == single_bytes["capture_sha256"]
    assert single_stream["packet_count"] == single_bytes["packet_count"]
    assert single_stream["session_count"] == single_bytes["session_count"]
    assert single_stream["packets"] == single_bytes["packets"]
    assert single_stream["sessions"] == single_bytes["sessions"]

    batch_bytes = analyze_capture_batch(
        [{"filename": capture_path.name, "data": raw}],
        packet_detail_mode="on_demand",
    )
    batch_stream = analyze_capture_batch(
        [{"filename": capture_path.name, "data": io.BytesIO(raw)}],
        packet_detail_mode="on_demand",
    )
    assert batch_stream["captures"][0]["capture_sha256"] == batch_bytes["captures"][0]["capture_sha256"]
    assert batch_stream["captures"][0]["packet_count"] == batch_bytes["captures"][0]["packet_count"]
    assert batch_stream["captures"][0]["packets"] == batch_bytes["captures"][0]["packets"]
    assert batch_stream["correlated_flow_count"] == batch_bytes["correlated_flow_count"]


def test_file_backed_big_endian_pcapng_epb_spb_and_truncation_cursor(tmp_path):
    import io
    import struct
    import pytest
    from netparse.pcap import CaptureError, iter_capture
    from tools.tcp_scale_poc import tcp_frame

    def block(kind, body):
        length = 12 + len(body)
        return struct.pack(">II", kind, length) + body + struct.pack(">I", length)

    frame_a = tcp_frame("192.0.2.10", "198.51.100.20", 12345, 443, 1000, 0, 0x18, b"epb", 1)
    frame_b = tcp_frame("192.0.2.11", "198.51.100.21", 12346, 443, 2000, 0, 0x18, b"spb", 2)
    shb = block(0x0A0D0D0A, struct.pack(">IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(1, struct.pack(">HHI", 1, 0, 65535))
    epb_body = struct.pack(">IIIII", 0, 0, 1_234_567, len(frame_a), len(frame_a))
    epb = block(6, epb_body + frame_a + bytes((-len(frame_a)) % 4))
    spb_body = struct.pack(">I", len(frame_b)) + frame_b + bytes((-len(frame_b)) % 4)
    spb = block(3, spb_body)
    raw = shb + idb + epb + spb

    expected = list(iter_capture(raw))
    with io.BytesIO(raw) as source:
        source.seek(9)
        actual = list(iter_capture(source))
        assert source.tell() == 9

    assert len(actual) == len(expected) == 2
    assert [
        (p.index, p.timestamp, p.captured_len, p.original_len, p.link_type, p.interface_id, p.data_offset, p.data)
        for p in actual
    ] == [
        (p.index, p.timestamp, p.captured_len, p.original_len, p.link_type, p.interface_id, p.data_offset, p.data)
        for p in expected
    ]
    assert actual[0].data == frame_a and actual[1].data == frame_b

    broken = io.BytesIO(raw[:-1])
    broken.seek(3)
    with pytest.raises(CaptureError):
        list(iter_capture(broken))
    assert broken.tell() == 3
