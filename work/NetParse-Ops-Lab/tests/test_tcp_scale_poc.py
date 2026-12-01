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
    from tools.tcp_scale_poc import profile_report_components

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
    assert 0 < profile["field_tree_share_of_report_ratio"] <= 1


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
