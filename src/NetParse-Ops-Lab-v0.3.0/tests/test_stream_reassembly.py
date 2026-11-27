"""Tests for the TCP stream reassembly stage (v0.3.0).

Covers: contiguous reassembly, sequence-space gaps, identical overlap
(retransmission), conflicting overlap, ISN-relative offsets, missing-SYN
fallback, sequence-number wraparound and out-of-order arrival.
"""
import hashlib

from netparse.stream import analyze_direction, analyze_streams


def seg(index, seq, data, ts=0.0, flags=()):
    return {"index": index, "seq": seq, "data": data, "timestamp": ts, "flags": list(flags)}


def test_contiguous_stream_is_reassembled():
    segments = [seg(1, 1001, b"AAAA"), seg(2, 1005, b"BBBB")]
    result = analyze_direction("10.0.0.1:1000", segments, 1000)

    assert result["unique_bytes"] == 8
    assert result["gaps"] == []
    assert result["coverage_ratio"] == 1.0
    assert len(result["reassembled"]) == 1
    assert result["reassembled"][0]["length"] == 8
    assert result["stream_sha256"] == hashlib.sha256(b"AAAABBBB").hexdigest()
    assert result["stream_preview_hex"] == b"AAAABBBB".hex()
    assert "TCP_STREAM_GAP" not in result["issues"]


def test_sequence_gap_is_detected_and_reported():
    segments = [seg(1, 1001, b"AAAA"), seg(2, 1021, b"BBBB")]
    result = analyze_direction("10.0.0.1:1000", segments, 1000)

    assert result["gaps"], "a hole in sequence space must be reported"
    assert result["gaps"][0]["bytes"] == 16
    assert result["gaps"][0]["start"] == 4
    assert result["gaps"][0]["end"] == 20
    assert result["coverage_ratio"] < 1.0
    assert "TCP_STREAM_GAP" in result["issues"]
    gap_finding = [f for f in result["findings"] if f["code"] == "TCP_STREAM_GAP"][0]
    assert gap_finding["severity"] == "warning"
    assert gap_finding["title_zh"]
    assert gap_finding["detail_zh"]
    assert gap_finding["standard"]
    # the gap must break the reassembly instead of silently joining both parts
    assert len(result["reassembled"]) == 2


def test_identical_overlap_is_retransmission_not_conflict():
    segments = [seg(1, 1001, b"AAAA"), seg(2, 1001, b"AAAA")]
    result = analyze_direction("10.0.0.1:1000", segments, 1000)

    assert result["conflicting_bytes"] == 0
    assert result["retransmitted_bytes"] == 4
    assert "TCP_STREAM_RETRANSMITTED" in result["issues"]
    assert "TCP_STREAM_OVERLAP_CONFLICT" not in result["issues"]
    assert len(result["reassembled"]) == 1
    assert result["reassembled"][0]["length"] == 4


def test_conflicting_overlap_is_an_error():
    # second segment starts at offset 2, so bytes 2..3 are delivered twice with
    # different content - a correct TCP stack never does this
    segments = [seg(1, 1001, b"AAAA"), seg(2, 1003, b"ZZZZ")]
    result = analyze_direction("10.0.0.1:1000", segments, 1000)

    assert result["conflicting_bytes"] == 2
    assert "TCP_STREAM_OVERLAP_CONFLICT" in result["issues"]
    conflict = [f for f in result["findings"] if f["code"] == "TCP_STREAM_OVERLAP_CONFLICT"][0]
    assert conflict["severity"] == "error"
    assert conflict["title_zh"]
    assert conflict["standard"]
    # reassembly keeps the first-seen bytes and does not duplicate them
    assert result["unique_bytes"] == 6
    assert len(result["reassembled"]) == 1
    assert result["reassembled"][0]["length"] == 6


def test_offsets_are_relative_to_isn():
    segments = [seg(1, 1001, b"AAAA")]
    result = analyze_direction("10.0.0.1:1000", segments, 1000)

    assert result["isn_known"] is True
    assert result["base_unknown"] is False
    assert result["first_offset"] == 0
    assert result["segments"][0]["offset"] == 0


def test_missing_syn_marks_base_unknown():
    segments = [seg(1, 5000, b"AAAA")]
    result = analyze_direction("10.0.0.1:1000", segments, None)

    assert result["base_unknown"] is True
    assert result["isn_known"] is False
    assert "TCP_STREAM_BASE_UNKNOWN" in result["issues"]
    assert result["first_offset"] == 0


def test_sequence_number_wraparound_is_handled():
    isn = (1 << 32) - 4
    segments = [
        seg(1, (isn + 1) % (1 << 32), b"AAAA"),
        seg(2, (isn + 1 + 4) % (1 << 32), b"BBBB"),
    ]
    result = analyze_direction("10.0.0.1:1000", segments, isn)

    assert result["gaps"] == []
    assert result["unique_bytes"] == 8
    assert len(result["reassembled"]) == 1
    assert result["reassembled"][0]["length"] == 8
    assert result["stream_sha256"] == hashlib.sha256(b"AAAABBBB").hexdigest()


def test_out_of_order_arrival_is_detected():
    # the second segment starts below the highest offset already observed
    segments = [seg(1, 1001, b"AAAAAAAA", ts=1.0), seg(2, 1003, b"CCCCCCCC", ts=2.0)]
    result = analyze_direction("10.0.0.1:1000", segments, 1000)

    assert result["out_of_order_packets"] == [2]
    assert "TCP_STREAM_OUT_OF_ORDER" in result["issues"]
    assert result["gaps"] == []


def test_pure_duplicate_is_not_reported_as_out_of_order():
    segments = [seg(1, 1001, b"AAAA", ts=1.0), seg(2, 1001, b"AAAA", ts=2.0)]
    result = analyze_direction("10.0.0.1:1000", segments, 1000)

    assert result["out_of_order_packets"] == []


def test_analyze_streams_splits_directions():
    class FakePacket:
        def __init__(self, index, payload):
            self.index = index
            self.payload_bytes = payload
            self.payload_hex = payload.hex()
            self.timestamp = float(index)

    items = [
        (FakePacket(1, b"AAAA"), ("10.0.0.1", 1000), ("10.0.0.2", 80),
         {"seq": 1000, "flags": ["SYN"], "payload_length": 4}),
        (FakePacket(2, b"BBBB"), ("10.0.0.1", 1000), ("10.0.0.2", 80),
         {"seq": 1001, "flags": [], "payload_length": 4}),
        (FakePacket(3, b"CCCC"), ("10.0.0.2", 80), ("10.0.0.1", 1000),
         {"seq": 5000, "flags": [], "payload_length": 4}),
    ]
    result = analyze_streams(items)

    assert set(result["directions"]) == {"10.0.0.1:1000", "10.0.0.2:80"}
    assert result["directions"]["10.0.0.1:1000"]["isn"] == 1000
    assert result["directions"]["10.0.0.2:80"]["base_unknown"] is True
    assert result["summary"]["directions_analyzed"] == 2
    assert result["summary"]["bytes_received"] == 12
