"""Tests for the TCP stream reassembly stage (v0.3.1).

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


def test_first_captured_bytes_win_even_when_later_packet_has_lower_sequence():
    # Packet 1 is observed first at offset 2. Packet 2 later fills offset 0
    # but conflicts on 2..3; the reassembler must retain packet 1's bytes.
    segments = [seg(1, 1003, b"ZZZZ", ts=1.0), seg(2, 1001, b"AAAA", ts=2.0)]
    result = analyze_direction("10.0.0.1:1000", segments, 1000)

    assert result["conflicting_bytes"] == 2
    assert result["out_of_order_packets"] == [2]
    assert result["stream_preview_hex"] == b"AAZZZZ".hex()
    assert result["stream_sha256"] == hashlib.sha256(b"AAZZZZ").hexdigest()


def test_midstream_late_pre_anchor_segment_uses_negative_offset_not_four_gib():
    segments = [seg(1, 5000, b"AAAA", ts=1.0), seg(2, 4996, b"BBBB", ts=2.0)]
    result = analyze_direction("10.0.0.1:1000", segments, None)

    assert result["base_unknown"] is True
    assert result["first_offset"] == -4
    assert result["last_offset"] == 4
    assert result["gaps"] == []
    assert result["out_of_order_packets"] == [2]
    # Offset zero remains the first-observed segment, not the earlier sequence.
    assert result["stream_preview_hex"] == b"AAAA".hex()


def test_late_disjoint_segment_before_previous_range_is_out_of_order():
    segments = [seg(1, 1001, b"AAAA", ts=1.0), seg(2, 997, b"BBBB", ts=2.0)]
    result = analyze_direction("10.0.0.1:1000", segments, 1000)

    assert result["out_of_order_packets"] == [2]
    assert result["gaps"] == []
    assert result["reassembled"][0]["offset"] == -4
    assert result["reassembled"][0]["length"] == 8


def test_three_repeated_transmissions_count_each_duplicate_delivery_once():
    segments = [
        seg(1, 1001, b"DATA", ts=1.0),
        seg(2, 1001, b"DATA", ts=2.0),
        seg(3, 1001, b"DATA", ts=3.0),
    ]
    result = analyze_direction("10.0.0.1:1000", segments, 1000)

    assert result["unique_bytes"] == 4
    assert result["retransmitted_bytes"] == 8
    assert result["overlapping_bytes"] == 8
    assert result["identical_overlap_bytes"] == 8
    assert result["conflicting_bytes"] == 0


def test_gap_totals_remain_exact_when_detail_list_is_truncated():
    segments = [seg(i + 1, 1001 + i * 10, b"X", ts=float(i)) for i in range(22)]
    result = analyze_direction("10.0.0.1:1000", segments, 1000)

    assert len(result["gaps"]) == 20
    assert result["gap_regions_total"] == 21
    assert result["gaps_truncated"] == 1
    assert result["gap_bytes_total"] == 21 * 9


def test_exact_half_sequence_space_distance_is_flagged_ambiguous():
    segments = [seg(1, 1001, b"A"), seg(2, (1001 + (1 << 31)) % (1 << 32), b"B")]
    result = analyze_direction("10.0.0.1:1000", segments, 1000)

    assert result["ambiguous_sequence_packets"] == [2]
    assert "TCP_STREAM_SEQUENCE_AMBIGUOUS" in result["issues"]


def test_randomized_overlap_counters_match_first_arrival_reference():
    import random

    rng = random.Random(20261129)
    for case in range(40):
        segments = []
        reference = {}
        overlap_bytes = conflicting_bytes = out_of_order = 0
        max_end = None
        for index in range(1, 18):
            offset = rng.randint(-12, 35)
            payload = bytes(rng.randrange(256) for _ in range(rng.randint(1, 9)))
            segments.append(seg(index, 1001 + offset, payload, ts=float(index)))
            new_bytes = 0
            for pos, value in enumerate(payload, offset):
                if pos in reference:
                    overlap_bytes += 1
                    if reference[pos] != value:
                        conflicting_bytes += 1
                else:
                    reference[pos] = value
                    new_bytes += 1
            if max_end is not None and offset < max_end and new_bytes:
                out_of_order += 1
            max_end = offset + len(payload) if max_end is None else max(max_end, offset + len(payload))

        result = analyze_direction(f"case-{case}", segments, 1000)
        assert result["unique_bytes"] == len(reference)
        assert result["overlapping_bytes"] == overlap_bytes
        assert result["retransmitted_bytes"] == overlap_bytes
        assert result["conflicting_bytes"] == conflicting_bytes
        assert len(result["out_of_order_packets"]) == out_of_order


def test_fin_arrives_before_missing_earlier_payload_and_gap_is_filled():
    """A later-sequence FIN may be observed before a segment that fills an earlier gap."""
    class FakePacket:
        def __init__(self, index, payload, timestamp):
            self.index = index
            self.payload_bytes = payload
            self.payload_hex = payload.hex()
            self.timestamp = timestamp

    src = ("10.0.0.1", 1000)
    dst = ("10.0.0.2", 443)
    items = [
        (FakePacket(1, b"", 1.0), src, dst,
         {"seq": 1000, "flags": ["SYN"], "payload_length": 0}),
        (FakePacket(2, b"AAAA", 2.0), src, dst,
         {"seq": 1001, "flags": ["ACK"], "payload_length": 4}),
        (FakePacket(3, b"CCCC", 3.0), src, dst,
         {"seq": 1009, "flags": ["ACK"], "payload_length": 4}),
        # FIN sequence is immediately after CCCC. It overtakes bytes 1005..1008.
        (FakePacket(4, b"", 4.0), src, dst,
         {"seq": 1013, "flags": ["FIN", "ACK"], "payload_length": 0}),
        # The missing lower sequence range is observed after the FIN.
        (FakePacket(5, b"BBBB", 5.0), src, dst,
         {"seq": 1005, "flags": ["ACK"], "payload_length": 4}),
    ]

    result = analyze_streams(items)
    direction = result["directions"]["10.0.0.1:1000"]

    assert direction["unique_bytes"] == 12
    assert direction["gaps"] == []
    assert direction["gap_regions_total"] == 0
    assert direction["out_of_order_packets"] == [5]
    assert len(direction["reassembled"]) == 1
    assert direction["reassembled"][0]["offset"] == 0
    assert direction["reassembled"][0]["length"] == 12
    assert direction["stream_preview_hex"] == b"AAAABBBBCCCC".hex()
    assert direction["stream_sha256"] == hashlib.sha256(b"AAAABBBBCCCC").hexdigest()


def test_rst_arrives_before_late_payload_capture_preserves_observed_bytes():
    class FakePacket:
        def __init__(self, index, payload):
            self.index = index
            self.payload_bytes = payload
            self.payload_hex = payload.hex()
            self.timestamp = float(index)

    client = ("10.0.0.1", 40000)
    server = ("10.0.0.2", 443)
    items = [
        (FakePacket(1, b""), client, server,
         {"seq": 1000, "flags": ["SYN"], "payload_length": 0}),
        (FakePacket(2, b""), server, client,
         {"seq": 2005, "flags": ["RST", "ACK"], "payload_length": 0}),
        (FakePacket(3, b"DATA"), server, client,
         {"seq": 2001, "flags": ["ACK"], "payload_length": 4}),
    ]
    result = analyze_streams(items)
    direction = result["directions"]["10.0.0.2:443"]

    assert direction["unique_bytes"] == 4
    assert direction["gaps"] == []
    assert direction["stream_preview_hex"] == b"DATA".hex()



def test_diagnostics_only_preserves_sequence_geometry_without_payload_bytes():
    from netparse.stream import analyze_direction_diagnostics

    result = analyze_direction_diagnostics("10.0.0.1:1000", [
        {"index": 1, "seq": 1001, "length": 4, "timestamp": 1.0, "flags": ["ACK"]},
        {"index": 2, "seq": 1013, "length": 4, "timestamp": 2.0, "flags": ["ACK"]},
        {"index": 3, "seq": 1003, "length": 4, "timestamp": 3.0, "flags": ["ACK"]},
    ], 1000)

    assert result["mode"] == "diagnostics_only"
    assert result["payload_retained"] is False
    assert result["payload_content_status"] == "not_requested"
    assert result["gaps"] == [{"start": 8, "end": 12, "bytes": 4, "kind": "capture_or_loss_gap"}]
    assert result["overlapping_bytes"] == 2
    assert result["overlap_content_status"] == "not_checked"
    assert result["conflicting_bytes"] is None
    assert result["stream_sha256"] is None
    assert result["reassembled"] == []
    assert "TCP_STREAM_GAP" in result["issues"]
    assert "TCP_STREAM_OVERLAP_UNVERIFIED" in result["issues"]


def test_analyze_streams_diagnostics_mode_uses_payload_length_not_payload_buffer():
    class FakePacket:
        def __init__(self, index, timestamp):
            self.index = index
            self.timestamp = timestamp
            self.payload_bytes = b""
            self.payload_hex = ""

    src, dst = ("10.8.0.1", 40000), ("10.8.0.2", 443)
    items = [
        (FakePacket(1, 1.0), src, dst, {"seq": 1000, "flags": ["SYN"], "payload_length": 0}),
        (FakePacket(2, 2.0), src, dst, {"seq": 1001, "flags": ["ACK"], "payload_length": 4}),
        (FakePacket(3, 3.0), src, dst, {"seq": 1013, "flags": ["ACK"], "payload_length": 4}),
    ]
    result = analyze_streams(items, mode="diagnostics_only")
    direction = result["directions"]["10.8.0.1:40000"]

    assert direction["payload_bytes_received"] == 8
    assert direction["gaps"][0]["bytes"] == 8
    assert direction["reassembly_status"] == "not_requested"
    assert direction["stream_sha256"] is None
    assert result["summary"]["mode"] == "diagnostics_only"
