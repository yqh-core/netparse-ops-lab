from netparse.communications import _sequence_stats
from netparse.service import _attach_rtp_media_legs


def _rtp_item(frame, sequence, wall_timestamp, timestamp_available=True):
    return {
        "frame": frame,
        # This value may be frame-order fallback when the capture timestamp is
        # absent; tests prove it is never used as a wall-clock metric.
        "timestamp": float(frame),
        "wall_timestamp": wall_timestamp,
        "timestamp_available": timestamp_available,
        "rtp": {
            "sequence_number": sequence,
            "datagram_length": 52,
            "payload_length": 40,
        },
    }


def test_rtp_flow_timing_is_available_only_when_every_evidence_frame_is_timestamped():
    stats = _sequence_stats([
        _rtp_item(1, 100, 100.000),
        _rtp_item(2, 101, 100.020),
        _rtp_item(3, 102, 100.040),
    ])

    assert stats["timestamp_completeness"] == "complete"
    assert stats["timing_metrics_status"] == "available"
    assert stats["timestamp_frame_count"] == 3
    assert stats["timestamp_available_count"] == 3
    assert stats["timestamp_missing_count"] == 0
    assert stats["timing_evidence_frame_count"] == 3
    assert stats["first_timestamp"] == 100.0
    assert stats["last_timestamp"] == 100.04
    assert stats["median_interarrival_ms"] == 20.0


def test_rtp_flow_with_partial_timestamps_suppresses_all_wall_clock_metrics():
    stats = _sequence_stats([
        _rtp_item(1, 100, 100.000),
        _rtp_item(2, 101, None, timestamp_available=False),
        _rtp_item(3, 102, 100.040),
    ])

    assert stats["timestamp_completeness"] == "partial"
    assert stats["timing_metrics_status"] == "unavailable_timestamp_partial"
    assert stats["timestamp_frame_count"] == 3
    assert stats["timestamp_available_count"] == 2
    assert stats["timestamp_missing_count"] == 1
    assert stats["timing_evidence_frame_count"] == 0
    assert stats["first_timestamp"] is None
    assert stats["last_timestamp"] is None
    assert stats["median_interarrival_ms"] is None


def test_rtp_flow_with_no_usable_timestamps_is_unavailable_not_partial():
    stats = _sequence_stats([
        _rtp_item(1, 100, None, timestamp_available=False),
        _rtp_item(2, 101, None, timestamp_available=False),
        _rtp_item(3, 102, None, timestamp_available=False),
    ])

    assert stats["timestamp_completeness"] == "unavailable"
    assert stats["timing_metrics_status"] == "unavailable_timestamp_all_missing"
    assert stats["timestamp_frame_count"] == 3
    assert stats["timestamp_available_count"] == 0
    assert stats["timestamp_missing_count"] == 3
    assert stats["timing_evidence_frame_count"] == 0
    assert stats["first_timestamp"] is None
    assert stats["last_timestamp"] is None
    assert stats["median_interarrival_ms"] is None


def test_rtp_flow_rejects_non_finite_capture_timestamps():
    stats = _sequence_stats([
        _rtp_item(1, 100, 100.0),
        _rtp_item(2, 101, float("nan")),
    ])

    assert stats["timestamp_completeness"] == "partial"
    assert stats["timestamp_available_count"] == 1
    assert stats["timestamp_missing_count"] == 1
    assert stats["timing_evidence_frame_count"] == 0
    assert stats["median_interarrival_ms"] is None


def test_media_leg_exposes_timestamp_completeness_counts_and_timing_evidence():
    flow_stats = _sequence_stats([
        _rtp_item(1, 100, 100.0),
        _rtp_item(2, 101, None, timestamp_available=False),
        _rtp_item(3, 102, 100.04),
    ])
    flow = {
        **flow_stats,
        "call_id": "private-call-id-must-not-be-serialized",
        "negotiation_id": "private-negotiation",
        "media_index": 0,
        "mid": "audio",
        "src_ip": "192.0.2.1",
        "src_port": 40000,
        "dst_ip": "192.0.2.2",
        "dst_port": 50000,
        "ssrc": 0x12345678,
        "payload_type": 0,
        "codec": "PCMU",
        "clock_rate": 8000,
        "packet_count": 3,
        "evidence_frames": [1, 2, 3],
        "media_match": {
            "rtp_direction": "offerer_to_answerer",
            "offer_frame": 1,
            "answer_frame": 2,
            "effective_from": 2,
            "effective_until": None,
        },
    }
    analysis = {
        "observation_scope": {
            "capture_id": "capture-1",
            "section_index": 0,
            "interface_id": 1,
        },
        "media": {
            "rtp_flow_count": 1,
            "rtp_flows": [flow],
        },
    }

    _attach_rtp_media_legs(analysis)

    assert len(analysis["media"]["media_legs"]) == 1
    leg = analysis["media"]["media_legs"][0]
    assert leg["timestamp_completeness"] == "partial"
    assert leg["timing_metrics_status"] == "unavailable_timestamp_partial"
    assert leg["timestamp_frame_count"] == 3
    assert leg["timestamp_available_count"] == 2
    assert leg["timestamp_missing_count"] == 1
    assert leg["timing_evidence_frame_count"] == 0
    assert leg["first_timestamp"] is None
    assert leg["last_timestamp"] is None
    assert leg["median_interarrival_ms"] is None
    assert leg["evidence"]["frame_count"] == 3
