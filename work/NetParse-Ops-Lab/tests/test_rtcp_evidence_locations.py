from types import SimpleNamespace

from netparse.service import _attach_rtcp_report_block_evidence_locations


def _packet(frame: int, captured_len: int = 128):
    return SimpleNamespace(index=frame, captured_len=captured_len)


def _report(**overrides):
    report = {
        "frame": 7,
        "rtcp_packet_offset": 4,
        "rtcp_packet_length": 80,
        "udp_payload_frame_offset": 42,
        "report_block_index": 1,
        "report_block_offset": 12,
        "report_block_length": 24,
        "reporter_ip": "192.0.2.10",
        "reporter_port": 4000,
        "peer_ip": "192.0.2.20",
        "peer_port": 4002,
        "timestamp": 123.5,
        "wall_timestamp": 123.5,
        "timestamp_available": True,
        "report_type": "RR",
        "reporter_ssrc": 10,
        "report_target_ssrc": 20,
    }
    report.update(overrides)
    return report


def _analysis(report):
    return {
        "media": {
            "rtcp_report_blocks": [report],
            "receiver_report_blocks": [report],
            "confirmed_rtcp_report_blocks": [],
            "confirmed_receiver_report_blocks": [],
        }
    }


def test_report_block_location_resolves_capture_section_interface_and_frame_spans():
    report = _report()
    analysis = _analysis(report)

    locations = _attach_rtcp_report_block_evidence_locations(
        analysis, [_packet(7)],
        capture_id="capture-a",
        scope=(2, 0),
    )

    assert len(locations) == 1
    location = locations[0]
    assert location["capture_id"] == "capture-a"
    assert location["pcapng_section"] == 2
    assert location["interface_id"] == 0
    assert location["frame"] == 7
    assert location["transport"] == "UDP"
    assert (location["src_ip"], location["src_port"]) == ("192.0.2.10", 4000)
    assert (location["dst_ip"], location["dst_port"]) == ("192.0.2.20", 4002)
    assert location["rtcp_packet_frame_byte_start"] == 46
    assert location["rtcp_packet_frame_byte_end_exclusive"] == 126
    assert location["report_block_frame_byte_start"] == 54
    assert location["report_block_frame_byte_end_exclusive"] == 78
    assert location["raw_capture_timestamp"] == 123.5
    assert report["evidence_location_id"] == location["evidence_location_id"]
    assert analysis["media"]["receiver_report_blocks"][0]["evidence_location_id"] == location["evidence_location_id"]


def test_same_frame_number_in_different_captures_and_sections_has_distinct_identity():
    report_a = _report()
    report_b = _report()
    report_c = _report()
    analysis_a = _analysis(report_a)
    analysis_b = _analysis(report_b)
    analysis_c = _analysis(report_c)

    loc_a = _attach_rtcp_report_block_evidence_locations(
        analysis_a, [_packet(7)], capture_id="capture-a", scope=(0, 0),
    )[0]
    loc_b = _attach_rtcp_report_block_evidence_locations(
        analysis_b, [_packet(7)], capture_id="capture-b", scope=(0, 0),
    )[0]
    loc_c = _attach_rtcp_report_block_evidence_locations(
        analysis_c, [_packet(7)], capture_id="capture-a", scope=(1, 0),
    )[0]

    assert len({loc_a["evidence_location_id"], loc_b["evidence_location_id"], loc_c["evidence_location_id"]}) == 3


def test_missing_capture_timestamp_is_not_replaced_by_frame_order_or_fallback():
    report = _report(timestamp=7.0, wall_timestamp=None, timestamp_available=False)
    analysis = _analysis(report)

    location = _attach_rtcp_report_block_evidence_locations(
        analysis, [_packet(7)], capture_id="capture-a", scope=(0, 1),
    )[0]

    assert location["timestamp_available"] is False
    assert location["raw_capture_timestamp"] is None
    assert location["timestamp_status"] == "not_available"


def test_report_block_span_outside_captured_frame_is_not_projected_as_valid():
    report = _report(report_block_offset=100, report_block_length=24)
    analysis = _analysis(report)

    location = _attach_rtcp_report_block_evidence_locations(
        analysis, [_packet(7, captured_len=120)], capture_id="capture-a", scope=(0, 0),
    )[0]

    assert location["report_block_frame_span_status"] == "outside_captured_frame"
    assert location["report_block_frame_byte_start"] is None
    assert location["report_block_frame_byte_end_exclusive"] is None


def test_report_without_udp_payload_frame_offset_keeps_location_explicitly_incomplete():
    report = _report()
    report.pop("udp_payload_frame_offset")
    analysis = _analysis(report)

    locations = _attach_rtcp_report_block_evidence_locations(
        analysis, [_packet(7)], capture_id="capture-a", scope=(0, 0),
    )

    assert locations == []
    assert report["evidence_location_status"] == "insufficient_source_offsets"
    assert "rtcp_evidence_locations" not in analysis["media"]
