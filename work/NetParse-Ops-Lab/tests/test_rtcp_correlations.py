from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone

from netparse.observation_context import ClockEvidence
from netparse.service import analyze_capture_batch
from netparse.rtcp_correlations import build_rtcp_report_block_correlations


def _epoch(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def _clock(
    *,
    offset: float = 0.0,
    uncertainty: float = 0.001,
    resolution: float | None = 0.000001,
    reference: str = "reference-clock-a",
    time_scale: str = "UTC",
    validity: str = "verified",
    valid_from: str = "2026-12-13T11:59:00Z",
    valid_until: str = "2026-12-13T12:10:00Z",
) -> dict:
    return ClockEvidence(
        clock_id="sensor-clock",
        source="ptp",
        reference_clock_id=reference,
        time_scale=time_scale,
        reference_time_scale=time_scale,
        timestamp_resolution_seconds=resolution,
        offset_seconds=offset,
        uncertainty_seconds=uncertainty,
        sync_method="ptp-monitor-snapshot",
        evidence_refs=("evidence:ptp-status",),
        valid_from=valid_from,
        valid_until=valid_until,
        validity=validity,
    ).to_dict()


def _row(
    *,
    frame: int = 10,
    report_block_index: int = 0,
    reporter_ssrc: int = 0x11223344,
    target_ssrc: int = 0x55667788,
    report_type: str = "RR",
    fraction_lost: int = 2,
    cumulative_packets_lost: int = 17,
    highest_sequence: int = 65001,
    interarrival_jitter: int = 160,
    lsr: int = 0x12345678,
    dlsr: int = 655,
) -> dict:
    return {
        "report_type": report_type,
        "reporter_ssrc": reporter_ssrc,
        "report_target_ssrc": target_ssrc,
        "fraction_lost": fraction_lost,
        "cumulative_packets_lost": cumulative_packets_lost,
        "highest_sequence": highest_sequence,
        "interarrival_jitter": interarrival_jitter,
        "lsr": lsr,
        "dlsr": dlsr,
        "frame": frame,
        "report_block_index": report_block_index,
        "evidence_location_status": "available",
        "evidence_location_id": f"location-{frame}-{report_block_index}",
    }


def _capture_report(
    capture_id: str,
    *,
    timestamp: float | None = None,
    clock: dict | None = None,
    input_sha256: str | None = None,
    sensor_id: str | None = None,
    observation_id: str | None = None,
    rows: list[dict] | None = None,
    section_index: int = 0,
    interface_id: int = 0,
    location_section_index: int | None = None,
    capture_quality: dict | None = None,
) -> dict:
    row_values = rows if rows is not None else [_row()]
    locations = []
    for row in row_values:
        location_id = row["evidence_location_id"]
        locations.append({
            "id": location_id,
            "kind": "rtcp_report_block",
            "capture": {
                "capture_id": f"{capture_id}:0",
                "section_index": section_index if location_section_index is None else location_section_index,
                "interface_id": interface_id,
            },
            "frame": {
                "index": row["frame"],
                "captured_length": 128,
                "data_offset": 4096 + row["frame"],
            },
            "transport": {
                "protocol": "UDP",
                "source_endpoint": {"ip": "192.0.2.10", "port": 50000},
                "destination_endpoint": {"ip": "198.51.100.20", "port": 50001},
            },
            "rtcp_subpacket": {"offset_from_udp_payload": 0, "length": 32},
            "report_block": {
                "index": row["report_block_index"],
                "offset_from_udp_payload": 8,
                "length": 24,
            },
            "frame_byte_span": {"start": 50, "end_exclusive": 74},
            "capture_timestamp": {
                "available": timestamp is not None,
                "value": timestamp,
                "semantics": "raw_capture_timestamp",
            },
        })

    capture_context = {
        "capture_id": capture_id,
        "sensor_role": "caller-side",
        "role_source": "user_input",
        "clock": clock or ClockEvidence().to_dict(),
    }
    if sensor_id is not None:
        capture_context["sensor_id"] = sensor_id
    if observation_id is not None:
        capture_context["observation_id"] = observation_id

    return {
        "capture_point": f"point-{capture_id}",
        "capture_role": "caller-side",
        "capture_sha256": input_sha256,
        "capture_observation": {
            "capture_id": capture_id,
            "input_sha256": input_sha256 or f"sha-{capture_id}",
            "observation_context": {
                "capture_point": f"point-{capture_id}",
                "capture_role": "caller-side",
                "capture_context": capture_context,
            },
        },
        "communication_analysis": {
            "capture_completeness": capture_quality or {
                "status": "unknown",
                "completeness_claim": "not_proven",
                "metadata_status": "not_available_for_scope",
                "timestamp_missing_count": 0,
                "timestamp_invalid_count": None,
                "capture_time_window": {"timestamp_completeness": "unknown"},
                "direction_metadata_coverage": "unknown",
                "packet_dropcount_total": 0,
                "drop_counter_status": "not_recorded",
                "degradation_signals": [],
                "caveats": ["Capture quality is not proven complete."],
            },
            "observation_scope": {
                "capture_id": f"{capture_id}:0",
                "section_index": section_index,
                "interface_id": interface_id,
            },
            "media": {
                "rtcp_report_blocks": row_values,
                "rtcp_evidence_locations": locations,
            },
        },
    }


def _analyse(left: dict, right: dict) -> dict:
    return build_rtcp_report_block_correlations([left, right])


def test_exact_report_block_match_creates_candidate_with_original_frame_and_byte_evidence():
    left = _capture_report("capture-left")
    right = _capture_report("capture-right")

    result = _analyse(left, right)

    assert result["status"] == "candidate_edges_only"
    assert result["edge_count"] == 1
    edge = result["edges"][0]
    assert edge["status"] == "candidate"
    assert edge["confidence"] == "medium"
    assert edge["identity_basis"]["match"] == "exact_report_block_fields"
    assert edge["identity_basis"]["reporter_ssrc"] == 0x11223344
    assert edge["identity_basis"]["report_target_ssrc"] == 0x55667788
    assert edge["left"]["frame"] == edge["right"]["frame"] == 10
    assert edge["left"]["evidence_location"]["frame_byte_span"] == {
        "start": 50, "end_exclusive": 74,
    }
    assert edge["time_comparability"]["status"] == "NOT_COMPARABLE"
    assert "LEFT_TIMESTAMP_UNAVAILABLE" in edge["time_comparability"]["reason_codes"]
    assert edge["time_comparability"]["delay_seconds"] is None
    assert edge["time_comparability"]["jitter_seconds"] is None


def test_each_candidate_side_carries_scope_local_capture_completeness_evidence():
    degraded = {
        "status": "degraded_observed",
        "completeness_claim": "not_proven",
        "metadata_status": "pcapng_interface_statistics",
        "packet_count": 124,
        "link_type": 276,
        "snaplen": 65535,
        "truncated_packet_count": 2,
        "timestamp_missing_count": 1,
        "timestamp_invalid_count": 0,
        "capture_time_window": {"timestamp_completeness": "partial"},
        "direction_metadata_coverage": "partial",
        "packet_dropcount_total": 4,
        "drop_counter_status": "nonzero",
        "capture_filter_present": True,
        "degradation_signals": ["truncated_packet_records", "pcapng_packet_dropcount_nonzero"],
        "caveats": ["Capture evidence is incomplete.", "Direction coverage is partial."],
    }
    left = _capture_report("capture-left", capture_quality=degraded)
    right = _capture_report("capture-right")

    edge = _analyse(left, right)["edges"][0]

    assert edge["left"]["capture_completeness"]["status"] == "degraded_observed"
    assert edge["left"]["capture_completeness"]["drop_counter_status"] == "nonzero"
    assert edge["left"]["capture_completeness"]["timestamp_completeness"] == "partial"
    assert edge["left"]["capture_completeness"]["degradation_signals"] == [
        "truncated_packet_records", "pcapng_packet_dropcount_nonzero",
    ]
    assert edge["right"]["capture_completeness"]["status"] == "unknown"
    assert edge["right"]["capture_completeness"]["completeness_claim"] == "not_proven"


def test_ssrc_match_without_all_report_values_does_not_create_candidate():
    left = _capture_report("capture-left")
    changed = _row(cumulative_packets_lost=18)
    right = _capture_report("capture-right", rows=[changed])

    assert _analyse(left, right)["edge_count"] == 0


def test_reporter_and_target_direction_is_not_reversed_or_guessed():
    left = _capture_report("capture-left")
    reversed_direction = _row(reporter_ssrc=0x55667788, target_ssrc=0x11223344)
    right = _capture_report("capture-right", rows=[reversed_direction])

    assert _analyse(left, right)["edge_count"] == 0


def test_duplicate_identical_report_blocks_in_one_observation_are_ambiguous():
    left_rows = [_row(frame=10, report_block_index=0), _row(frame=11, report_block_index=1)]
    left = _capture_report("capture-left", rows=left_rows)
    right = _capture_report("capture-right")

    result = _analyse(left, right)

    assert result["edge_count"] == 0
    assert result["ambiguous_observation_owner_count"] == 1
    assert result["skipped_counts"]["ambiguous_identity_within_capture_observation"] == 1


def test_identical_file_uploads_need_distinct_sensor_or_observation_identity():
    same_bytes_left = _capture_report(
        "capture-left",
        input_sha256="same-file-sha",
        sensor_id="sensor-a",
    )
    same_bytes_right = _capture_report("capture-right", input_sha256="same-file-sha")

    result = _analyse(same_bytes_left, same_bytes_right)
    assert result["edge_count"] == 0
    assert result["skipped_counts"]["same_content_without_distinct_sensor_or_observation_id"] == 1

    independent_right = _capture_report(
        "capture-right",
        input_sha256="same-file-sha",
        sensor_id="sensor-b",
    )
    independent_result = _analyse(same_bytes_left, independent_right)
    assert independent_result["edge_count"] == 1


def test_valid_clocks_normalize_to_common_reference_and_expose_order_not_delay():
    base = _epoch("2026-12-13T12:00:00Z")
    left = _capture_report(
        "capture-left",
        timestamp=base + 2.0,
        clock=_clock(offset=2.0),
    )
    right = _capture_report(
        "capture-right",
        timestamp=base + 5.5,
        clock=_clock(offset=0.5),
    )

    edge = _analyse(left, right)["edges"][0]
    timing = edge["time_comparability"]

    assert timing["status"] == "NORMALIZED_ORDERABLE"
    assert timing["reference_clock_domain_id"] == "reference-clock-a"
    assert timing["ordering"] == "left_before_right"
    assert abs(timing["left_normalized_timestamp"] - base) < 0.00001
    assert abs(timing["right_normalized_timestamp"] - (base + 5.0)) < 0.00001
    assert timing["combined_uncertainty_seconds"] == 0.002001
    assert timing["clock_model"]["drift_status"] == "NOT_MODELED"
    assert timing["delay_seconds"] is None


def test_overlapping_clock_uncertainty_keeps_time_order_ambiguous():
    base = _epoch("2026-12-13T12:00:00Z")
    left = _capture_report(
        "capture-left",
        timestamp=base,
        clock=_clock(uncertainty=0.02),
    )
    right = _capture_report(
        "capture-right",
        timestamp=base + 0.01,
        clock=_clock(uncertainty=0.02),
    )

    timing = _analyse(left, right)["edges"][0]["time_comparability"]
    assert timing["status"] == "NORMALIZED_ORDER_AMBIGUOUS"
    assert timing["ordering"] == "unknown"


def test_timestamp_resolution_is_added_to_combined_time_uncertainty():
    base = _epoch("2026-12-13T12:00:00Z")
    left = _capture_report(
        "capture-left",
        timestamp=base,
        clock=_clock(uncertainty=0.001, resolution=0.02),
    )
    right = _capture_report(
        "capture-right",
        timestamp=base + 0.015,
        clock=_clock(uncertainty=0.001, resolution=0.02),
    )

    timing = _analyse(left, right)["edges"][0]["time_comparability"]
    assert timing["status"] == "NORMALIZED_ORDER_AMBIGUOUS"
    assert timing["combined_uncertainty_seconds"] == 0.022


def test_missing_timestamp_resolution_keeps_time_not_comparable():
    base = _epoch("2026-12-13T12:00:00Z")
    left = _capture_report(
        "capture-left",
        timestamp=base,
        clock=_clock(resolution=None),
    )
    right = _capture_report(
        "capture-right",
        timestamp=base + 1.0,
        clock=_clock(),
    )

    timing = _analyse(left, right)["edges"][0]["time_comparability"]
    assert timing["status"] == "NOT_COMPARABLE"
    assert "LEFT_TIMESTAMP_RESOLUTION_UNKNOWN" in timing["reason_codes"]
    assert timing["clock_model"]["model"] == "not_applied"


def test_missing_timestamp_expired_clock_and_different_reference_remain_not_comparable():
    base = _epoch("2026-12-13T12:00:00Z")
    no_timestamp = _capture_report(
        "capture-left",
        timestamp=None,
        clock=_clock(),
    )
    valid = _capture_report(
        "capture-right",
        timestamp=base,
        clock=_clock(),
    )
    timing = _analyse(no_timestamp, valid)["edges"][0]["time_comparability"]
    assert timing["status"] == "NOT_COMPARABLE"
    assert "LEFT_TIMESTAMP_UNAVAILABLE" in timing["reason_codes"]

    expired = _capture_report(
        "capture-expired",
        timestamp=base,
        clock=_clock(validity="expired"),
    )
    timing = _analyse(valid, expired)["edges"][0]["time_comparability"]
    assert timing["status"] == "NOT_COMPARABLE"
    assert "RIGHT_CLOCK_EVIDENCE_EXPIRED" in timing["reason_codes"]

    incompatible = _capture_report(
        "capture-other-clock",
        timestamp=base,
        clock=_clock(reference="different-reference"),
    )
    timing = _analyse(valid, incompatible)["edges"][0]["time_comparability"]
    assert timing["status"] == "NOT_COMPARABLE"
    assert "REFERENCE_CLOCK_MISMATCH" in timing["reason_codes"]


def test_invalid_timestamp_and_scope_mismatch_do_not_create_false_time_or_identity():
    base = _epoch("2026-12-13T12:00:00Z")
    left = _capture_report(
        "capture-left",
        timestamp=float("nan"),
        clock=_clock(),
    )
    right = _capture_report(
        "capture-right",
        timestamp=base,
        clock=_clock(),
    )
    timing = _analyse(left, right)["edges"][0]["time_comparability"]
    assert timing["status"] == "NOT_COMPARABLE"
    assert "LEFT_TIMESTAMP_INVALID" in timing["reason_codes"]

    wrong_scope = _capture_report(
        "capture-wrong-scope",
        location_section_index=3,
    )
    result = _analyse(right, wrong_scope)
    assert result["edge_count"] == 0
    assert result["skipped_counts"]["evidence_location_scope_mismatch"] == 1


def test_batch_service_exposes_rtcp_candidates_only_when_explicitly_enabled(monkeypatch):
    left_report = _capture_report("capture-left")
    right_report = _capture_report("capture-right")

    def fake_analyze_capture(data, filename, capture_point, capture_role, **kwargs):
        source = left_report if capture_point == "left" else right_report
        report = deepcopy(source)
        report.update({
            "filename": filename,
            "capture_point": capture_point,
            "capture_role": capture_role,
            "packet_count": 1,
            "session_count": 0,
            "sessions": [],
        })
        return report

    monkeypatch.setattr("netparse.service.analyze_capture", fake_analyze_capture)
    captures = [
        {"data": b"a", "filename": "left.pcap", "capture_point": "left", "capture_role": "caller"},
        {"data": b"b", "filename": "right.pcap", "capture_point": "right", "capture_role": "peer"},
    ]

    default_result = analyze_capture_batch(captures)
    assert "rtcp_report_block_correlations" not in default_result

    enabled_result = analyze_capture_batch(captures, include_rtcp_correlations=True)
    assert enabled_result["rtcp_report_block_correlations"]["edge_count"] == 1
    assert enabled_result["rtcp_report_block_correlations"]["edges"][0]["status"] == "candidate"


def test_candidate_output_is_bounded_under_high_cardinality():
    capture_reports = []
    for capture_index in range(8):
        rows = [
            _row(
                frame=100 + index,
                report_block_index=index,
                target_ssrc=0x20000000 + index,
                cumulative_packets_lost=index,
            )
            for index in range(72)
        ]
        capture_reports.append(_capture_report(f"capture-{capture_index}", rows=rows))

    result = build_rtcp_report_block_correlations(capture_reports)

    assert result["edge_count"] == 2000
    assert result["emitted_evidence_ref_count"] == 4000
    assert result["output_limits"]["candidate_edges"] == 2000
    assert result["skipped_counts"]["candidate_edge_output_limit"] == 16
