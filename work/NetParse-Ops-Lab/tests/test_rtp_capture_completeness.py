from copy import deepcopy
from types import SimpleNamespace

import netparse.service as service


def _media_analysis():
    return {
        "diagnostics": [{
            "code": "IMS_MEDIA_RTP_NOT_OBSERVED",
            "severity": "warning",
            "confidence": "medium",
            "knowledge": {
                "business_impact_severity": "unknown",
                "technical_alert_level": "warning",
                "diagnostic_confidence": "medium",
                "evidence_completeness": "unknown",
            },
        }],
        "media": {
            "rtp_flow_count": 1,
            "rtp_flows": [{
                "call_id": "private-call-id",
                "negotiation_id": "private-negotiation-id",
                "media_index": 0,
                "mid": "audio",
                "src_ip": "192.0.2.10",
                "src_port": 40000,
                "dst_ip": "192.0.2.20",
                "dst_port": 50000,
                "ssrc": 0x12345678,
                "payload_type": 0,
                "codec": "PCMU",
                "clock_rate": 8000,
                "packet_count": 4,
                "evidence_frames": [11, 12, 13, 14],
                "media_match": {
                    "rtp_direction": "offerer_to_answerer",
                    "offer_frame": 1,
                    "answer_frame": 2,
                    "effective_from": 2,
                    "effective_until": None,
                },
            }],
        },
    }


def _capture_observation():
    return {
        "interfaces": [
            {
                "section_index": 0,
                "interface_id": 0,
                "metadata_status": "observed",
                "packet_count": 20,
                "link_type": 1,
                "snaplen": 128,
                "truncated_packet_count": 2,
                "timestamp_missing_count": 1,
                "timestamp_invalid_count": 0,
                "timestamp_first_observed": 100.0,
                "timestamp_last_observed": 104.0,
                "timestamp_min_observed": 99.5,
                "timestamp_max_observed": 104.0,
                "timestamp_non_monotonic_count": 2,
                "direction_metadata_coverage": "partial",
                "direction_counts": {"inbound": 4, "outbound": 3, "unknown": 13},
                "packet_dropcount_total": 5,
                "packet_dropcount_observations": 20,
                "capture_filter": {
                    "present": True,
                    "metadata_status": "observed",
                    "expression_redacted": True,
                },
                "statistics_snapshots": [{
                    "counters": {"interface_dropped": 7, "os_dropped": 3},
                }],
            },
            {
                "section_index": 1,
                "interface_id": 0,
                "metadata_status": "observed",
                "packet_count": 30,
                "link_type": 1,
                "snaplen": 65535,
                "truncated_packet_count": 0,
                "timestamp_missing_count": 0,
                "timestamp_invalid_count": 0,
                "timestamp_first_observed": 200.0,
                "timestamp_last_observed": 202.0,
                "timestamp_min_observed": 200.0,
                "timestamp_max_observed": 202.0,
                "timestamp_non_monotonic_count": 0,
                "direction_metadata_coverage": "complete",
                "direction_counts": {"inbound": 15, "outbound": 15, "unknown": 0},
                "packet_dropcount_total": 0,
                "packet_dropcount_observations": 30,
                "capture_filter": {
                    "present": None,
                    "metadata_status": "not_recorded",
                    "expression_redacted": True,
                },
                "statistics_snapshots": [{
                    "counters": {"interface_dropped": 0, "os_dropped": 0},
                }],
            },
        ],
    }


def test_capture_scope_evidence_is_section_interface_local_and_never_claims_complete():
    manifest = _capture_observation()

    first = service._capture_scope_evidence(manifest, (0, 0), "capture-one")
    second = service._capture_scope_evidence(manifest, (1, 0), "capture-one")

    assert first["scope"]["section_index"] == 0
    assert first["status"] == "degraded_observed"
    assert first["completeness_claim"] == "not_proven"
    assert first["packet_count"] == 20
    assert first["truncated_packet_count"] == 2
    assert first["timestamp_missing_count"] == 1
    assert first["packet_dropcount_total"] == 5
    assert first["interface_dropped_max_observed"] == 7
    assert first["os_dropped_max_observed"] == 3
    assert first["drop_counter_status"] == "nonzero"
    assert first["capture_filter_present"] is True
    assert first["capture_time_window"]["status"] == "observed"
    assert first["capture_time_window"]["timestamp_completeness"] == "partial"
    assert first["capture_time_window"]["observed_timestamp_span_seconds"] == 4.5
    assert first["capture_time_window"]["timestamp_non_monotonic_count"] == 2
    assert first["capture_time_window"]["continuity_claim"] == "not_proven"
    assert "capture_filter_expression" not in first
    assert "private" not in repr(first)

    assert second["scope"]["section_index"] == 1
    assert second["status"] == "not_proven_complete"
    assert second["completeness_claim"] == "not_proven"
    assert second["packet_count"] == 30
    assert second["truncated_packet_count"] == 0
    assert second["drop_counter_status"] == "observed_zero"
    assert second["capture_filter_present"] is None
    assert second["capture_time_window"]["status"] == "observed"
    assert second["capture_time_window"]["timestamp_completeness"] == "complete"
    assert second["capture_time_window"]["observed_timestamp_span_seconds"] == 2.0
    assert second["capture_time_window"]["continuity_claim"] == "not_proven"


def test_scoped_media_legs_receive_matching_capture_quality_by_pcapng_section(monkeypatch):
    monkeypatch.setattr(
        service,
        "build_communication_report",
        lambda *args, **kwargs: deepcopy(_media_analysis()),
    )
    packets = [
        SimpleNamespace(index=11, section_index=0, interface_id=0),
        SimpleNamespace(index=12, section_index=1, interface_id=0),
    ]

    result = service._build_scoped_communication_analysis(
        packets,
        [],
        capture_id="capture-one",
        tcp_mode="full",
        capture_observation=_capture_observation(),
    )

    assert result["status"] == "scope_partitioned"
    assert result["observation_count"] == 2
    by_section = {
        item["observation_scope"]["section_index"]: item["analysis"]
        for item in result["observations"]
    }
    assert by_section[0]["capture_completeness"]["status"] == "degraded_observed"
    assert by_section[0]["capture_completeness"]["packet_dropcount_total"] == 5
    assert by_section[1]["capture_completeness"]["status"] == "not_proven_complete"
    assert by_section[1]["capture_completeness"]["packet_dropcount_total"] == 0
    assert by_section[0]["observation_scope"]["interface_id"] == 0
    assert by_section[1]["observation_scope"]["interface_id"] == 0
    assert by_section[0]["media"]["media_legs"][0]["capture_completeness"]["status"] == "degraded_observed"
    assert by_section[1]["media"]["media_legs"][0]["capture_completeness"]["status"] == "not_proven_complete"
    assert by_section[0]["media"]["media_legs"][0]["rtp_stop_assessment"]["status"] == "not_assessed"
    assert by_section[0]["media"]["media_legs"][0]["rtp_stop_assessment"]["candidate"] is False
    assert "expected_media_policy_not_configured" in by_section[0]["media"]["media_legs"][0]["rtp_stop_assessment"]["reason_codes"]

    degraded_finding = by_section[0]["diagnostics"][0]
    assert degraded_finding["capture_quality"]["status"] == "degraded_observed"
    assert degraded_finding["capture_quality"]["evidence_completeness"] == "partial"
    assert "packet_truncation_observed" in degraded_finding["capture_quality"]["coverage_limitations"]
    assert degraded_finding["knowledge"]["evidence_completeness"] == "partial"
    assert degraded_finding["knowledge"]["business_impact_severity"] == "unknown"
    assert degraded_finding["knowledge"]["technical_alert_level"] == "warning"

    zero_counters_finding = by_section[1]["diagnostics"][0]
    assert zero_counters_finding["capture_quality"]["status"] == "not_proven_complete"
    assert zero_counters_finding["capture_quality"]["evidence_completeness"] == "unknown"
    assert zero_counters_finding["knowledge"]["evidence_completeness"] == "unknown"
    assert zero_counters_finding["knowledge"]["business_impact_severity"] == "unknown"
    assert "complete" not in zero_counters_finding["capture_quality"]["evidence_completeness"]


def test_missing_scope_metadata_stays_unknown_instead_of_becoming_zero_drops():
    evidence = service._capture_scope_evidence(
        {"interfaces": []},
        (3, 7),
        "capture-one",
    )

    assert evidence["status"] == "unknown"
    assert evidence["completeness_claim"] == "not_proven"
    assert evidence["metadata_status"] == "not_available_for_scope"
    assert "drop_counter_status" not in evidence
    assert evidence["capture_time_window"]["status"] == "unknown"
    assert evidence["capture_time_window"]["timestamp_completeness"] == "unknown"
    assert evidence["capture_time_window"]["continuity_claim"] == "not_proven"
    assert evidence["degradation_signals"] == []



def test_unknown_capture_scope_keeps_finding_evidence_completeness_unknown():
    analysis = {
        "diagnostics": [{
            "code": "IMS_MEDIA_RTP_NOT_OBSERVED",
            "severity": "warning",
            "knowledge": {
                "business_impact_severity": "unknown",
                "evidence_completeness": "unknown",
            },
        }],
    }
    evidence = service._capture_scope_evidence(
        {"interfaces": []},
        (3, 7),
        "capture-one",
    )

    service._annotate_findings_with_capture_quality(analysis, evidence)

    finding = analysis["diagnostics"][0]
    assert finding["capture_quality"]["status"] == "unknown"
    assert finding["capture_quality"]["evidence_completeness"] == "unknown"
    assert finding["knowledge"]["evidence_completeness"] == "unknown"
    assert finding["knowledge"]["business_impact_severity"] == "unknown"
    assert finding["knowledge"]["capture_quality_status"] == "unknown"
