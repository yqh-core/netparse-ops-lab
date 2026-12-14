from copy import deepcopy

from netparse.rtp_stop import assess_rtp_stop_candidate


def _scope():
    return {"capture_id": "capture-a", "section_index": 0, "interface_id": 1}


def _media_leg():
    return {
        "media_leg_id": "leg-a",
        "media_epoch_id": "epoch-a",
        "relation_state": "matched_local_sdp",
        "observation_scope": _scope(),
        "rtp_direction": "offerer_to_answerer",
        "packet_direction": "source_to_destination",
        "sender_endpoint": {"ip": "192.0.2.10", "port": 40000},
        "receiver_endpoint": {"ip": "192.0.2.20", "port": 50000},
        "ssrc": 305419896,
        "payload_type": 0,
        "timestamp_completeness": "complete",
        "timestamp_frame_count": 50,
        "timestamp_available_count": 50,
        "last_timestamp": 100.0,
        "last_packet_frame": 500,
        "negotiation": {
            "offer_frame": 10,
            "answer_frame": 20,
            "effective_until": None,
        },
    }


def _capture_quality():
    return {
        "scope": _scope(),
        "status": "not_proven_complete",
        "completeness_claim": "not_proven",
        "truncated_packet_count": 0,
        "timestamp_missing_count": 0,
        "timestamp_invalid_count": 0,
        "direction_metadata_coverage": "complete",
        "drop_counter_status": "observed_zero",
        "capture_filter_present": False,
        "capture_time_window": {
            "status": "observed",
            "timestamp_completeness": "complete",
            "timestamp_missing_count": 0,
            "timestamp_invalid_count": 0,
            "timestamp_non_monotonic_count": 0,
            "last_observed_timestamp": 103.0,
            "continuity_claim": "not_proven",
        },
    }


def _policy():
    return {
        "policy_id": "dispatch-audio-profile-v1",
        "validation_status": "validated",
        "validation_reference": "sanitized-device-profile/rev-4",
        "mode": "continuous_media",
        "max_silence_ms": 2000,
        "vad_silence_suppression": False,
        "dtx_silence_suppression": False,
        "rtp_direction": "offerer_to_answerer",
    }


def _continuity():
    return {
        "status": "verified",
        "continuous": True,
        "source": "capture-agent-session-manifest",
        "scope": _scope(),
        "direction": "source_to_destination",
        "direction_visibility_verified": True,
        "dropped_packet_count": 0,
        "truncated_packet_count": 0,
        "filter_applied": False,
        "coverage_start_timestamp": 90.0,
        "coverage_end_timestamp": 103.0,
    }


def _dialog():
    return {
        "state": "established",
        "media_active": True,
        "released": False,
        "held": False,
        "revision_stable": True,
    }


_MISSING = object()


def _assess(leg=_MISSING, quality=_MISSING, policy=_MISSING, continuity=_MISSING, dialog=_MISSING):
    return assess_rtp_stop_candidate(
        media_leg=deepcopy(_media_leg() if leg is _MISSING else leg),
        capture_quality=deepcopy(_capture_quality() if quality is _MISSING else quality),
        expected_media_policy=deepcopy(_policy() if policy is _MISSING else policy),
        continuity_evidence=deepcopy(_continuity() if continuity is _MISSING else continuity),
        dialog_state=deepcopy(_dialog() if dialog is _MISSING else dialog),
    )


def test_without_a_validated_media_expectation_policy_no_timeout_is_assumed():
    result = assess_rtp_stop_candidate(
        media_leg=_media_leg(),
        capture_quality=_capture_quality(),
    )
    assert result["status"] == "not_assessed"
    assert result["candidate"] is False
    assert "expected_media_policy_not_configured" in result["reason_codes"]
    assert result["threshold_source"] is None


def test_policy_requires_explicit_vad_and_dtx_suppression_disable_and_validation_reference():
    policy = _policy()
    policy["vad_silence_suppression"] = None
    result = _assess(policy=policy)
    assert result["status"] == "not_assessed"
    assert "vad_or_silence_suppression_not_explicitly_disabled" in result["reason_codes"]

    policy = _policy()
    policy["dtx_silence_suppression"] = None
    result = _assess(policy=policy)
    assert result["status"] == "not_assessed"
    assert "dtx_silence_suppression_not_explicitly_disabled" in result["reason_codes"]

    policy = _policy()
    policy["validation_status"] = "synthetic_only"
    result = _assess(policy=policy)
    assert result["status"] == "not_assessed"
    assert "expected_media_policy_not_validated" in result["reason_codes"]


def test_strictly_qualified_quiet_interval_produces_only_a_low_confidence_candidate():
    result = _assess()
    assert result["status"] == "candidate"
    assert result["candidate"] is True
    assert result["quiet_interval_ms"] == 3000.0
    assert result["max_silence_ms"] == 2000
    assert result["confidence"] == "low"
    assert result["severity"] == "warning"
    assert result["last_rtp_frame"] == 500
    assert result["evidence_kind"] == "DERIVED"
    assert "network loss" in " ".join(result["caveats"])


def test_capture_scope_mismatch_never_becomes_a_stop_candidate():
    continuity = _continuity()
    continuity["scope"]["interface_id"] = 2
    result = _assess(continuity=continuity)
    assert result["status"] == "unknown"
    assert result["candidate"] is False
    assert "capture_continuity_scope_mismatch" in result["reason_codes"]


def test_missing_capture_continuity_evidence_stays_unknown_even_with_a_long_gap():
    result = _assess(continuity=None)
    assert result["status"] == "unknown"
    assert "continuous_capture_attestation_missing" in result["reason_codes"]


def test_timestamp_gaps_invalid_or_non_monotonic_capture_time_block_assessment():
    quality = _capture_quality()
    quality["timestamp_missing_count"] = 1
    quality["capture_time_window"]["timestamp_completeness"] = "partial"
    quality["capture_time_window"]["timestamp_non_monotonic_count"] = 1
    result = _assess(quality=quality)
    assert result["status"] == "unknown"
    assert {
        "capture_timestamps_missing",
        "capture_window_timestamps_not_complete",
        "capture_timestamps_non_monotonic",
    }.issubset(set(result["reason_codes"]))


def test_filter_drop_or_truncation_uncertainty_blocks_assessment():
    for key, value, reason in (
        ("capture_filter_present", True, "capture_filter_absence_not_proven"),
        ("drop_counter_status", "not_recorded", "capture_drop_counters_not_verified_zero"),
        ("truncated_packet_count", 1, "capture_truncation_observed"),
    ):
        quality = _capture_quality()
        quality[key] = value
        result = _assess(quality=quality)
        assert result["status"] == "unknown"
        assert reason in result["reason_codes"]


def test_unverified_direction_visibility_blocks_assessment():
    continuity = _continuity()
    continuity["direction_visibility_verified"] = False
    result = _assess(continuity=continuity)
    assert result["status"] == "unknown"
    assert "expected_rtp_direction_visibility_not_verified" in result["reason_codes"]


def test_sdp_revision_change_or_negotiation_ambiguity_blocks_assessment():
    leg = _media_leg()
    leg["negotiation"]["effective_until"] = 101.0
    result = _assess(leg=leg)
    assert result["status"] == "unknown"
    assert "media_epoch_superseded_by_later_sdp_revision" in result["reason_codes"]

    leg = _media_leg()
    leg["relation_state"] = "ambiguous"
    result = _assess(leg=leg)
    assert result["status"] == "unknown"
    assert "media_leg_not_uniquely_matched_to_effective_sdp" in result["reason_codes"]


def test_dialog_hold_release_or_unknown_state_blocks_assessment():
    for key, value, reason in (
        ("held", True, "media_hold_state_not_excluded"),
        ("released", True, "dialog_release_state_not_excluded"),
        ("state", "unknown", "dialog_not_confirmed_established"),
        ("media_active", False, "dialog_media_activity_not_confirmed"),
        ("revision_stable", False, "dialog_media_revision_not_stable"),
    ):
        dialog = _dialog()
        dialog[key] = value
        result = _assess(dialog=dialog)
        assert result["status"] == "unknown"
        assert reason in result["reason_codes"]


def test_interval_below_explicit_policy_threshold_is_not_triggered():
    leg = _media_leg()
    leg["last_timestamp"] = 102.5
    result = _assess(leg=leg)
    assert result["status"] == "not_triggered"
    assert result["candidate"] is False
    assert result["reason_codes"] == ["quiet_interval_below_validated_policy_threshold"]


def test_candidate_scope_and_evidence_identity_are_not_serialized_from_other_leg():
    leg = _media_leg()
    leg["sender_endpoint"]["ip"] = None
    result = _assess(leg=leg)
    assert result["status"] == "unknown"
    assert "rtp_stream_identity_incomplete" in result["reason_codes"]

def test_missing_zero_valued_capture_metadata_is_unknown_not_assumed_clean():
    quality = _capture_quality()
    quality.pop("timestamp_invalid_count")
    result = _assess(quality=quality)
    assert result["status"] == "unknown"
    assert "capture_timestamp_invalid_count_unreported" in result["reason_codes"]

    continuity = _continuity()
    continuity.pop("dropped_packet_count")
    result = _assess(continuity=continuity)
    assert result["status"] == "unknown"
    assert "capture_continuity_drop_count_unreported" in result["reason_codes"]


def test_unknown_capture_quality_status_cannot_pass_on_zero_counters_alone():
    quality = _capture_quality()
    quality["status"] = "unknown"
    result = _assess(quality=quality)
    assert result["status"] == "unknown"
    assert "capture_quality_not_eligible_for_stop_assessment" in result["reason_codes"]


def test_policy_requires_explicit_positive_threshold_with_no_global_default():
    policy = _policy()
    policy.pop("max_silence_ms")
    result = _assess(policy=policy)
    assert result["status"] == "not_assessed"
    assert "validated_max_silence_interval_missing" in result["reason_codes"]
    assert result.get("max_silence_ms") is None

