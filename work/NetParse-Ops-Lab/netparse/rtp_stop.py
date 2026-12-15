from __future__ import annotations

import math
from typing import Any


def _finite_number(value: Any) -> float | None:
    if value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def _count_state(value: Any) -> str:
    number = _finite_number(value)
    if number is None or number < 0:
        return "unreported_or_invalid"
    return "zero" if number == 0.0 else "nonzero"


def _is_explicit_zero(value: Any) -> bool:
    return _count_state(value) == "zero"


def _scope_is_complete(scope: Any) -> bool:
    return (
        isinstance(scope, dict)
        and bool(scope.get("capture_id"))
        and scope.get("section_index") is not None
        and "interface_id" in scope
    )


def _same_scope(left: Any, right: Any) -> bool:
    if not _scope_is_complete(left) or not _scope_is_complete(right):
        return False
    return all(
        left.get(key) == right.get(key)
        for key in ("capture_id", "section_index", "interface_id")
    )


def _policy_errors(policy: Any, media_leg: dict[str, Any]) -> list[str]:
    if not isinstance(policy, dict):
        return ["expected_media_policy_not_configured"]

    errors: list[str] = []
    if not policy.get("policy_id"):
        errors.append("expected_media_policy_id_missing")
    if policy.get("validation_status") != "validated" or not policy.get("validation_reference"):
        errors.append("expected_media_policy_not_validated")
    if policy.get("mode") != "continuous_media":
        errors.append("continuous_media_expectation_not_configured")
    silence_limit = _finite_number(policy.get("max_silence_ms"))
    if silence_limit is None or silence_limit <= 0:
        errors.append("validated_max_silence_interval_missing")
    if policy.get("vad_silence_suppression") is not False:
        errors.append("vad_or_silence_suppression_not_explicitly_disabled")
    if policy.get("dtx_silence_suppression") is not False:
        errors.append("dtx_silence_suppression_not_explicitly_disabled")
    if policy.get("rtp_direction") != media_leg.get("rtp_direction"):
        errors.append("expected_media_direction_not_matched")
    return errors


def assess_rtp_stop_candidate(
    *,
    media_leg: dict[str, Any],
    capture_quality: dict[str, Any],
    expected_media_policy: dict[str, Any] | None = None,
    continuity_evidence: dict[str, Any] | None = None,
    dialog_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assess only a policy-qualified RTP silence candidate at one capture scope.

    This function deliberately requires external, scope-matched capture continuity
    evidence and an explicitly validated continuous-media policy. A PCAP timestamp
    window alone cannot prove that the recorder was continuously observing the
    expected direction, and SDP sendrecv permission alone does not prove that an
    endpoint must transmit continuously (for example, VAD/DTX may suppress media).
    """
    policy_errors = _policy_errors(expected_media_policy, media_leg)
    if policy_errors:
        return {
            "schema_version": "rtp-stop-assessment-1",
            "status": "not_assessed",
            "candidate": False,
            "reason_codes": policy_errors,
            "threshold_source": None,
            "quiet_interval_ms": None,
            "evidence_kind": "HYPOTHESIS",
            "caveats": [
                "No generic RTP stop timeout is assumed.",
                "A validated service/device media-activity policy is required before assessing a silence interval.",
            ],
        }

    policy = expected_media_policy or {}
    threshold_ms = _finite_number(policy.get("max_silence_ms"))
    reason_codes: list[str] = []

    scope = media_leg.get("observation_scope")
    if not _scope_is_complete(scope):
        reason_codes.append("media_leg_observation_scope_incomplete")
    if media_leg.get("relation_state") != "matched_local_sdp":
        reason_codes.append("media_leg_not_uniquely_matched_to_effective_sdp")
    if not media_leg.get("media_leg_id") or not media_leg.get("media_epoch_id"):
        reason_codes.append("media_leg_or_epoch_identity_missing")
    if media_leg.get("rtp_direction") not in {"offerer_to_answerer", "answerer_to_offerer"}:
        reason_codes.append("negotiated_rtp_direction_unknown")
    negotiation = media_leg.get("negotiation")
    if not isinstance(negotiation, dict):
        reason_codes.append("effective_sdp_revision_missing")
    else:
        if negotiation.get("offer_frame") is None or negotiation.get("answer_frame") is None:
            reason_codes.append("effective_sdp_offer_answer_evidence_missing")
        if negotiation.get("effective_until") is not None:
            reason_codes.append("media_epoch_superseded_by_later_sdp_revision")

    endpoints_ok = all(
        isinstance(media_leg.get(name), dict)
        and media_leg[name].get("ip")
        and media_leg[name].get("port") is not None
        for name in ("sender_endpoint", "receiver_endpoint")
    )
    if not endpoints_ok or media_leg.get("ssrc") is None or media_leg.get("payload_type") is None:
        reason_codes.append("rtp_stream_identity_incomplete")
    if media_leg.get("timestamp_completeness") != "complete":
        reason_codes.append("rtp_flow_timestamps_not_complete")
    last_rtp_timestamp = _finite_number(media_leg.get("last_timestamp"))
    if last_rtp_timestamp is None or media_leg.get("last_packet_frame") is None:
        reason_codes.append("last_rtp_evidence_timestamp_or_frame_missing")

    if not isinstance(capture_quality, dict):
        capture_quality = {}
    if not _same_scope(scope, capture_quality.get("scope")):
        reason_codes.append("capture_quality_scope_mismatch")
    if capture_quality.get("status") != "not_proven_complete":
        reason_codes.append("capture_quality_not_eligible_for_stop_assessment")
    truncated_state = _count_state(capture_quality.get("truncated_packet_count"))
    if truncated_state == "nonzero":
        reason_codes.append("capture_truncation_observed")
    elif truncated_state == "unreported_or_invalid":
        reason_codes.append("capture_truncation_count_unreported")
    if (
        capture_quality.get("capture_filter_present") is not False
        and capture_quality.get("capture_filter_absence_verified") is not True
    ):
        reason_codes.append("capture_filter_absence_not_proven")
    if (
        capture_quality.get("drop_counter_status") != "observed_zero"
        and capture_quality.get("capture_drop_zero_verified") is not True
    ):
        reason_codes.append("capture_drop_counters_not_verified_zero")
    if capture_quality.get("direction_metadata_coverage") != "complete":
        reason_codes.append("packet_direction_metadata_incomplete")
    timestamp_missing_state = _count_state(capture_quality.get("timestamp_missing_count"))
    if timestamp_missing_state == "nonzero":
        reason_codes.append("capture_timestamps_missing")
    elif timestamp_missing_state == "unreported_or_invalid":
        reason_codes.append("capture_timestamp_missing_count_unreported")
    timestamp_invalid_state = _count_state(capture_quality.get("timestamp_invalid_count"))
    if timestamp_invalid_state == "nonzero":
        reason_codes.append("capture_timestamps_invalid")
    elif timestamp_invalid_state == "unreported_or_invalid":
        reason_codes.append("capture_timestamp_invalid_count_unreported")

    time_window = capture_quality.get("capture_time_window")
    if not isinstance(time_window, dict):
        time_window = {}
    if time_window.get("timestamp_completeness") != "complete":
        reason_codes.append("capture_window_timestamps_not_complete")
    non_monotonic_state = _count_state(time_window.get("timestamp_non_monotonic_count"))
    if non_monotonic_state == "nonzero":
        reason_codes.append("capture_timestamps_non_monotonic")
    elif non_monotonic_state == "unreported_or_invalid":
        reason_codes.append("capture_timestamp_non_monotonic_count_unreported")
    window_end = _finite_number(time_window.get("last_observed_timestamp"))
    if window_end is None:
        reason_codes.append("capture_observation_end_timestamp_missing")

    attestation = continuity_evidence if isinstance(continuity_evidence, dict) else {}
    if attestation.get("status") != "verified":
        reason_codes.append("continuous_capture_attestation_missing")
    if attestation.get("continuous") is not True:
        reason_codes.append("continuous_capture_not_attested")
    if not _same_scope(scope, attestation.get("scope")):
        reason_codes.append("capture_continuity_scope_mismatch")
    if not attestation.get("source"):
        reason_codes.append("capture_continuity_source_missing")
    if attestation.get("direction") != media_leg.get("packet_direction"):
        reason_codes.append("capture_direction_scope_mismatch")
    if attestation.get("direction_visibility_verified") is not True:
        reason_codes.append("expected_rtp_direction_visibility_not_verified")
    drop_state = _count_state(attestation.get("dropped_packet_count"))
    if drop_state == "nonzero":
        reason_codes.append("capture_continuity_drop_count_nonzero")
    elif drop_state == "unreported_or_invalid":
        reason_codes.append("capture_continuity_drop_count_unreported")
    continuity_truncation_state = _count_state(attestation.get("truncated_packet_count"))
    if continuity_truncation_state == "nonzero":
        reason_codes.append("capture_continuity_truncation_nonzero")
    elif continuity_truncation_state == "unreported_or_invalid":
        reason_codes.append("capture_continuity_truncation_count_unreported")
    if attestation.get("filter_applied") is not False:
        reason_codes.append("capture_continuity_filter_absence_not_verified")

    coverage_start = _finite_number(attestation.get("coverage_start_timestamp"))
    coverage_end = _finite_number(attestation.get("coverage_end_timestamp"))
    if coverage_start is None or coverage_end is None:
        reason_codes.append("capture_continuity_interval_missing")
    elif last_rtp_timestamp is not None and window_end is not None:
        if coverage_start > last_rtp_timestamp or coverage_end < window_end:
            reason_codes.append("capture_continuity_interval_does_not_cover_rtp_gap")

    dialog = dialog_state if isinstance(dialog_state, dict) else {}
    if dialog.get("state") != "established":
        reason_codes.append("dialog_not_confirmed_established")
    if dialog.get("media_active") is not True:
        reason_codes.append("dialog_media_activity_not_confirmed")
    if dialog.get("released") is not False:
        reason_codes.append("dialog_release_state_not_excluded")
    if dialog.get("held") is not False:
        reason_codes.append("media_hold_state_not_excluded")
    if dialog.get("revision_stable") is not True:
        reason_codes.append("dialog_media_revision_not_stable")

    quiet_interval_ms = None
    if last_rtp_timestamp is not None and window_end is not None:
        quiet_interval_ms = round(max(0.0, window_end - last_rtp_timestamp) * 1000.0, 3)

    common = {
        "schema_version": "rtp-stop-assessment-1",
        "observation_scope": scope,
        "media_leg_id": media_leg.get("media_leg_id"),
        "media_epoch_id": media_leg.get("media_epoch_id"),
        "last_rtp_frame": media_leg.get("last_packet_frame"),
        "last_rtp_timestamp": last_rtp_timestamp,
        "observation_end_timestamp": window_end,
        "quiet_interval_ms": quiet_interval_ms,
        "max_silence_ms": threshold_ms,
        "threshold_source": policy.get("validation_reference"),
        "evidence_kind": "DERIVED",
        "caveats": [
            "A candidate describes only the absence of matching RTP at this verified observation scope.",
            "It does not establish network loss, endpoint playback failure, audible silence or MOS.",
            "The interval threshold comes from a validated device/service policy; there is no universal RTP stop timeout.",
        ],
    }

    if reason_codes:
        return {
            **common,
            "status": "unknown",
            "candidate": False,
            "reason_codes": sorted(set(reason_codes)),
        }

    assert quiet_interval_ms is not None and threshold_ms is not None
    if quiet_interval_ms < threshold_ms:
        return {
            **common,
            "status": "not_triggered",
            "candidate": False,
            "reason_codes": ["quiet_interval_below_validated_policy_threshold"],
        }

    return {
        **common,
        "status": "candidate",
        "candidate": True,
        "reason_codes": [],
        "severity": "warning",
        "confidence": "low",
        "title": "No matching RTP observed during a policy-qualified interval",
        "detail": (
            "No packet matching this MediaLeg was observed after its last RTP packet "
            "for at least the validated media-activity interval within the same verified capture scope."
        ),
    }
