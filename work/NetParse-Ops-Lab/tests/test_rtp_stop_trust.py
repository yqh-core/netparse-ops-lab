import copy
import hashlib
import hmac
import json

from netparse.rtp_stop_collector import RtpStopCollectorBinding, RtpStopCollectorRegistry
from netparse.rtp_stop_trust import (
    ENVELOPE_SCHEMA_VERSION,
    resolve_trusted_rtp_stop_inputs,
    verify_capture_continuity_record,
    verify_media_policy_record,
)


NOW = 1_700_000_000.0
ASSESSMENT_TIME_UTC = "2023-11-14T22:13:20Z"
TIMESTAMP_BASIS_ID = "basis:pcapng-section-0-interface-1"
TIMESTAMP_RESOLUTION_SECONDS = 1e-6
TRUSTED_KEYS = {
    ("media_policy", "dispatch-policy-authority", "policy-key-1"): b"p" * 32,
    ("capture_continuity", "collector-7", "collector-key-1"): b"c" * 32,
}
POLICY_SCOPE = {
    "site_id": "site-west",
    "service_id": "dispatch-voice",
    "device_profile_id": "dispatch-terminal-v2",
}
CAPTURE_SCOPE = {
    "capture_id": "capture-sha256:0",
    "section_index": 0,
    "interface_id": 1,
}

COLLECTOR_REGISTRY = RtpStopCollectorRegistry((
    RtpStopCollectorBinding(
        issuer_id="collector-7",
        collector_id="collector-7",
        sensor_id="sensor-west-01",
        site_id="site-west",
        not_before_timestamp=NOW - 100,
        not_after_timestamp=NOW + 100,
    ),
))


def _signed_envelope(record_type, issuer_id, key_id, secret, payload, *, issued_at=NOW - 30, expires_at=NOW + 300):
    envelope = {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "record_type": record_type,
        "issuer_id": issuer_id,
        "key_id": key_id,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "signature_algorithm": "hmac-sha256",
        "payload": copy.deepcopy(payload),
    }
    message = json.dumps(
        envelope, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")
    envelope["signature"] = hmac.new(secret, message, hashlib.sha256).hexdigest()
    return envelope


def _policy_payload(**overrides):
    payload = {
        "policy_id": "dispatch-audio-policy-west-v2",
        "policy_version": "2",
        **POLICY_SCOPE,
        "validation_status": "validated",
        "validation_reference": "change-control/CHG-4821",
        "mode": "continuous_media",
        "max_silence_ms": 2000,
        "vad_silence_suppression": False,
        "dtx_silence_suppression": False,
        "rtp_direction": "offerer_to_answerer",
        "valid_from": "2023-11-14T22:00:00Z",
        "valid_until": "2023-11-15T22:00:00Z",
    }
    payload.update(overrides)
    return payload


def _continuity_payload(**overrides):
    payload = {
        "manifest_id": "manifest-2023-11-14-0007",
        "collector_id": "collector-7",
        "sensor_id": "sensor-west-01",
        "integrity_reference": "collector-audit/manifest-0007",
        "scope": CAPTURE_SCOPE,
        "continuous": True,
        "direction": "source_to_destination",
        "direction_visibility_verified": True,
        "dropped_packet_count": 0,
        "truncated_packet_count": 0,
        "filter_applied": False,
        "timestamp_completeness": "complete",
        "timestamp_basis_id": TIMESTAMP_BASIS_ID,
        "timestamp_resolution_seconds": TIMESTAMP_RESOLUTION_SECONDS,
        "timestamp_non_monotonic_count": 0,
        "coverage_start_timestamp": 90.0,
        "coverage_end_timestamp": 103.0,
    }
    payload.update(overrides)
    return payload


def _policy_envelope(payload=None, **kwargs):
    return _signed_envelope(
        "media_policy", "dispatch-policy-authority", "policy-key-1",
        TRUSTED_KEYS[("media_policy", "dispatch-policy-authority", "policy-key-1")],
        _policy_payload() if payload is None else payload, **kwargs,
    )


def _continuity_envelope(payload=None, **kwargs):
    return _signed_envelope(
        "capture_continuity", "collector-7", "collector-key-1",
        TRUSTED_KEYS[("capture_continuity", "collector-7", "collector-key-1")],
        _continuity_payload() if payload is None else payload, **kwargs,
    )


def _resolve(policy=None, continuity=None, *, keys=TRUSTED_KEYS, assessment_time=ASSESSMENT_TIME_UTC, collector_registry=COLLECTOR_REGISTRY):
    return resolve_trusted_rtp_stop_inputs(
        media_policy_envelope=_policy_envelope() if policy is None else policy,
        continuity_envelope=_continuity_envelope() if continuity is None else continuity,
        trusted_keys=keys,
        expected_policy_scope=POLICY_SCOPE,
        expected_capture_scope=CAPTURE_SCOPE,
        expected_rtp_direction="offerer_to_answerer",
        expected_packet_direction="source_to_destination",
        expected_timestamp_basis_id=TIMESTAMP_BASIS_ID,
        expected_timestamp_resolution_seconds=TIMESTAMP_RESOLUTION_SECONDS,
        assessment_time_utc=assessment_time,
        last_rtp_timestamp=100.0,
        observation_end_timestamp=103.0,
        now_timestamp=NOW,
        collector_registry=collector_registry,
    )


def test_valid_signed_records_resolve_to_helper_compatible_inputs_without_raw_payload():
    result = _resolve()

    assert result["trust_status"] == "verified"
    assert result["reason_codes"] == []
    policy = result["expected_media_policy"]
    continuity = result["continuity_evidence"]
    assert policy["validation_status"] == "validated"
    assert policy["policy_id"] == "dispatch-audio-policy-west-v2"
    assert policy["max_silence_ms"] == 2000
    assert continuity["status"] == "verified"
    assert continuity["continuous"] is True
    assert continuity["scope"] == CAPTURE_SCOPE
    assert continuity["coverage_end_timestamp"] == 103.0
    assert continuity["trust_provenance"]["issuer_id"] == "collector-7"
    serialized = repr(result)
    assert "p" * 32 not in serialized
    assert "c" * 32 not in serialized
    assert "integrity_reference" not in serialized


def test_plain_self_asserted_verified_dictionary_is_not_a_signed_record():
    result = _resolve(
        policy={"validation_status": "validated", "verified": True},
        continuity={"status": "verified", "continuous": True, "verified": True},
    )

    assert result["trust_status"] == "incomplete"
    assert result["expected_media_policy"] is None
    assert result["continuity_evidence"] is None
    assert "trusted_record_envelope_shape_invalid" in result["reason_codes"]


def test_tampered_policy_payload_fails_hmac_verification():
    envelope = _policy_envelope()
    envelope["payload"]["max_silence_ms"] = 1

    result = _resolve(policy=envelope)

    assert result["expected_media_policy"] is None
    assert "trusted_record_signature_invalid" in result["reason_codes"]


def test_wrong_purpose_key_cannot_verify_a_policy_or_collector_record():
    policy = _policy_envelope()
    continuity = _continuity_envelope()
    keys = {
        ("capture_continuity", "dispatch-policy-authority", "policy-key-1"): TRUSTED_KEYS[
            ("media_policy", "dispatch-policy-authority", "policy-key-1")
        ],
        ("media_policy", "collector-7", "collector-key-1"): TRUSTED_KEYS[
            ("capture_continuity", "collector-7", "collector-key-1")
        ],
    }

    result = _resolve(policy=policy, continuity=continuity, keys=keys)

    assert result["expected_media_policy"] is None
    assert result["continuity_evidence"] is None
    assert "trusted_record_signing_key_unavailable" in result["reason_codes"]


def test_expired_or_future_signed_record_is_rejected():
    expired = _policy_envelope(expires_at=NOW - 1)
    future = _continuity_envelope(issued_at=NOW + 120, expires_at=NOW + 500)

    result = _resolve(policy=expired, continuity=future)

    assert "trusted_record_expired" in result["reason_codes"]
    assert "trusted_record_issued_in_future" in result["reason_codes"]


def test_policy_scope_mismatch_or_policy_not_effective_at_capture_time_is_rejected():
    wrong_scope = _policy_payload(service_id="different-service")
    result = _resolve(policy=_policy_envelope(wrong_scope))
    assert result["expected_media_policy"] is None
    assert "expected_media_policy_scope_mismatch" in result["reason_codes"]

    out_of_window = _policy_payload(valid_until="2023-11-14T22:10:00Z")
    result = _resolve(policy=_policy_envelope(out_of_window))
    assert "expected_media_policy_not_effective_at_capture_time" in result["reason_codes"]


def test_policy_requires_explicit_validated_profile_vad_and_positive_threshold():
    for changes, expected in (
        ({"validation_status": "synthetic_only"}, "expected_media_policy_not_validated"),
        ({"vad_silence_suppression": None}, "vad_or_silence_suppression_not_explicitly_disabled"),
        ({"dtx_silence_suppression": None}, "dtx_silence_suppression_not_explicitly_disabled"),
        ({"dtx_silence_suppression": True}, "dtx_silence_suppression_not_explicitly_disabled"),
        ({"max_silence_ms": True}, "validated_max_silence_interval_invalid"),
        ({"max_silence_ms": 0}, "validated_max_silence_interval_invalid"),
        ({"rtp_direction": "both"}, "expected_media_direction_invalid"),
        ({"validation_reference": ""}, "expected_media_policy_validation_reference_missing"),
    ):
        result = _resolve(policy=_policy_envelope(_policy_payload(**changes)))
        assert result["expected_media_policy"] is None
        assert expected in result["reason_codes"]


def test_policy_requires_normalized_capture_time_and_timezone_aware_validity_window():
    result = _resolve(assessment_time=None)
    assert result["expected_media_policy"] is None
    assert "policy_assessment_clock_not_normalized" in result["reason_codes"]

    naive = _policy_envelope(_policy_payload(valid_from="2023-11-14T22:00:00"))
    result = _resolve(policy=naive)
    assert "expected_media_policy_validity_window_invalid" in result["reason_codes"]


def test_continuity_scope_collector_identity_and_direction_must_match():
    bad_scope = _continuity_envelope(_continuity_payload(scope={**CAPTURE_SCOPE, "interface_id": 2}))
    result = _resolve(continuity=bad_scope)
    assert result["continuity_evidence"] is None
    assert "capture_continuity_scope_mismatch" in result["reason_codes"]

    bad_issuer = _continuity_envelope(_continuity_payload(collector_id="other-collector"))
    result = _resolve(continuity=bad_issuer)
    assert "capture_continuity_issuer_mismatch" in result["reason_codes"]

    bad_direction = _continuity_envelope(_continuity_payload(direction="destination_to_source"))
    result = _resolve(continuity=bad_direction)
    assert "capture_direction_scope_mismatch" in result["reason_codes"]


def test_continuity_requires_zero_drop_truncation_no_filter_and_complete_time_metadata():
    cases = (
        ({"dropped_packet_count": 1}, "capture_continuity_drop_count_nonzero"),
        ({"dropped_packet_count": 0.5}, "capture_continuity_drop_count_unreported"),
        ({"dropped_packet_count": True}, "capture_continuity_drop_count_unreported"),
        ({"truncated_packet_count": 1}, "capture_continuity_truncation_nonzero"),
        ({"timestamp_non_monotonic_count": 0.5}, "capture_continuity_timestamp_order_unreported"),
        ({"filter_applied": True}, "capture_continuity_filter_absence_not_verified"),
        ({"timestamp_completeness": "partial"}, "capture_continuity_timestamps_not_complete"),
        ({"timestamp_non_monotonic_count": 1}, "capture_continuity_timestamps_non_monotonic"),
    )
    for changes, expected in cases:
        result = _resolve(continuity=_continuity_envelope(_continuity_payload(**changes)))
        assert result["continuity_evidence"] is None
        assert expected in result["reason_codes"]


def test_continuity_clock_basis_and_resolution_must_match_the_capture_scope():
    wrong_basis = _continuity_envelope(_continuity_payload(timestamp_basis_id="different-basis"))
    result = _resolve(continuity=wrong_basis)
    assert result["continuity_evidence"] is None
    assert "capture_continuity_timestamp_basis_mismatch" in result["reason_codes"]

    wrong_resolution = _continuity_envelope(_continuity_payload(timestamp_resolution_seconds=1e-3))
    result = _resolve(continuity=wrong_resolution)
    assert result["continuity_evidence"] is None
    assert "capture_continuity_timestamp_resolution_mismatch" in result["reason_codes"]

    result = resolve_trusted_rtp_stop_inputs(
        media_policy_envelope=_policy_envelope(),
        continuity_envelope=_continuity_envelope(),
        trusted_keys=TRUSTED_KEYS,
        expected_policy_scope=POLICY_SCOPE,
        expected_capture_scope=CAPTURE_SCOPE,
        expected_rtp_direction="offerer_to_answerer",
        expected_packet_direction="source_to_destination",
        expected_timestamp_basis_id=None,
        expected_timestamp_resolution_seconds=TIMESTAMP_RESOLUTION_SECONDS,
        assessment_time_utc=ASSESSMENT_TIME_UTC,
        last_rtp_timestamp=100.0,
        observation_end_timestamp=103.0,
        now_timestamp=NOW,
        collector_registry=COLLECTOR_REGISTRY,
    )
    assert result["continuity_evidence"] is None
    assert "capture_continuity_timestamp_basis_mismatch" in result["reason_codes"]


def test_continuity_coverage_must_include_last_rtp_and_capture_observation_end():
    too_late = _continuity_envelope(_continuity_payload(coverage_start_timestamp=100.1))
    result = _resolve(continuity=too_late)
    assert result["continuity_evidence"] is None
    assert "capture_continuity_interval_does_not_cover_rtp_gap" in result["reason_codes"]

    too_early_end = _continuity_envelope(_continuity_payload(coverage_end_timestamp=102.9))
    result = _resolve(continuity=too_early_end)
    assert "capture_continuity_interval_does_not_cover_rtp_gap" in result["reason_codes"]

    observation_before_rtp = resolve_trusted_rtp_stop_inputs(
        media_policy_envelope=_policy_envelope(),
        continuity_envelope=_continuity_envelope(),
        trusted_keys=TRUSTED_KEYS,
        expected_policy_scope=POLICY_SCOPE,
        expected_capture_scope=CAPTURE_SCOPE,
        expected_rtp_direction="offerer_to_answerer",
        expected_packet_direction="source_to_destination",
        expected_timestamp_basis_id=TIMESTAMP_BASIS_ID,
        expected_timestamp_resolution_seconds=TIMESTAMP_RESOLUTION_SECONDS,
        assessment_time_utc=ASSESSMENT_TIME_UTC,
        last_rtp_timestamp=104.0,
        observation_end_timestamp=103.0,
        now_timestamp=NOW,
        collector_registry=COLLECTOR_REGISTRY,
    )
    assert observation_before_rtp["continuity_evidence"] is None
    assert "capture_continuity_observation_end_before_last_rtp" in observation_before_rtp["reason_codes"]


def test_continuity_requires_proven_direction_visibility_and_integrity_reference():
    not_visible = _continuity_envelope(_continuity_payload(direction_visibility_verified=False))
    result = _resolve(continuity=not_visible)
    assert "expected_rtp_direction_visibility_not_verified" in result["reason_codes"]

    no_integrity_ref = _continuity_envelope(_continuity_payload(integrity_reference=None))
    result = _resolve(continuity=no_integrity_ref)
    assert "capture_continuity_integrity_reference_missing" in result["reason_codes"]


def test_invalid_envelope_shape_size_algorithm_and_key_material_are_rejected():
    envelope = _policy_envelope()
    envelope["extra"] = "not signed by the contract"
    result = _resolve(policy=envelope)
    assert "trusted_record_envelope_shape_invalid" in result["reason_codes"]

    result = _resolve(keys={
        ("media_policy", "dispatch-policy-authority", "policy-key-1"): b"short",
        ("capture_continuity", "collector-7", "collector-key-1"): TRUSTED_KEYS[
            ("capture_continuity", "collector-7", "collector-key-1")
        ],
    })
    assert "trusted_record_signing_key_unavailable" in result["reason_codes"]


def test_record_envelope_lifetime_is_bounded_by_record_purpose():
    policy = _policy_envelope(expires_at=NOW + 400 * 24 * 60 * 60)
    continuity = _continuity_envelope(expires_at=NOW + 25 * 60 * 60)
    result = _resolve(policy=policy, continuity=continuity)
    assert result["expected_media_policy"] is None
    assert result["continuity_evidence"] is None
    assert "trusted_record_validity_window_too_long" in result["reason_codes"]


def test_continuity_comparison_window_missing_is_not_assumed_complete():
    result = resolve_trusted_rtp_stop_inputs(
        media_policy_envelope=_policy_envelope(),
        continuity_envelope=_continuity_envelope(),
        trusted_keys=TRUSTED_KEYS,
        expected_policy_scope=POLICY_SCOPE,
        expected_capture_scope=CAPTURE_SCOPE,
        expected_rtp_direction="offerer_to_answerer",
        expected_packet_direction="source_to_destination",
        expected_timestamp_basis_id=TIMESTAMP_BASIS_ID,
        expected_timestamp_resolution_seconds=TIMESTAMP_RESOLUTION_SECONDS,
        assessment_time_utc=ASSESSMENT_TIME_UTC,
        last_rtp_timestamp=None,
        observation_end_timestamp=103.0,
        now_timestamp=NOW,
        collector_registry=COLLECTOR_REGISTRY,
    )
    assert result["continuity_evidence"] is None
    assert "capture_continuity_comparison_window_unavailable" in result["reason_codes"]


def test_authenticated_continuity_identity_must_be_registered_for_exact_site():
    unknown_sensor = _continuity_envelope(_continuity_payload(sensor_id="sensor-unknown"))
    result = _resolve(continuity=unknown_sensor)
    assert result["continuity_evidence"] is None
    assert "capture_continuity_collector_sensor_mismatch" in result["reason_codes"]

    wrong_site_registry = RtpStopCollectorRegistry((
        RtpStopCollectorBinding(
            issuer_id="collector-7",
            collector_id="collector-7",
            sensor_id="sensor-west-01",
            site_id="site-east",
            not_before_timestamp=NOW - 100,
            not_after_timestamp=NOW + 100,
        ),
    ))
    result = _resolve(collector_registry=wrong_site_registry)
    assert result["continuity_evidence"] is None
    assert "capture_continuity_collector_site_mismatch" in result["reason_codes"]


def test_tampered_collector_identity_is_rejected_before_registry_authorization():
    envelope = _continuity_envelope()
    envelope["payload"]["sensor_id"] = "sensor-not-signed"

    result = _resolve(continuity=envelope)
    assert result["continuity_evidence"] is None
    assert "trusted_record_signature_invalid" in result["reason_codes"]
    assert "capture_continuity_collector_sensor_mismatch" not in result["reason_codes"]
