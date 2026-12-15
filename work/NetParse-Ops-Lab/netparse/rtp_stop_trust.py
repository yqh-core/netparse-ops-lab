from __future__ import annotations

"""Verification boundary for signed RTP-stop policy and capture-continuity records.

This module deliberately does not load keys from capture files, HTTP requests or
repository configuration. The caller must provide a server-side trust keyring.
No caller-supplied `verified` boolean is treated as authentication.
"""

from datetime import datetime
import hashlib
import hmac
import json
import math
from math import isclose
from typing import Any, Mapping

from .rtp_stop_collector import RtpStopCollectorRegistry


ENVELOPE_SCHEMA_VERSION = "rtp-stop-trust-envelope-1"
SIGNATURE_ALGORITHM = "hmac-sha256"
MAX_ENVELOPE_BYTES = 64 * 1024
MAX_CLOCK_SKEW_SECONDS = 60.0
MAX_POLICY_ENVELOPE_LIFETIME_SECONDS = 366 * 24 * 60 * 60
MAX_CONTINUITY_ENVELOPE_LIFETIME_SECONDS = 24 * 60 * 60
MAX_CAPTURE_CLOCK_ENVELOPE_LIFETIME_SECONDS = 30 * 24 * 60 * 60
SUPPORTED_TRUST_RECORD_TYPES = {"media_policy", "capture_continuity", "capture_clock_calibration"}
DIRECTIONS = {"offerer_to_answerer", "answerer_to_offerer"}
PACKET_DIRECTIONS = {"source_to_destination", "destination_to_source"}
POLICY_SCOPE_FIELDS = ("site_id", "service_id", "device_profile_id")
SCOPE_FIELDS = ("capture_id", "section_index", "interface_id")
ENVELOPE_FIELDS = {
    "schema_version", "record_type", "issuer_id", "key_id",
    "issued_at", "expires_at", "signature_algorithm", "payload", "signature",
}


def _identifier(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > 200 or any(ord(char) < 32 for char in value):
        return None
    return value


def _finite_number(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def _aware_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed


def _nonnegative_integer(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _scope_is_exact(scope: Any) -> bool:
    if not isinstance(scope, dict):
        return False
    if not _identifier(scope.get("capture_id")):
        return False
    section = scope.get("section_index")
    interface = scope.get("interface_id")
    return (
        isinstance(section, int) and not isinstance(section, bool) and section >= 0
        and isinstance(interface, int) and not isinstance(interface, bool) and interface >= 0
    )


def _scope_matches(left: Any, right: Any) -> bool:
    return _scope_is_exact(left) and _scope_is_exact(right) and all(
        left.get(name) == right.get(name) for name in SCOPE_FIELDS
    )


def _canonical_envelope_body(envelope: dict[str, Any]) -> bytes:
    body = {name: envelope[name] for name in ENVELOPE_FIELDS if name != "signature"}
    return json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def verify_signed_rtp_stop_record(
    envelope: Any,
    *,
    record_type: str,
    trusted_keys: Mapping[tuple[str, str, str], bytes],
    now_timestamp: float,
) -> tuple[dict[str, Any] | None, dict[str, str] | None, list[str]]:
    """Authenticate one purpose-separated record using a server-side HMAC keyring.

    Keyring keys are (record_type, issuer_id, key_id). At least 32 bytes of
    secret material is required. The secret and signed payload are never copied
    into a report; only a small provenance summary is returned.
    """
    if record_type not in SUPPORTED_TRUST_RECORD_TYPES:
        return None, None, ["trusted_record_type_unsupported"]
    if not isinstance(envelope, dict):
        return None, None, ["trusted_record_envelope_missing"]
    if set(envelope) != ENVELOPE_FIELDS:
        return None, None, ["trusted_record_envelope_shape_invalid"]
    if envelope.get("schema_version") != ENVELOPE_SCHEMA_VERSION:
        return None, None, ["trusted_record_schema_version_unsupported"]
    if envelope.get("record_type") != record_type:
        return None, None, ["trusted_record_type_mismatch"]
    if envelope.get("signature_algorithm") != SIGNATURE_ALGORITHM:
        return None, None, ["trusted_record_signature_algorithm_unsupported"]

    issuer_id = _identifier(envelope.get("issuer_id"))
    key_id = _identifier(envelope.get("key_id"))
    if issuer_id is None or key_id is None:
        return None, None, ["trusted_record_issuer_or_key_id_invalid"]

    secret = trusted_keys.get((record_type, issuer_id, key_id))
    if not isinstance(secret, bytes) or len(secret) < 32:
        return None, None, ["trusted_record_signing_key_unavailable"]

    issued_at = _finite_number(envelope.get("issued_at"))
    expires_at = _finite_number(envelope.get("expires_at"))
    now = _finite_number(now_timestamp)
    if issued_at is None or expires_at is None or now is None:
        return None, None, ["trusted_record_validity_timestamp_invalid"]
    if expires_at <= issued_at:
        return None, None, ["trusted_record_validity_window_invalid"]
    max_lifetime = (
        MAX_POLICY_ENVELOPE_LIFETIME_SECONDS
        if record_type == "media_policy"
        else MAX_CONTINUITY_ENVELOPE_LIFETIME_SECONDS
        if record_type == "capture_continuity"
        else MAX_CAPTURE_CLOCK_ENVELOPE_LIFETIME_SECONDS
    )
    if expires_at - issued_at > max_lifetime:
        return None, None, ["trusted_record_validity_window_too_long"]
    if issued_at > now + MAX_CLOCK_SKEW_SECONDS:
        return None, None, ["trusted_record_issued_in_future"]
    if now > expires_at:
        return None, None, ["trusted_record_expired"]

    payload = envelope.get("payload")
    if not isinstance(payload, dict):
        return None, None, ["trusted_record_payload_invalid"]

    supplied_signature = envelope.get("signature")
    if not isinstance(supplied_signature, str) or len(supplied_signature) != 64:
        return None, None, ["trusted_record_signature_invalid"]
    try:
        signature_bytes = bytes.fromhex(supplied_signature)
        message = _canonical_envelope_body(envelope)
    except (ValueError, TypeError, UnicodeError):
        return None, None, ["trusted_record_canonicalization_failed"]
    if len(message) > MAX_ENVELOPE_BYTES:
        return None, None, ["trusted_record_size_exceeded"]

    expected_signature = hmac.new(secret, message, hashlib.sha256).digest()
    if not hmac.compare_digest(signature_bytes, expected_signature):
        return None, None, ["trusted_record_signature_invalid"]

    reference_field = {
        "media_policy": "policy_id",
        "capture_continuity": "manifest_id",
        "capture_clock_calibration": "calibration_id",
    }[record_type]
    reference = _identifier(payload.get(reference_field))
    if reference is None:
        return None, None, ["trusted_record_reference_missing"]

    record_digest = hashlib.sha256(message).hexdigest()
    provenance = {
        "record_type": record_type,
        "issuer_id": issuer_id,
        "key_id": key_id,
        "record_reference": reference,
        "record_sha256": record_digest,
        "signature_algorithm": SIGNATURE_ALGORITHM,
    }
    return dict(payload), provenance, []


def verify_media_policy_record(
    envelope: Any,
    *,
    trusted_keys: Mapping[tuple[str, str, str], bytes],
    expected_policy_scope: Mapping[str, Any],
    expected_rtp_direction: str,
    assessment_time_utc: str | None,
    now_timestamp: float,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Return a normalized policy only when its signature, scope and time window pass.

    assessment_time_utc must be normalized from the capture clock by trusted
    application logic. A raw PCAP timestamp is not assumed to be UTC.
    """
    payload, provenance, errors = verify_signed_rtp_stop_record(
        envelope,
        record_type="media_policy",
        trusted_keys=trusted_keys,
        now_timestamp=now_timestamp,
    )
    if errors:
        return None, errors
    assert payload is not None and provenance is not None

    if not isinstance(expected_policy_scope, Mapping):
        return None, ["expected_media_policy_scope_unavailable"]
    for field in POLICY_SCOPE_FIELDS:
        expected = _identifier(expected_policy_scope.get(field))
        actual = _identifier(payload.get(field))
        if expected is None or actual is None:
            errors.append("expected_media_policy_scope_incomplete")
            break
        if actual != expected:
            errors.append("expected_media_policy_scope_mismatch")
            break

    if payload.get("validation_status") != "validated":
        errors.append("expected_media_policy_not_validated")
    if _identifier(payload.get("validation_reference")) is None:
        errors.append("expected_media_policy_validation_reference_missing")
    if _identifier(payload.get("policy_version")) is None:
        errors.append("expected_media_policy_version_missing")
    if payload.get("mode") != "continuous_media":
        errors.append("continuous_media_expectation_not_configured")

    threshold = _finite_number(payload.get("max_silence_ms"))
    if threshold is None or threshold <= 0 or threshold > 86_400_000:
        errors.append("validated_max_silence_interval_invalid")
    if payload.get("vad_silence_suppression") is not False:
        errors.append("vad_or_silence_suppression_not_explicitly_disabled")
    if payload.get("dtx_silence_suppression") is not False:
        errors.append("dtx_silence_suppression_not_explicitly_disabled")
    if payload.get("rtp_direction") not in DIRECTIONS:
        errors.append("expected_media_direction_invalid")
    elif payload.get("rtp_direction") != expected_rtp_direction:
        errors.append("expected_media_direction_not_matched")

    valid_from = _aware_datetime(payload.get("valid_from"))
    valid_until = _aware_datetime(payload.get("valid_until"))
    assessment_time = _aware_datetime(assessment_time_utc)
    if valid_from is None or valid_until is None or valid_from >= valid_until:
        errors.append("expected_media_policy_validity_window_invalid")
    elif assessment_time is None:
        errors.append("policy_assessment_clock_not_normalized")
    elif not (valid_from <= assessment_time <= valid_until):
        errors.append("expected_media_policy_not_effective_at_capture_time")

    if errors:
        return None, sorted(set(errors))

    return {
        "policy_id": payload["policy_id"],
        "policy_version": payload["policy_version"],
        "validation_status": "validated",
        "validation_reference": payload["validation_reference"],
        "mode": "continuous_media",
        "max_silence_ms": threshold,
        "vad_silence_suppression": False,
        "dtx_silence_suppression": False,
        "rtp_direction": payload["rtp_direction"],
        "trust_provenance": provenance,
    }, []


def verify_capture_continuity_record(
    envelope: Any,
    *,
    trusted_keys: Mapping[tuple[str, str, str], bytes],
    expected_scope: Mapping[str, Any],
    expected_packet_direction: str,
    expected_timestamp_basis_id: str | None,
    expected_timestamp_resolution_seconds: float | None,
    last_rtp_timestamp: float | None,
    observation_end_timestamp: float | None,
    now_timestamp: float,
    collector_registry: RtpStopCollectorRegistry | None = None,
    expected_site_id: str | None = None,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Return helper-compatible continuity evidence from an authenticated manifest."""
    payload, provenance, errors = verify_signed_rtp_stop_record(
        envelope,
        record_type="capture_continuity",
        trusted_keys=trusted_keys,
        now_timestamp=now_timestamp,
    )
    if errors:
        return None, errors
    assert payload is not None and provenance is not None

    scope = payload.get("scope")
    if not _scope_is_exact(expected_scope):
        errors.append("capture_continuity_expected_scope_incomplete")
    if not _scope_matches(scope, expected_scope):
        errors.append("capture_continuity_scope_mismatch")

    collector_id = _identifier(payload.get("collector_id"))
    sensor_id = _identifier(payload.get("sensor_id"))
    if collector_id is None or sensor_id is None:
        errors.append("capture_continuity_collector_identity_missing")
    elif collector_id != provenance["issuer_id"]:
        errors.append("capture_continuity_issuer_mismatch")
    if collector_registry is None:
        errors.append("capture_continuity_collector_registry_unavailable")
    else:
        try:
            errors.extend(collector_registry.authorization_errors(
                issuer_id=provenance["issuer_id"],
                collector_id=collector_id or "",
                sensor_id=sensor_id or "",
                site_id=expected_site_id or "",
                now_timestamp=now_timestamp,
            ))
        except Exception:
            errors.append("capture_continuity_collector_registry_lookup_failed")
    if _identifier(payload.get("integrity_reference")) is None:
        errors.append("capture_continuity_integrity_reference_missing")
    if payload.get("continuous") is not True:
        errors.append("continuous_capture_not_attested")

    direction = payload.get("direction")
    if direction not in PACKET_DIRECTIONS or direction != expected_packet_direction:
        errors.append("capture_direction_scope_mismatch")
    if payload.get("direction_visibility_verified") is not True:
        errors.append("expected_rtp_direction_visibility_not_verified")

    dropped = _nonnegative_integer(payload.get("dropped_packet_count"))
    truncated = _nonnegative_integer(payload.get("truncated_packet_count"))
    non_monotonic = _nonnegative_integer(payload.get("timestamp_non_monotonic_count"))
    if dropped is None:
        errors.append("capture_continuity_drop_count_unreported")
    elif dropped != 0:
        errors.append("capture_continuity_drop_count_nonzero")
    if truncated is None:
        errors.append("capture_continuity_truncation_count_unreported")
    elif truncated != 0:
        errors.append("capture_continuity_truncation_nonzero")
    if payload.get("filter_applied") is not False:
        errors.append("capture_continuity_filter_absence_not_verified")
    if payload.get("timestamp_completeness") != "complete":
        errors.append("capture_continuity_timestamps_not_complete")
    actual_basis_id = _identifier(payload.get("timestamp_basis_id"))
    expected_basis_id = _identifier(expected_timestamp_basis_id)
    if actual_basis_id is None or expected_basis_id is None or actual_basis_id != expected_basis_id:
        errors.append("capture_continuity_timestamp_basis_mismatch")
    actual_resolution = _finite_number(payload.get("timestamp_resolution_seconds"))
    expected_resolution = _finite_number(expected_timestamp_resolution_seconds)
    if actual_resolution is None or actual_resolution <= 0:
        errors.append("capture_continuity_timestamp_resolution_invalid")
    elif expected_resolution is None or expected_resolution <= 0:
        errors.append("capture_continuity_expected_timestamp_resolution_unavailable")
    elif not isclose(actual_resolution, expected_resolution, rel_tol=1e-9, abs_tol=1e-15):
        errors.append("capture_continuity_timestamp_resolution_mismatch")
    if non_monotonic is None:
        errors.append("capture_continuity_timestamp_order_unreported")
    elif non_monotonic != 0:
        errors.append("capture_continuity_timestamps_non_monotonic")

    coverage_start = _finite_number(payload.get("coverage_start_timestamp"))
    coverage_end = _finite_number(payload.get("coverage_end_timestamp"))
    last_rtp = _finite_number(last_rtp_timestamp)
    observation_end = _finite_number(observation_end_timestamp)
    if coverage_start is None or coverage_end is None or coverage_end < coverage_start:
        errors.append("capture_continuity_interval_invalid")
    elif last_rtp is None or observation_end is None:
        errors.append("capture_continuity_comparison_window_unavailable")
    elif observation_end < last_rtp:
        errors.append("capture_continuity_observation_end_before_last_rtp")
    elif coverage_start > last_rtp or coverage_end < observation_end:
        errors.append("capture_continuity_interval_does_not_cover_rtp_gap")

    if errors:
        return None, sorted(set(errors))

    return {
        "status": "verified",
        "continuous": True,
        "source": f"{collector_id}:{provenance['record_reference']}",
        "scope": {
            "capture_id": expected_scope["capture_id"],
            "section_index": expected_scope["section_index"],
            "interface_id": expected_scope["interface_id"],
        },
        "direction": direction,
        "direction_visibility_verified": True,
        "dropped_packet_count": 0,
        "truncated_packet_count": 0,
        "filter_applied": False,
        "coverage_start_timestamp": coverage_start,
        "coverage_end_timestamp": coverage_end,
        "timestamp_basis_id": actual_basis_id,
        "timestamp_resolution_seconds": actual_resolution,
        "timestamp_completeness": "complete",
        "timestamp_non_monotonic_count": 0,
        "trust_provenance": provenance,
    }, []


def resolve_trusted_rtp_stop_inputs(
    *,
    media_policy_envelope: Any,
    continuity_envelope: Any,
    trusted_keys: Mapping[tuple[str, str, str], bytes],
    expected_policy_scope: Mapping[str, Any],
    expected_capture_scope: Mapping[str, Any],
    expected_rtp_direction: str,
    expected_packet_direction: str,
    expected_timestamp_basis_id: str | None,
    expected_timestamp_resolution_seconds: float | None,
    assessment_time_utc: str | None,
    last_rtp_timestamp: float | None,
    observation_end_timestamp: float | None,
    now_timestamp: float,
    collector_registry: RtpStopCollectorRegistry | None = None,
) -> dict[str, Any]:
    """Resolve signed records; any trust or scope failure leaves that input absent."""
    policy, policy_errors = verify_media_policy_record(
        media_policy_envelope,
        trusted_keys=trusted_keys,
        expected_policy_scope=expected_policy_scope,
        expected_rtp_direction=expected_rtp_direction,
        assessment_time_utc=assessment_time_utc,
        now_timestamp=now_timestamp,
    )
    continuity, continuity_errors = verify_capture_continuity_record(
        continuity_envelope,
        trusted_keys=trusted_keys,
        expected_scope=expected_capture_scope,
        expected_packet_direction=expected_packet_direction,
        expected_timestamp_basis_id=expected_timestamp_basis_id,
        expected_timestamp_resolution_seconds=expected_timestamp_resolution_seconds,
        last_rtp_timestamp=last_rtp_timestamp,
        observation_end_timestamp=observation_end_timestamp,
        now_timestamp=now_timestamp,
        collector_registry=collector_registry,
        expected_site_id=(
            expected_policy_scope.get("site_id")
            if isinstance(expected_policy_scope, Mapping)
            else None
        ),
    )
    return {
        "expected_media_policy": policy,
        "continuity_evidence": continuity,
        "reason_codes": sorted(set(policy_errors + continuity_errors)),
        "trust_status": "verified" if policy is not None and continuity is not None else "incomplete",
    }
