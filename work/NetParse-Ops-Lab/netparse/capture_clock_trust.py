from __future__ import annotations

"""Trusted capture-clock provenance for exact PCAP/PCAPNG observation scopes.

Client CaptureContext metadata is descriptive only. Trust is assembled from a
host-injected UTC source, a signed calibration record, a protected key resolver,
and the registered collector identity. This module does not enable RTP-stop by
itself; the caller must still join the result to authenticated continuity and
an exact Dialog/SDP/MediaLeg.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import math
from typing import Any, Mapping, Protocol

from .observation_context import ClockEvidence
from .rtp_stop_collector import RtpStopCollectorRegistry
from .rtp_stop_service import RtpStopTrustKeyResolver, derive_capture_timestamp_basis
from .rtp_stop_trust import verify_signed_rtp_stop_record


MAX_HOST_UTC_UNCERTAINTY_SECONDS = 5.0
CLOCK_RECORD_TYPE = "capture_clock_calibration"
CLOCK_EVIDENCE_FIELDS = {
    "clock_id", "source", "reference_clock_id", "timezone",
    "time_scale", "reference_time_scale", "timestamp_resolution_seconds",
    "offset_seconds", "uncertainty_seconds", "sync_method", "evidence_refs",
    "valid_from", "valid_until", "validity",
}
CLOCK_PAYLOAD_FIELDS = {
    "calibration_id", "input_sha256", "scope", "collector_id",
    "sensor_id", "site_id", "clock_evidence",
}


@dataclass(frozen=True, slots=True)
class TrustedUtcReading:
    """One host-owned UTC reading; never construct this from request metadata."""

    observed_at_utc: str
    source_id: str
    uncertainty_seconds: float
    evidence_ref: str


class TrustedUtcTimeSource(Protocol):
    """Host-managed UTC adapter, injected at application bootstrap."""

    def read_trusted_utc(self) -> TrustedUtcReading:
        ...


@dataclass(frozen=True, slots=True)
class CaptureClockEvidenceRequest:
    """Exact query context sent to the host-owned calibration provider."""

    input_sha256: str
    capture_id: str
    section_index: int
    interface_id: int
    collector_id: str | None
    sensor_id: str | None
    site_id: str
    observed_at_utc: str


class CaptureClockEvidenceProvider(Protocol):
    """Host-managed registry returning one signed calibration envelope.

    Return None for missing or ambiguous records. The implementation must not
    select by client-supplied CaptureContext clock fields.
    """

    def get_signed_clock_evidence(
        self, request: CaptureClockEvidenceRequest,
    ) -> Mapping[str, Any] | None:
        ...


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


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    if parsed.utcoffset().total_seconds() != 0:
        return None
    return parsed.astimezone(timezone.utc)


def _format_utc(timestamp: float) -> str | None:
    try:
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def _read_trusted_utc(
    source: TrustedUtcTimeSource | None,
    max_uncertainty_seconds: float,
    supplied_reading: TrustedUtcReading | None = None,
) -> tuple[TrustedUtcReading | None, datetime | None, list[str]]:
    if supplied_reading is not None:
        reading = supplied_reading
    else:
        if source is None:
            return None, None, ["trusted_utc_source_not_configured"]
        try:
            reading = source.read_trusted_utc()
        except Exception:
            return None, None, ["trusted_utc_source_unavailable"]
    if not isinstance(reading, TrustedUtcReading):
        return None, None, ["trusted_utc_reading_invalid"]
    instant = _parse_utc(reading.observed_at_utc)
    uncertainty = _finite_number(reading.uncertainty_seconds)
    if instant is None:
        return None, None, ["trusted_utc_reading_not_utc_or_timezone_aware"]
    if (
        uncertainty is None
        or uncertainty < 0
        or uncertainty > max_uncertainty_seconds
    ):
        return None, None, ["trusted_utc_uncertainty_out_of_bounds"]
    if _identifier(reading.source_id) is None or _identifier(reading.evidence_ref) is None:
        return None, None, ["trusted_utc_provenance_incomplete"]
    return reading, instant, []


def resolve_trusted_capture_clock(
    *,
    time_source: TrustedUtcTimeSource | None,
    provider: CaptureClockEvidenceProvider | None,
    key_resolver: RtpStopTrustKeyResolver | None,
    collector_registry: RtpStopCollectorRegistry | None,
    capture_observation: Any,
    capture_scope: Mapping[str, Any],
    expected_collector_id: str | None,
    expected_sensor_id: str | None,
    trusted_site_id: str,
    raw_observation_start_timestamp: float,
    raw_observation_end_timestamp: float,
    max_host_uncertainty_seconds: float = MAX_HOST_UTC_UNCERTAINTY_SECONDS,
    trusted_utc_reading: TrustedUtcReading | None = None,
) -> dict[str, Any]:
    """Authenticate and normalize one Section/interface capture time window.

    expected_collector_id / expected_sensor_id are optional host-pinned identity
    constraints. When omitted, they are taken only from the signed calibration
    payload and still must match the registered collector identity. trusted_site_id
    must come from host-owned service/site configuration. Never pass these values
    from an upload form. A supplied TrustedUtcReading is accepted only from an
    internal trusted host runtime so the surrounding policy/continuity checks can
    share exactly one host-time sample.
    Raw timestamps remain unchanged in CaptureObservation and are normalized
    only in this bounded assessment result.
    """
    max_uncertainty = _finite_number(max_host_uncertainty_seconds)
    if max_uncertainty is None or max_uncertainty < 0:
        return {"status": "unavailable", "reason_codes": ["trusted_utc_uncertainty_limit_invalid"]}
    reading, now, time_errors = _read_trusted_utc(time_source, max_uncertainty, trusted_utc_reading)
    if time_errors:
        return {"status": "unavailable", "reason_codes": time_errors}
    assert reading is not None and now is not None
    if provider is None:
        return {"status": "unavailable", "reason_codes": ["capture_clock_provider_not_configured"]}
    if key_resolver is None:
        return {"status": "unavailable", "reason_codes": ["capture_clock_key_resolver_not_configured"]}
    if collector_registry is None:
        return {"status": "unavailable", "reason_codes": ["capture_clock_collector_registry_not_configured"]}

    expected_collector = _identifier(expected_collector_id)
    expected_sensor = _identifier(expected_sensor_id)
    site_id = _identifier(trusted_site_id)
    if site_id is None:
        return {"status": "unavailable", "reason_codes": ["capture_clock_trusted_site_identity_missing"]}

    basis, basis_errors = derive_capture_timestamp_basis(capture_observation, capture_scope)
    if basis is None:
        return {"status": "unavailable", "reason_codes": sorted(set(basis_errors))}

    raw_start = _finite_number(raw_observation_start_timestamp)
    raw_end = _finite_number(raw_observation_end_timestamp)
    if raw_start is None or raw_end is None or raw_end < raw_start:
        return {"status": "unavailable", "reason_codes": ["capture_clock_raw_observation_window_invalid"]}

    request = CaptureClockEvidenceRequest(
        input_sha256=basis.input_sha256,
        capture_id=basis.capture_id,
        section_index=basis.section_index,
        interface_id=basis.interface_id,
        collector_id=expected_collector,
        sensor_id=expected_sensor,
        site_id=site_id,
        observed_at_utc=now.isoformat().replace("+00:00", "Z"),
    )
    try:
        envelope = provider.get_signed_clock_evidence(request)
    except Exception:
        return {"status": "unavailable", "reason_codes": ["capture_clock_provider_failed"]}
    if not isinstance(envelope, Mapping):
        return {"status": "unavailable", "reason_codes": ["capture_clock_record_missing_or_ambiguous"]}
    envelope_dict = dict(envelope)
    if envelope_dict.get("record_type") != CLOCK_RECORD_TYPE:
        return {"status": "unavailable", "reason_codes": ["capture_clock_record_type_mismatch"]}
    issuer_id = _identifier(envelope_dict.get("issuer_id"))
    key_id = _identifier(envelope_dict.get("key_id"))
    if issuer_id is None or key_id is None:
        return {"status": "unavailable", "reason_codes": ["capture_clock_issuer_identity_missing"]}

    # The trusted time reading is an interval, not an exact mathematical point.
    # Require the same active key and a valid envelope at both conservative ends.
    uncertainty = float(reading.uncertainty_seconds)
    low_now = now.timestamp() - uncertainty
    high_now = now.timestamp() + uncertainty
    try:
        low_key = key_resolver.resolve_key(
            record_type=CLOCK_RECORD_TYPE, issuer_id=issuer_id,
            key_id=key_id, now_timestamp=low_now,
        )
        high_key = key_resolver.resolve_key(
            record_type=CLOCK_RECORD_TYPE, issuer_id=issuer_id,
            key_id=key_id, now_timestamp=high_now,
        )
    except Exception:
        return {"status": "unavailable", "reason_codes": ["capture_clock_key_resolution_failed"]}
    if (
        not isinstance(low_key, bytes) or len(low_key) < 32
        or not isinstance(high_key, bytes) or len(high_key) < 32
        or low_key != high_key
    ):
        return {"status": "unavailable", "reason_codes": ["capture_clock_signing_key_unavailable_or_time_ambiguous"]}

    # Verify the signature at the central host-time reading. The resolver
    # above separately proves that the same key is active at both uncertainty
    # bounds; record validity is checked explicitly below at both bounds.
    payload, provenance, errors = verify_signed_rtp_stop_record(
        envelope_dict, record_type=CLOCK_RECORD_TYPE,
        trusted_keys={(CLOCK_RECORD_TYPE, issuer_id, key_id): low_key},
        now_timestamp=now.timestamp(),
    )
    if errors or payload is None or provenance is None:
        return {
            "status": "unavailable",
            "reason_codes": sorted(set(errors)) or ["capture_clock_record_not_valid"],
        }

    # Clock-calibration validity is stricter than the generic trust-envelope
    # skew allowance: the complete host-time uncertainty interval must fall
    # inside the record's issued/expires interval.
    issued_at = _finite_number(envelope_dict.get("issued_at"))
    expires_at = _finite_number(envelope_dict.get("expires_at"))
    interval_errors = []
    if issued_at is None or expires_at is None:
        interval_errors.append("capture_clock_record_validity_invalid")
    else:
        if issued_at > low_now:
            interval_errors.append("capture_clock_record_issued_after_host_time_lower_bound")
        if high_now > expires_at:
            interval_errors.append("capture_clock_record_expired_within_host_time_uncertainty")
    if interval_errors:
        return {"status": "unavailable", "reason_codes": sorted(interval_errors)}

    if set(payload) != CLOCK_PAYLOAD_FIELDS:
        return {"status": "unavailable", "reason_codes": ["capture_clock_payload_shape_invalid"]}
    if (
        payload.get("input_sha256") != basis.input_sha256
        or not isinstance(payload.get("scope"), Mapping)
        or dict(payload["scope"]) != {
            "capture_id": basis.capture_id,
            "section_index": basis.section_index,
            "interface_id": basis.interface_id,
        }
    ):
        return {"status": "unavailable", "reason_codes": ["capture_clock_capture_scope_or_digest_mismatch"]}
    payload_collector = _identifier(payload.get("collector_id"))
    payload_sensor = _identifier(payload.get("sensor_id"))
    payload_site = _identifier(payload.get("site_id"))
    if (
        payload_collector is None
        or payload_sensor is None
        or payload_site != site_id
        or provenance.get("issuer_id") != payload_collector
        or (expected_collector is not None and payload_collector != expected_collector)
        or (expected_sensor is not None and payload_sensor != expected_sensor)
    ):
        return {"status": "unavailable", "reason_codes": ["capture_clock_registered_identity_mismatch"]}

    try:
        # Collector registration must cover the entire trusted-host UTC
        # uncertainty interval, not merely its upper bound. Otherwise a
        # registration that becomes active inside that interval could be
        # accepted despite the host clock not proving it was active yet.
        registry_errors_low = collector_registry.authorization_errors(
            issuer_id=provenance["issuer_id"],
            collector_id=payload_collector,
            sensor_id=payload_sensor,
            site_id=payload_site,
            now_timestamp=low_now,
        )
        registry_errors_high = collector_registry.authorization_errors(
            issuer_id=provenance["issuer_id"],
            collector_id=payload_collector,
            sensor_id=payload_sensor,
            site_id=payload_site,
            now_timestamp=high_now,
        )
    except Exception:
        return {"status": "unavailable", "reason_codes": ["capture_clock_collector_registry_lookup_failed"]}
    registry_errors = sorted(set(registry_errors_low + registry_errors_high))
    if registry_errors:
        return {"status": "unavailable", "reason_codes": registry_errors}

    clock_data = payload.get("clock_evidence")
    if not isinstance(clock_data, Mapping) or set(clock_data) - CLOCK_EVIDENCE_FIELDS:
        return {"status": "unavailable", "reason_codes": ["capture_clock_evidence_shape_invalid"]}
    values = dict(clock_data)
    refs = values.get("evidence_refs", ())
    if not isinstance(refs, (list, tuple)) or any(not isinstance(ref, str) or not ref.strip() for ref in refs):
        return {"status": "unavailable", "reason_codes": ["capture_clock_evidence_references_invalid"]}
    values["evidence_refs"] = tuple(refs)
    try:
        clock = ClockEvidence(**values)
    except (TypeError, ValueError):
        return {"status": "unavailable", "reason_codes": ["capture_clock_evidence_invalid"]}

    if clock.validity != "verified":
        return {"status": "unavailable", "reason_codes": ["capture_clock_calibration_not_verified"]}
    if clock.time_scale != "UTC" or clock.reference_time_scale != "UTC":
        return {"status": "unavailable", "reason_codes": ["capture_clock_utc_reference_required"]}
    if (
        clock.timestamp_resolution_seconds is None
        or not math.isclose(
            clock.timestamp_resolution_seconds,
            basis.resolution_seconds,
            rel_tol=1e-9,
            abs_tol=1e-15,
        )
    ):
        return {"status": "unavailable", "reason_codes": ["capture_clock_timestamp_resolution_mismatch"]}
    if clock.offset_seconds is None or clock.uncertainty_seconds is None:
        return {"status": "unavailable", "reason_codes": ["capture_clock_offset_or_uncertainty_missing"]}

    normalized_start = raw_start - clock.offset_seconds
    normalized_end = raw_end - clock.offset_seconds
    start_utc = _format_utc(normalized_start)
    end_utc = _format_utc(normalized_end)
    if start_utc is None or end_utc is None:
        return {"status": "unavailable", "reason_codes": ["capture_clock_normalized_timestamp_out_of_range"]}
    if not clock.is_usable(start_utc) or not clock.is_usable(end_utc):
        return {"status": "unavailable", "reason_codes": ["capture_clock_calibration_window_does_not_cover_observation"]}
    normalized_start_value = clock.to_reference_time(raw_start, start_utc)
    normalized_end_value = clock.to_reference_time(raw_end, end_utc)
    if normalized_start_value is None or normalized_end_value is None:
        return {"status": "unavailable", "reason_codes": ["capture_clock_normalization_failed"]}

    return {
        "status": "verified",
        "reason_codes": [],
        "assessment_time_utc": end_utc,
        "normalized_capture_window": {
            "start_utc": start_utc,
            "end_utc": end_utc,
            "uncertainty_seconds": clock.uncertainty_seconds,
        },
        "capture_scope": {
            "capture_id": basis.capture_id,
            "input_sha256": basis.input_sha256,
            "section_index": basis.section_index,
            "interface_id": basis.interface_id,
            "timestamp_basis_id": basis.basis_id,
        },
        "clock_evidence": clock.to_dict(),
        "host_time_provenance": {
            "source_id": reading.source_id,
            "evidence_ref": reading.evidence_ref,
            "uncertainty_seconds": uncertainty,
        },
        "trust_provenance": provenance,
        "_host_now_timestamp": now.timestamp(),
        "_trusted_utc_reading": reading,
    }
