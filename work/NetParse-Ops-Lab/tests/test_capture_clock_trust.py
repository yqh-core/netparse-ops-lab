from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from netparse.capture_clock_trust import (
    CLOCK_RECORD_TYPE,
    CaptureClockEvidenceRequest,
    TrustedUtcReading,
    resolve_trusted_capture_clock,
)
from netparse.rtp_stop_collector import RtpStopCollectorBinding, RtpStopCollectorRegistry
from netparse.rtp_stop_secret_source import (
    AllowlistedRtpStopTrustKeyResolver,
    RtpStopTrustKeyBinding,
)
from netparse.rtp_stop_trust import ENVELOPE_SCHEMA_VERSION


NOW = 1_700_000_000.0
SECRET = b"capture-clock-signing-secret-32-bytes"
SCOPE = {"capture_id": "capture-a", "section_index": 0, "interface_id": 1}
OBSERVATION = {
    "input_sha256": "a" * 64,
    "interfaces": [{
        "section_index": 0,
        "interface_id": 1,
        "timestamp_resolution_seconds": 1e-6,
        "timestamp_resolution_source": "pcapng_if_tsresol",
        "timestamp_offset_seconds": 0.0,
    }],
}
SITE = "site-a"
COLLECTOR = "collector-a"
SENSOR = "sensor-a"


class FixedUtcSource:
    def __init__(self, reading=None):
        self.reading = reading or TrustedUtcReading(
            observed_at_utc="2023-11-14T22:13:20Z",
            source_id="host-ntp-monitor",
            uncertainty_seconds=0.05,
            evidence_ref="host-time-audit/100",
        )

    def read_trusted_utc(self):
        return self.reading


class FixedClockProvider:
    def __init__(self, envelope):
        self.envelope = envelope
        self.request = None

    def get_signed_clock_evidence(self, request):
        self.request = request
        return self.envelope


class FixedSecretSource:
    def read_secret(self, *, secret_reference):
        return SECRET if secret_reference == "secret://clock/key-1" else None


def _signed_envelope(payload, *, issued_at=NOW - 10, expires_at=NOW + 100):
    envelope = {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "record_type": CLOCK_RECORD_TYPE,
        "issuer_id": COLLECTOR,
        "key_id": "clock-key-1",
        "issued_at": issued_at,
        "expires_at": expires_at,
        "signature_algorithm": "hmac-sha256",
        "payload": payload,
    }
    raw = json.dumps(
        envelope, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")
    envelope["signature"] = hmac.new(SECRET, raw, hashlib.sha256).hexdigest()
    return envelope


def _payload(*, time_scale="UTC", input_sha256=None, scope=None, validity="verified"):
    return {
        "calibration_id": "calibration-a",
        "input_sha256": input_sha256 or OBSERVATION["input_sha256"],
        "scope": scope or SCOPE,
        "collector_id": COLLECTOR,
        "sensor_id": SENSOR,
        "site_id": SITE,
        "clock_evidence": {
            "clock_id": "sensor-clock-a",
            "source": "PTP-grandmaster-a",
            "reference_clock_id": "utc-reference-a",
            "time_scale": time_scale,
            "reference_time_scale": time_scale,
            "timestamp_resolution_seconds": 1e-6,
            "offset_seconds": 2.0,
            "uncertainty_seconds": 0.001,
            "sync_method": "PTP-monitor-signed-snapshot",
            "evidence_refs": ["ptp-audit/segment-20"],
            "valid_from": "2023-11-14T22:00:00Z",
            "valid_until": "2023-11-14T23:00:00Z",
            "validity": validity,
        },
    }


def _dependencies(
    envelope=None, *, registry_status="active", reading=None,
    registry_not_before=NOW - 100, registry_not_after=NOW + 100,
):
    provider = FixedClockProvider(envelope if envelope is not None else _signed_envelope(_payload()))
    key_resolver = AllowlistedRtpStopTrustKeyResolver(
        (
            RtpStopTrustKeyBinding(
                record_type=CLOCK_RECORD_TYPE,
                issuer_id=COLLECTOR,
                key_id="clock-key-1",
                secret_reference="secret://clock/key-1",
                not_before_timestamp=NOW - 100,
                not_after_timestamp=NOW + 100,
                status="active",
            ),
        ),
        secret_source=FixedSecretSource(),
    )
    registry = RtpStopCollectorRegistry((
        RtpStopCollectorBinding(
            issuer_id=COLLECTOR,
            collector_id=COLLECTOR,
            sensor_id=SENSOR,
            site_id=SITE,
            not_before_timestamp=registry_not_before,
            not_after_timestamp=registry_not_after,
            status=registry_status,
        ),
    ))
    return FixedUtcSource(reading), provider, key_resolver, registry


def _resolve(
    *, envelope=None, reading=None, registry_status="active",
    registry_not_before=NOW - 100, registry_not_after=NOW + 100, **kwargs,
):
    time_source, provider, key_resolver, registry = _dependencies(
        envelope,
        registry_status=registry_status,
        reading=reading,
        registry_not_before=registry_not_before,
        registry_not_after=registry_not_after,
    )
    options = {
        "time_source": time_source,
        "provider": provider,
        "key_resolver": key_resolver,
        "collector_registry": registry,
        "capture_observation": OBSERVATION,
        "capture_scope": SCOPE,
        "expected_collector_id": COLLECTOR,
        "expected_sensor_id": SENSOR,
        "trusted_site_id": SITE,
        "raw_observation_start_timestamp": NOW + 1,
        "raw_observation_end_timestamp": NOW + 2,
    }
    options.update(kwargs)
    return resolve_trusted_capture_clock(**options), provider


def test_clock_provider_can_resolve_registered_identity_from_signed_payload_only():
    time_source, provider, key_resolver, registry = _dependencies()
    result = resolve_trusted_capture_clock(
        time_source=time_source,
        provider=provider,
        key_resolver=key_resolver,
        collector_registry=registry,
        capture_observation=OBSERVATION,
        capture_scope=SCOPE,
        expected_collector_id=None,
        expected_sensor_id=None,
        trusted_site_id=SITE,
        raw_observation_start_timestamp=NOW + 1,
        raw_observation_end_timestamp=NOW + 2,
    )

    assert result["status"] == "verified"
    assert provider.request is not None
    assert provider.request.collector_id is None
    assert provider.request.sensor_id is None
    assert result["_host_now_timestamp"] == NOW
    assert result["_trusted_utc_reading"].source_id == "host-ntp-monitor"


def test_clock_resolver_uses_one_host_time_reading_for_shared_runtime_sample():
    class MustNotBeRead:
        def read_trusted_utc(self):
            raise AssertionError("a supplied host UTC reading must be reused")

    reading = TrustedUtcReading(
        observed_at_utc="2023-11-14T22:13:20Z",
        source_id="host-ntp-monitor",
        uncertainty_seconds=0.05,
        evidence_ref="host-time-audit/100",
    )
    _time_source, provider, key_resolver, registry = _dependencies()
    result = resolve_trusted_capture_clock(
        time_source=MustNotBeRead(),
        provider=provider,
        key_resolver=key_resolver,
        collector_registry=registry,
        capture_observation=OBSERVATION,
        capture_scope=SCOPE,
        expected_collector_id=None,
        expected_sensor_id=None,
        trusted_site_id=SITE,
        raw_observation_start_timestamp=NOW + 1,
        raw_observation_end_timestamp=NOW + 2,
        trusted_utc_reading=reading,
    )

    assert result["status"] == "verified"
    assert result["_trusted_utc_reading"] is reading
    assert result["_host_now_timestamp"] == NOW


def test_signed_clock_record_is_bound_to_digest_scope_and_registered_collector():
    result, provider = _resolve()

    assert result["status"] == "verified"
    assert result["reason_codes"] == []
    assert result["capture_scope"]["input_sha256"] == "a" * 64
    assert result["capture_scope"]["section_index"] == 0
    assert result["capture_scope"]["interface_id"] == 1
    assert result["assessment_time_utc"] == "2023-11-14T22:13:20Z"
    assert result["normalized_capture_window"]["start_utc"] == "2023-11-14T22:13:19Z"
    assert result["normalized_capture_window"]["end_utc"] == "2023-11-14T22:13:20Z"
    assert provider.request is not None
    assert isinstance(provider.request, CaptureClockEvidenceRequest)
    assert provider.request.input_sha256 == "a" * 64
    assert provider.request.site_id == SITE
    assert result["trust_provenance"]["record_reference"] == "calibration-a"


@pytest.mark.parametrize("tamper", ["digest", "scope", "sensor", "site", "offset"])
def test_signed_clock_record_rejects_scope_identity_or_payload_tampering(tamper):
    payload = _payload()
    if tamper == "digest":
        payload["input_sha256"] = "b" * 64
    elif tamper == "scope":
        payload["scope"] = {**SCOPE, "interface_id": 2}
    elif tamper == "sensor":
        payload["sensor_id"] = "sensor-other"
    elif tamper == "site":
        payload["site_id"] = "site-other"
    else:
        payload["clock_evidence"]["offset_seconds"] = 900.0

    envelope = _signed_envelope(payload)
    if tamper == "offset":
        # A post-signature modification must fail cryptographic authentication.
        envelope["payload"]["clock_evidence"]["offset_seconds"] = 900.0
    result, _ = _resolve(envelope=envelope)
    assert result["status"] == "unavailable"
    assert result["reason_codes"]


def test_clock_calibration_must_be_registered_and_not_revoked():
    result, _ = _resolve(registry_status="revoked")
    assert result["status"] == "unavailable"
    assert "capture_continuity_collector_revoked" in result["reason_codes"]


def test_collector_registration_must_cover_the_entire_host_time_uncertainty_interval():
    # Host time is NOW +/- 50 ms, while the collector becomes active 20 ms
    # before NOW. Checking only the upper bound would incorrectly accept it.
    result, _ = _resolve(registry_not_before=NOW - 0.02)
    assert result["status"] == "unavailable"
    assert result["reason_codes"] == [
        "capture_continuity_collector_registration_not_yet_valid"
    ]


@pytest.mark.parametrize(
    "reading,expected",
    [
        (
            TrustedUtcReading(
                observed_at_utc="2023-11-14T22:13:20",
                source_id="host",
                uncertainty_seconds=0.1,
                evidence_ref="audit/1",
            ),
            "trusted_utc_reading_not_utc_or_timezone_aware",
        ),
        (
            TrustedUtcReading(
                observed_at_utc="2023-11-14T22:13:20+01:00",
                source_id="host",
                uncertainty_seconds=0.1,
                evidence_ref="audit/1",
            ),
            "trusted_utc_reading_not_utc_or_timezone_aware",
        ),
        (
            TrustedUtcReading(
                observed_at_utc="2023-11-14T22:13:20Z",
                source_id="host",
                uncertainty_seconds=10.0,
                evidence_ref="audit/1",
            ),
            "trusted_utc_uncertainty_out_of_bounds",
        ),
    ],
)
def test_host_time_source_requires_aware_utc_and_bounded_uncertainty(reading, expected):
    result, _ = _resolve(reading=reading)
    assert result["status"] == "unavailable"
    assert result["reason_codes"] == [expected]


def test_missing_host_time_source_provider_key_or_registry_fails_closed():
    args = {
        "capture_observation": OBSERVATION,
        "capture_scope": SCOPE,
        "expected_collector_id": COLLECTOR,
        "expected_sensor_id": SENSOR,
        "trusted_site_id": SITE,
        "raw_observation_start_timestamp": NOW + 1,
        "raw_observation_end_timestamp": NOW + 2,
    }
    no_time = resolve_trusted_capture_clock(
        time_source=None, provider=None, key_resolver=None,
        collector_registry=None, **args,
    )
    assert no_time["reason_codes"] == ["trusted_utc_source_not_configured"]

    time_source, provider, key_resolver, registry = _dependencies()
    no_provider = resolve_trusted_capture_clock(
        time_source=time_source, provider=None, key_resolver=key_resolver,
        collector_registry=registry, **args,
    )
    assert no_provider["reason_codes"] == ["capture_clock_provider_not_configured"]

    no_key = resolve_trusted_capture_clock(
        time_source=time_source, provider=provider, key_resolver=None,
        collector_registry=registry, **args,
    )
    assert no_key["reason_codes"] == ["capture_clock_key_resolver_not_configured"]

    no_registry = resolve_trusted_capture_clock(
        time_source=time_source, provider=provider, key_resolver=key_resolver,
        collector_registry=None, **args,
    )
    assert no_registry["reason_codes"] == ["capture_clock_collector_registry_not_configured"]


def test_non_utc_reference_scale_is_not_implicitly_converted():
    result, _ = _resolve(envelope=_signed_envelope(_payload(time_scale="PTP")))
    assert result["status"] == "unavailable"
    assert result["reason_codes"] == ["capture_clock_utc_reference_required"]


def test_unverified_or_out_of_window_clock_evidence_is_not_used():
    unverified, _ = _resolve(envelope=_signed_envelope(_payload(validity="estimated")))
    assert unverified["status"] == "unavailable"
    assert unverified["reason_codes"] == ["capture_clock_calibration_not_verified"]

    payload = _payload()
    payload["clock_evidence"]["valid_until"] = "2023-11-14T22:13:19Z"
    expired_window, _ = _resolve(envelope=_signed_envelope(payload))
    assert expired_window["status"] == "unavailable"
    assert expired_window["reason_codes"] == [
        "capture_clock_calibration_window_does_not_cover_observation"
    ]


def test_signed_record_must_be_valid_for_entire_host_time_uncertainty_interval():
    envelope = _signed_envelope(
        _payload(),
        issued_at=NOW - 0.02,
        expires_at=NOW + 0.02,
    )
    reading = TrustedUtcReading(
        observed_at_utc="2023-11-14T22:13:20Z",
        source_id="host-ntp-monitor",
        uncertainty_seconds=0.05,
        evidence_ref="host-time-audit/100",
    )
    result, _ = _resolve(envelope=envelope, reading=reading)
    assert result["status"] == "unavailable"
    assert result["reason_codes"] == [
        "capture_clock_record_expired_within_host_time_uncertainty",
        "capture_clock_record_issued_after_host_time_lower_bound",
    ]


def test_raw_observation_window_must_be_finite_and_increasing():
    result, _ = _resolve(
        raw_observation_start_timestamp=NOW + 5,
        raw_observation_end_timestamp=NOW + 4,
    )
    assert result["status"] == "unavailable"
    assert result["reason_codes"] == ["capture_clock_raw_observation_window_invalid"]
