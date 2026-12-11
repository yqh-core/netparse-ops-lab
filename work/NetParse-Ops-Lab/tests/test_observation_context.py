from __future__ import annotations

import pytest

from netparse.observation_context import CaptureContext, ClockEvidence, CorrelationEdge


def test_capture_context_keeps_unknown_sensor_and_clock_explicit():
    context = CaptureContext(capture_id="capture-a")
    result = context.to_dict()

    assert result["capture_id"] == "capture-a"
    assert result["sensor_role"] == "unknown"
    assert result["role_source"] == "unknown"
    assert result["clock"]["validity"] == "unknown"
    assert result["clock"]["offset_seconds"] is None


def test_capture_context_preserves_explicit_observation_and_interface_scopes():
    context = CaptureContext(
        capture_id="capture-a",
        observation_id="obs-a",
        sensor_id="sensor-a",
        sensor_role="caller-side",
        capture_point="access-switch-mirror",
        role_source="user_input",
        interface_scopes=("section:0/interface:0", "section:0/interface:1"),
    )
    result = context.to_dict()

    assert result["sensor_role"] == "caller-side"
    assert result["role_source"] == "user_input"
    assert result["interface_scopes"] == [
        "section:0/interface:0", "section:0/interface:1"
    ]


def test_clock_offset_convention_and_normalization_require_complete_evidence():
    clock = ClockEvidence(
        clock_id="sensor-clock",
        source="ptp",
        reference_clock_id="reference-clock",
        time_scale="UTC",
        reference_time_scale="UTC",
        offset_seconds=2.0,
        uncertainty_seconds=0.001,
        sync_method="ptp-monitor-snapshot",
        evidence_refs=("evidence:clock-status-1",),
        valid_from="2026-12-12T10:00:00Z",
        valid_until="2026-12-12T11:00:00Z",
        validity="verified",
    )

    assert clock.is_usable("2026-12-12T10:30:00Z")
    assert clock.to_reference_time(100.0, "2026-12-12T10:30:00Z") == 98.0
    assert clock.to_reference_time(100.0, "2026-12-12T11:00:01Z") is None
    assert clock.to_dict()["offset_convention"] == "sensor_clock_minus_reference_clock"


def test_clock_without_offset_or_uncertainty_never_normalizes_time():
    clock = ClockEvidence(clock_id="sensor-clock", validity="estimated")

    assert not clock.is_usable("2026-12-12T10:30:00Z")
    assert clock.to_reference_time(100.0, "2026-12-12T10:30:00Z") is None


def test_expired_clock_evidence_is_not_usable_even_with_offset():
    clock = ClockEvidence(
        clock_id="sensor-clock",
        reference_clock_id="reference-clock",
        offset_seconds=1.0,
        uncertainty_seconds=0.01,
        sync_method="manual-calibration",
        evidence_refs=("evidence:calibration",),
        validity="expired",
    )

    assert not clock.is_usable("2026-12-12T10:30:00Z")


def test_same_call_id_or_tuple_is_not_enough_to_confirm_correlation():
    edge = CorrelationEdge(
        left_evidence_ref="capture-a:frame:10",
        right_evidence_ref="capture-b:frame:20",
        method="call-id-match",
        limitations=("clock relationship unknown", "dialog tags not corroborated"),
    )

    assert edge.status == "candidate"
    assert edge.to_dict()["status"] == "candidate"


def test_confirmed_correlation_requires_evidence_scope_and_clock_bound():
    with pytest.raises(ValueError, match="confirmed correlation requires"):
        CorrelationEdge(
            left_evidence_ref="capture-a:frame:10",
            right_evidence_ref="capture-b:frame:20",
            method="sip-transaction",
            status="confirmed",
        )

    edge = CorrelationEdge(
        left_evidence_ref="capture-a:frame:10",
        right_evidence_ref="capture-b:frame:20",
        method="sip-transaction",
        status="confirmed",
        scope_proof="matching transaction identifiers and declared observation roles",
        clock_basis="verified-reference-clock",
        uncertainty_seconds=0.002,
        confidence="high",
    )
    assert edge.to_dict()["status"] == "confirmed"


@pytest.mark.parametrize("kwargs", [
    {"uncertainty_seconds": -0.1},
    {"timestamp_resolution_seconds": 0},
])
def test_clock_rejects_invalid_precision_values(kwargs):
    with pytest.raises(ValueError):
        ClockEvidence(**kwargs)


def test_clock_rejects_naive_validity_timestamp():
    with pytest.raises(ValueError, match="timezone"):
        ClockEvidence(valid_from="2026-12-12T10:00:00")


def test_clock_rejects_reversed_validity_window():
    with pytest.raises(ValueError, match="starts after"):
        ClockEvidence(
            valid_from="2026-12-12T11:00:00Z",
            valid_until="2026-12-12T10:00:00Z",
        )


def test_capture_context_rejects_empty_capture_id():
    with pytest.raises(ValueError, match="capture_id"):
        CaptureContext(capture_id=" ")


@pytest.mark.parametrize("kwargs", [
    {"offset_seconds": float("nan"), "reference_clock_id": "reference"},
    {"offset_seconds": float("inf"), "reference_clock_id": "reference"},
    {"uncertainty_seconds": float("nan")},
    {"uncertainty_seconds": float("inf")},
    {"timestamp_resolution_seconds": float("nan")},
])
def test_clock_rejects_non_finite_numeric_evidence(kwargs):
    with pytest.raises(ValueError):
        ClockEvidence(**kwargs)


def test_clock_does_not_normalize_non_finite_packet_timestamp():
    clock = ClockEvidence(
        clock_id="sensor-clock",
        reference_clock_id="reference-clock",
        time_scale="UTC",
        reference_time_scale="UTC",
        offset_seconds=1.0,
        uncertainty_seconds=0.01,
        sync_method="ptp-monitor",
        valid_from="2026-12-12T09:00:00Z",
        valid_until="2026-12-12T11:00:00Z",
        evidence_refs=("evidence:ptp",),
        validity="verified",
    )
    assert clock.to_reference_time(float("nan"), "2026-12-12T10:00:00Z") is None


def test_correlation_rejects_non_finite_uncertainty():
    with pytest.raises(ValueError, match="finite"):
        CorrelationEdge(
            left_evidence_ref="capture-a:frame:1",
            right_evidence_ref="capture-b:frame:2",
            method="sip-transaction",
            uncertainty_seconds=float("inf"),
        )

def test_clock_evidence_requires_a_bounded_validity_window_for_normalization():
    clock = ClockEvidence(
        clock_id="sensor-clock",
        source="ptp",
        reference_clock_id="reference-clock",
        time_scale="UTC",
        reference_time_scale="UTC",
        offset_seconds=1.0,
        uncertainty_seconds=0.001,
        sync_method="ptp-monitor",
        evidence_refs=("evidence:ptp-status",),
        validity="verified",
    )
    assert not clock.is_usable("2026-12-12T10:00:00Z")
    assert clock.to_reference_time(100.0, "2026-12-12T10:00:00Z") is None


@pytest.mark.parametrize(("time_scale", "reference_time_scale"), [
    ("UNKNOWN", "UNKNOWN"),
    ("LOCAL", "LOCAL"),
    ("PTP", "UTC"),
    ("TAI", "UTC"),
])
def test_clock_evidence_rejects_unsupported_or_mismatched_time_scales(time_scale, reference_time_scale):
    clock = ClockEvidence(
        clock_id="sensor-clock",
        source="ptp",
        reference_clock_id="reference-clock",
        time_scale=time_scale,
        reference_time_scale=reference_time_scale,
        offset_seconds=1.0,
        uncertainty_seconds=0.001,
        sync_method="ptp-monitor",
        evidence_refs=("evidence:ptp-status",),
        valid_from="2026-12-12T09:00:00Z",
        valid_until="2026-12-12T11:00:00Z",
        validity="verified",
    )
    assert not clock.is_usable("2026-12-12T10:00:00Z")
    assert clock.to_reference_time(100.0, "2026-12-12T10:00:00Z") is None


def test_clock_evidence_refuses_invalid_timestamp_input():
    clock = ClockEvidence(
        clock_id="sensor-clock",
        source="ntp",
        reference_clock_id="reference-clock",
        time_scale="UTC",
        reference_time_scale="UTC",
        offset_seconds=1.0,
        uncertainty_seconds=0.001,
        sync_method="ntp-monitor",
        evidence_refs=("evidence:ntp-status",),
        valid_from="2026-12-12T09:00:00Z",
        valid_until="2026-12-12T11:00:00Z",
        validity="verified",
    )
    assert clock.to_reference_time("not-a-timestamp", "2026-12-12T10:00:00Z") is None

