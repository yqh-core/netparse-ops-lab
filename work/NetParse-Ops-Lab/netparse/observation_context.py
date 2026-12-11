from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from math import isfinite
from typing import Any


CLOCK_VALIDITIES = {"verified", "estimated", "expired", "unknown"}
TIME_SCALES = {"UTC", "PTP", "TAI", "LOCAL", "UNKNOWN"}
NORMALIZABLE_TIME_SCALES = {"UTC", "PTP", "TAI"}
CORRELATION_STATUSES = {"candidate", "confirmed", "rejected"}


def _parse_time(value: str | None) -> datetime | None:
    if value is None:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("clock validity timestamps must include a timezone")
    return parsed


@dataclass(frozen=True, slots=True)
class ClockEvidence:
    """Evidence describing a sensor clock; never implies synchronization by itself.

    offset_seconds is sensor_clock - reference_clock. To express a sensor
    timestamp in the reference clock domain, subtract this offset. A clock
    estimate is usable only when its provenance, uncertainty and validity
    window are explicit.
    """

    clock_id: str | None = None
    source: str = "unknown"
    reference_clock_id: str | None = None
    timezone: str | None = None
    time_scale: str = "UNKNOWN"
    reference_time_scale: str = "UNKNOWN"
    timestamp_resolution_seconds: float | None = None
    offset_seconds: float | None = None
    uncertainty_seconds: float | None = None
    sync_method: str | None = None
    evidence_refs: tuple[str, ...] = ()
    valid_from: str | None = None
    valid_until: str | None = None
    validity: str = "unknown"

    def __post_init__(self) -> None:
        if self.validity not in CLOCK_VALIDITIES:
            raise ValueError(f"unsupported clock validity: {self.validity}")
        if self.time_scale not in TIME_SCALES or self.reference_time_scale not in TIME_SCALES:
            raise ValueError("unsupported clock time scale")
        if self.timestamp_resolution_seconds is not None:
            if not isfinite(self.timestamp_resolution_seconds) or self.timestamp_resolution_seconds <= 0:
                raise ValueError("timestamp resolution must be finite and positive")
        if self.offset_seconds is not None and not isfinite(self.offset_seconds):
            raise ValueError("clock offset must be finite")
        if self.uncertainty_seconds is not None:
            if not isfinite(self.uncertainty_seconds) or self.uncertainty_seconds < 0:
                raise ValueError("clock uncertainty must be finite and non-negative")
        start, end = _parse_time(self.valid_from), _parse_time(self.valid_until)
        if start is not None and end is not None and start > end:
            raise ValueError("clock validity window starts after it ends")
        if self.offset_seconds is not None and not self.reference_clock_id:
            raise ValueError("clock offset requires a reference clock ID")

    def is_usable(self, at: str) -> bool:
        """Whether this evidence can support normalization at the supplied instant."""
        instant = _parse_time(at)
        if instant is None:
            return False
        if self.validity not in {"verified", "estimated"}:
            return False
        if not self.clock_id or not self.reference_clock_id:
            return False
        # Do not silently convert between UTC, PTP, TAI or local civil time.
        # A separate, evidenced scale-conversion model is required for that.
        if self.time_scale not in NORMALIZABLE_TIME_SCALES:
            return False
        if self.reference_time_scale != self.time_scale:
            return False
        if self.offset_seconds is None or self.uncertainty_seconds is None:
            return False
        if self.source == "unknown" or not self.evidence_refs or not self.sync_method:
            return False
        # A clock correction is never extrapolated indefinitely; both ends of
        # the calibration validity window must be explicitly supplied.
        if not self.valid_from or not self.valid_until:
            return False
        start, end = _parse_time(self.valid_from), _parse_time(self.valid_until)
        if start is not None and instant < start:
            return False
        if end is not None and instant > end:
            return False
        return True

    def to_reference_time(self, sensor_timestamp: float, at: str) -> float | None:
        """Return a normalized value only when the clock evidence is usable."""
        if not self.is_usable(at):
            return None
        try:
            timestamp = float(sensor_timestamp)
        except (TypeError, ValueError, OverflowError):
            return None
        if not isfinite(timestamp):
            return None
        assert self.offset_seconds is not None
        return timestamp - self.offset_seconds

    def to_dict(self) -> dict[str, Any]:
        return {
            "clock_id": self.clock_id,
            "source": self.source,
            "reference_clock_id": self.reference_clock_id,
            "timezone": self.timezone,
            "time_scale": self.time_scale,
            "reference_time_scale": self.reference_time_scale,
            "timestamp_resolution_seconds": self.timestamp_resolution_seconds,
            "offset_seconds": self.offset_seconds,
            "offset_convention": "sensor_clock_minus_reference_clock",
            "uncertainty_seconds": self.uncertainty_seconds,
            "sync_method": self.sync_method,
            "evidence_refs": list(self.evidence_refs),
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "validity": self.validity,
        }


@dataclass(frozen=True, slots=True)
class CaptureContext:
    """Optional identity and role metadata for one imported capture observation."""

    capture_id: str
    observation_id: str | None = None
    sensor_id: str | None = None
    sensor_role: str = "unknown"
    capture_point: str | None = None
    role_source: str = "unknown"
    interface_scopes: tuple[str, ...] = ()
    clock: ClockEvidence = field(default_factory=ClockEvidence)

    def __post_init__(self) -> None:
        if not self.capture_id.strip():
            raise ValueError("capture_id must not be empty")
        if self.role_source not in {"user_input", "file_metadata", "imported_manifest", "unknown"}:
            raise ValueError(f"unsupported role source: {self.role_source}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "capture_id": self.capture_id,
            "observation_id": self.observation_id,
            "sensor_id": self.sensor_id,
            "sensor_role": self.sensor_role or "unknown",
            "capture_point": self.capture_point,
            "role_source": self.role_source,
            "interface_scopes": list(self.interface_scopes),
            "clock": self.clock.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class CorrelationEdge:
    """Auditable relationship between two evidence items; candidate by default."""

    left_evidence_ref: str
    right_evidence_ref: str
    method: str
    status: str = "candidate"
    scope_proof: str | None = None
    clock_basis: str | None = None
    uncertainty_seconds: float | None = None
    confidence: str = "low"
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.left_evidence_ref or not self.right_evidence_ref:
            raise ValueError("correlation edge requires both evidence references")
        if self.status not in CORRELATION_STATUSES:
            raise ValueError(f"unsupported correlation status: {self.status}")
        if self.uncertainty_seconds is not None:
            if not isfinite(self.uncertainty_seconds) or self.uncertainty_seconds < 0:
                raise ValueError("correlation uncertainty must be finite and non-negative")
        if self.status == "confirmed":
            if not self.method or not self.scope_proof or not self.clock_basis:
                raise ValueError("confirmed correlation requires method, scope proof and clock basis")
            if self.uncertainty_seconds is None:
                raise ValueError("confirmed correlation requires an uncertainty bound")

    def to_dict(self) -> dict[str, Any]:
        return {
            "left_evidence_ref": self.left_evidence_ref,
            "right_evidence_ref": self.right_evidence_ref,
            "method": self.method,
            "status": self.status,
            "scope_proof": self.scope_proof,
            "clock_basis": self.clock_basis,
            "uncertainty_seconds": self.uncertainty_seconds,
            "confidence": self.confidence,
            "limitations": list(self.limitations),
        }
