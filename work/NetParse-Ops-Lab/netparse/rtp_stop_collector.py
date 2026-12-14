from __future__ import annotations

"""Trusted-bootstrap registry for RTP-stop collector/sensor identities.

This registry answers one narrow question: is the authenticated collector and
sensor identity authorized for the policy site at the current trusted time?
It does not prove packet visibility, capture continuity, physical cabling, or
the truth of counters. Those remain signed-attestation and capture-evidence
responsibilities.
"""

from dataclasses import dataclass
import math
from types import MappingProxyType
from typing import Any, Iterable


def _identifier(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if (
        not normalized
        or len(normalized) > 200
        or normalized != value
        or any(ord(char) < 32 for char in normalized)
    ):
        return None
    return normalized


def _finite_timestamp(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        timestamp = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return timestamp if math.isfinite(timestamp) else None


@dataclass(frozen=True)
class RtpStopCollectorBinding:
    """One host-approved collector/sensor/site identity and validity window."""

    issuer_id: str
    collector_id: str
    sensor_id: str
    site_id: str
    not_before_timestamp: float
    not_after_timestamp: float
    status: str = "active"


class RtpStopCollectorRegistry:
    """Immutable, fail-closed collector registry supplied by trusted bootstrap.

    No capture metadata, signed envelope, request field, or repository file can
    add or modify registrations. A new registry snapshot is required for
    registration, rotation, or revocation.
    """

    __slots__ = ("_bindings",)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("RTP-stop collector registry snapshots are immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("RTP-stop collector registry snapshots are immutable")

    def __init__(self, bindings: Iterable[RtpStopCollectorBinding]) -> None:
        index: dict[tuple[str, str, str, str], RtpStopCollectorBinding] = {}
        for binding in bindings:
            if not isinstance(binding, RtpStopCollectorBinding):
                raise TypeError("collector registry entries must be RtpStopCollectorBinding instances")
            issuer = _identifier(binding.issuer_id)
            collector = _identifier(binding.collector_id)
            sensor = _identifier(binding.sensor_id)
            site = _identifier(binding.site_id)
            if None in (issuer, collector, sensor, site):
                raise ValueError("collector registry identity fields must be normalized identifiers")
            if issuer != collector:
                raise ValueError("collector issuer_id must exactly match collector_id")
            start = _finite_timestamp(binding.not_before_timestamp)
            end = _finite_timestamp(binding.not_after_timestamp)
            if start is None or end is None or end <= start:
                raise ValueError("collector registration validity window must be finite and increasing")
            if binding.status not in {"active", "revoked"}:
                raise ValueError("collector registration status must be active or revoked")

            identity = (issuer, collector, sensor, site)
            if identity in index:
                raise ValueError("duplicate collector/sensor/site registration")
            index[identity] = binding

        object.__setattr__(self, "_bindings", MappingProxyType(index))

    def authorization_errors(
        self,
        *,
        issuer_id: str,
        collector_id: str,
        sensor_id: str,
        site_id: str,
        now_timestamp: float,
    ) -> list[str]:
        """Return stable reason codes; empty means the identity is registered.

        The caller must invoke this only after authenticating the signed
        continuity envelope. The registry lookup itself never trusts the
        envelope or returns registration internals.
        """
        issuer = _identifier(issuer_id)
        collector = _identifier(collector_id)
        sensor = _identifier(sensor_id)
        site = _identifier(site_id)
        now = _finite_timestamp(now_timestamp)
        if None in (issuer, collector, sensor):
            return ["capture_continuity_collector_identity_missing"]
        if site is None:
            return ["capture_continuity_collector_site_identity_missing"]
        if now is None:
            return ["capture_continuity_collector_registry_time_invalid"]
        if issuer != collector:
            return ["capture_continuity_issuer_mismatch"]

        binding = self._bindings.get((issuer, collector, sensor, site))
        if binding is None:
            same_sensor_other_site = any(
                registered_issuer == issuer
                and registered_collector == collector
                and registered_sensor == sensor
                for registered_issuer, registered_collector, registered_sensor, _ in self._bindings
            )
            if same_sensor_other_site:
                return ["capture_continuity_collector_site_mismatch"]
            same_collector = any(
                registered_issuer == issuer and registered_collector == collector
                for registered_issuer, registered_collector, _, _ in self._bindings
            )
            if same_collector:
                return ["capture_continuity_collector_sensor_mismatch"]
            return ["capture_continuity_collector_unregistered"]

        if binding.status == "revoked":
            return ["capture_continuity_collector_revoked"]
        start = _finite_timestamp(binding.not_before_timestamp)
        end = _finite_timestamp(binding.not_after_timestamp)
        if start is None or end is None or end <= start:
            return ["capture_continuity_collector_registration_invalid"]
        if now < start:
            return ["capture_continuity_collector_registration_not_yet_valid"]
        if now > end:
            return ["capture_continuity_collector_registration_expired"]
        return []

    def __repr__(self) -> str:
        return f"RtpStopCollectorRegistry(registration_count={len(self._bindings)}, details=REDACTED)"
