from __future__ import annotations

"""Platform-neutral, allowlisted secret-source adapter for RTP-stop trust keys.

The adapter deliberately does not implement a cloud KMS, vault, filesystem
secret store, network client, or persistent cache. Trusted application
bootstrap supplies immutable key bindings and a host-owned secret source
adapter. Signed policy/collector envelopes can select only a registered
(record_type, issuer_id, key_id) tuple; they cannot provide a secret reference.
"""

from dataclasses import dataclass, field
import math
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Protocol


_SUPPORTED_RECORD_TYPES = frozenset({"media_policy", "capture_continuity", "capture_clock_calibration"})
_MIN_SECRET_BYTES = 32
_MAX_SECRET_BYTES = 4096


@dataclass(frozen=True)
class RtpStopTrustKeyBinding:
    """Trusted-bootstrap allowlist entry; secret reference is hidden from repr."""

    record_type: str
    issuer_id: str
    key_id: str
    secret_reference: str = field(repr=False)
    not_before_timestamp: float
    not_after_timestamp: float
    status: str = "active"


class RtpStopSecretSource(Protocol):
    """Host adapter to a protected Secret Manager / KMS / vault."""

    def read_secret(self, *, secret_reference: str) -> bytes | None:
        """Return secret bytes for one bootstrap-approved reference.

        Implementations must obtain the value from protected server-side
        storage. They must not read from requests, PCAP metadata, signed
        envelopes, the repository, or user-controlled configuration.
        """
        ...


class RtpStopSecretSourceUnavailable(RuntimeError):
    """Generic fail-closed signal; provider details are intentionally omitted."""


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


def _finite_number(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def _secret_reference(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if (
        not normalized
        or len(normalized) > 512
        or normalized != value
        or any(ord(char) < 32 for char in normalized)
    ):
        return None
    return normalized


class AllowlistedRtpStopTrustKeyResolver:
    """Resolve keys only through a trusted-bootstrap allowlist and host source.

    The resolver stores no secret bytes and does not cache them. Each request
    first matches the exact purpose/issuer/key ID binding, checks status and
    validity, then asks the injected host adapter for the referenced secret.
    Rotation/revocation uses a replacement resolver snapshot with a new key ID
    and the previous binding marked revoked.

    This class is a platform-neutral integration boundary, not a production
    KMS/Vault implementation. Production deployments must supply and test the
    actual protected secret-source adapter and its access-control policy.
    """

    __slots__ = ("_bindings", "_secret_source")

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("RTP-stop secret resolver snapshots are immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("RTP-stop secret resolver snapshots are immutable")

    def __init__(
        self,
        bindings: Iterable[RtpStopTrustKeyBinding],
        secret_source: RtpStopSecretSource,
    ) -> None:
        if secret_source is None or not callable(getattr(secret_source, "read_secret", None)):
            raise TypeError("a host-managed RTP-stop secret source is required")

        binding_index: dict[tuple[str, str, str], RtpStopTrustKeyBinding] = {}
        for binding in bindings:
            if not isinstance(binding, RtpStopTrustKeyBinding):
                raise TypeError("allowlist entries must be RtpStopTrustKeyBinding instances")
            if not isinstance(binding.record_type, str) or binding.record_type not in _SUPPORTED_RECORD_TYPES:
                raise ValueError("unsupported RTP-stop trust record type")
            issuer_id = _identifier(binding.issuer_id)
            key_id = _identifier(binding.key_id)
            reference = _secret_reference(binding.secret_reference)
            if (
                issuer_id is None
                or key_id is None
                or issuer_id != binding.issuer_id
                or key_id != binding.key_id
                or reference is None
            ):
                raise ValueError("RTP-stop trust binding identifiers/reference must be normalized")
            start = _finite_number(binding.not_before_timestamp)
            end = _finite_number(binding.not_after_timestamp)
            if start is None or end is None or end <= start:
                raise ValueError("RTP-stop trust binding validity window must be finite and increasing")
            if binding.status not in {"active", "revoked"}:
                raise ValueError("RTP-stop trust binding status must be active or revoked")

            identity = (binding.record_type, binding.issuer_id, binding.key_id)
            if identity in binding_index:
                raise ValueError("duplicate RTP-stop trust binding identity")
            binding_index[identity] = binding

        object.__setattr__(self, "_bindings", MappingProxyType(binding_index))
        object.__setattr__(self, "_secret_source", secret_source)

    def resolve_key(
        self,
        *,
        record_type: str,
        issuer_id: str,
        key_id: str,
        now_timestamp: float,
    ) -> bytes | None:
        """Return key bytes only for one active, in-window allowlisted tuple."""
        if not isinstance(record_type, str) or record_type not in _SUPPORTED_RECORD_TYPES:
            return None
        issuer = _identifier(issuer_id)
        key = _identifier(key_id)
        now = _finite_number(now_timestamp)
        if issuer is None or key is None or now is None:
            return None

        binding = self._bindings.get((record_type, issuer, key))
        if binding is None or binding.status != "active":
            return None
        start = _finite_number(binding.not_before_timestamp)
        end = _finite_number(binding.not_after_timestamp)
        if start is None or end is None or not (start <= now <= end):
            return None

        try:
            secret = self._secret_source.read_secret(secret_reference=binding.secret_reference)
        except Exception:
            raise RtpStopSecretSourceUnavailable(
                "RTP-stop trusted secret source is unavailable"
            ) from None

        if not isinstance(secret, bytes) or not (_MIN_SECRET_BYTES <= len(secret) <= _MAX_SECRET_BYTES):
            return None
        return secret

    def __repr__(self) -> str:
        return (
            "AllowlistedRtpStopTrustKeyResolver("
            f"binding_count={len(self._bindings)}, secret_source=INJECTED, secrets=REDACTED)"
        )
