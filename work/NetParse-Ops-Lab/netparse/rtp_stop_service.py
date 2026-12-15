from __future__ import annotations

"""Application-side boundary for resolving authenticated RTP-stop trust inputs.

A provider is injected by trusted application bootstrap code. It is never
accepted from HTTP form fields, capture metadata, or user-controlled JSON.
This module only resolves signed records; it does not enable an assessment by
itself. The caller must still prove an exact, active Dialog/SDP relationship.
"""

from dataclasses import dataclass, field
import hashlib
import json
import math
from typing import Any, Iterable, Mapping, Protocol
from types import MappingProxyType

from .rtp_stop_trust import resolve_trusted_rtp_stop_inputs
from .rtp_stop_collector import RtpStopCollectorRegistry


@dataclass(frozen=True)
class CaptureTimestampBasis:
    capture_id: str
    input_sha256: str
    section_index: int
    interface_id: int
    resolution_seconds: float
    resolution_source: str
    offset_seconds: float
    basis_id: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "capture_id": self.capture_id,
            "input_sha256": self.input_sha256,
            "section_index": self.section_index,
            "interface_id": self.interface_id,
            "timestamp_resolution_seconds": self.resolution_seconds,
            "timestamp_resolution_source": self.resolution_source,
            "timestamp_offset_seconds": self.offset_seconds,
            "timestamp_basis_id": self.basis_id,
        }


@dataclass(frozen=True)
class RtpStopTrustRequest:
    policy_scope: Mapping[str, Any]
    capture_scope: Mapping[str, Any]
    timestamp_basis: CaptureTimestampBasis
    media_leg_identity: Mapping[str, Any]
    dialog_state: Mapping[str, Any]
    expected_rtp_direction: str
    expected_packet_direction: str
    assessment_time_utc: str
    last_rtp_timestamp: float
    observation_end_timestamp: float
    now_timestamp: float


@dataclass(frozen=True)
class SignedRtpStopTrustRecords:
    """Signed policy and collector records only; never carries verification keys."""

    media_policy_envelope: Mapping[str, Any]
    continuity_envelope: Mapping[str, Any]


@dataclass(frozen=True)
class RtpStopTrustKey:
    """One bootstrap-injected verification key; secret is excluded from repr."""

    record_type: str
    issuer_id: str
    key_id: str
    secret: bytes = field(repr=False)
    not_before_timestamp: float
    not_after_timestamp: float
    status: str = "active"


class RtpStopTrustKeyResolver(Protocol):
    """Independent trust-anchor boundary, separate from the record provider."""

    def resolve_key(
        self,
        *,
        record_type: str,
        issuer_id: str,
        key_id: str,
        now_timestamp: float,
    ) -> bytes | None:
        ...


class BootstrapRtpStopTrustKeyring:
    """Immutable in-memory keyring populated by trusted application bootstrap.

    The host must obtain secret bytes from its protected secret-management
    system and inject them here. This class is not a persistent vault and does
    not load secrets from repository files, PCAP metadata or user requests.
    Rotation uses a new key_id; revocation replaces the keyring snapshot with
    the old entry marked revoked. No secret is included in repr or output.
    """

    __slots__ = ("_keys",)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("RTP-stop trust keyring snapshots are immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("RTP-stop trust keyring snapshots are immutable")

    def __init__(self, keys: Iterable[RtpStopTrustKey]):
        key_index: dict[tuple[str, str, str], RtpStopTrustKey] = {}
        for key in keys:
            if not isinstance(key, RtpStopTrustKey):
                raise TypeError("keyring entries must be RtpStopTrustKey instances")
            if key.record_type not in {"media_policy", "capture_continuity", "capture_clock_calibration"}:
                raise ValueError("unsupported RTP-stop trust record type")
            issuer_id = _identifier(key.issuer_id)
            key_id = _identifier(key.key_id)
            if issuer_id is None or key_id is None or issuer_id != key.issuer_id or key_id != key.key_id:
                raise ValueError("key issuer_id and key_id must be normalized identifiers")
            if not isinstance(key.secret, bytes) or len(key.secret) < 32:
                raise ValueError("RTP-stop trust keys must contain at least 32 secret bytes")
            start = _number(key.not_before_timestamp)
            end = _number(key.not_after_timestamp)
            if start is None or end is None or end <= start:
                raise ValueError("key validity window must be finite and increasing")
            if key.status not in {"active", "revoked"}:
                raise ValueError("key status must be active or revoked")
            identity = (key.record_type, key.issuer_id, key.key_id)
            if identity in key_index:
                raise ValueError("duplicate RTP-stop trust key identity")
            key_index[identity] = key
        object.__setattr__(self, "_keys", MappingProxyType(key_index))

    def resolve_key(
        self,
        *,
        record_type: str,
        issuer_id: str,
        key_id: str,
        now_timestamp: float,
    ) -> bytes | None:
        if record_type not in {"media_policy", "capture_continuity", "capture_clock_calibration"}:
            return None
        if _identifier(issuer_id) is None or _identifier(key_id) is None:
            return None
        now = _number(now_timestamp)
        if now is None:
            return None
        key = self._keys.get((record_type, issuer_id, key_id))
        if key is None or key.status != "active":
            return None
        start = _number(key.not_before_timestamp)
        end = _number(key.not_after_timestamp)
        if start is None or end is None or not (start <= now <= end):
            return None
        return key.secret

    def __repr__(self) -> str:
        return f"BootstrapRtpStopTrustKeyring(key_count={len(self._keys)}, secrets=REDACTED)"


class RtpStopTrustProvider(Protocol):
    """Server-owned adapter to a policy registry and collector attestation store.

    Implementations must return exactly one effective signed policy and one
    signed continuity manifest. Missing, ambiguous, revoked or expired records
    must return None. Keys must come from protected server-side configuration,
    never from requests, PCAP files, or this repository.
    """

    def get_signed_records(
        self,
        request: RtpStopTrustRequest,
    ) -> SignedRtpStopTrustRecords | None:
        ...


@dataclass(frozen=True)
class RtpStopTrustRuntime:
    """Host-bootstrap-only trust adapters used by an explicit single-capture analysis.

    This object is never parsed from an HTTP request, PCAP metadata or batch
    capture context. Deployments keep it unset until real host UTC, calibration,
    policy/continuity, key and collector-registry adapters are configured.
    """

    provider: RtpStopTrustProvider
    time_source: Any
    clock_provider: Any
    key_resolver: RtpStopTrustKeyResolver
    collector_registry: RtpStopCollectorRegistry
    trusted_site_id: str
    policy_scope: Mapping[str, Any]
    max_host_uncertainty_seconds: float = 5.0

    def __post_init__(self) -> None:
        site_id = _identifier(self.trusted_site_id)
        if site_id is None:
            raise ValueError("trusted RTP-stop runtime site_id must be a normalized identifier")
        if not isinstance(self.policy_scope, Mapping):
            raise TypeError("trusted RTP-stop runtime policy_scope must be a mapping")
        scope = dict(self.policy_scope)
        if _identifier(scope.get("site_id")) != site_id:
            raise ValueError("trusted RTP-stop runtime policy_scope site_id must match trusted_site_id")
        if not _identifier(scope.get("service_id")) or not _identifier(scope.get("device_profile_id")):
            raise ValueError("trusted RTP-stop runtime policy scope is incomplete")
        uncertainty = _number(self.max_host_uncertainty_seconds)
        if uncertainty is None or uncertainty < 0:
            raise ValueError("trusted RTP-stop runtime host uncertainty limit is invalid")
        object.__setattr__(self, "trusted_site_id", site_id)
        object.__setattr__(self, "policy_scope", MappingProxyType(scope))
        object.__setattr__(self, "max_host_uncertainty_seconds", uncertainty)


def _identifier(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > 200 or any(ord(char) < 32 for char in value):
        return None
    return value


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return result if math.isfinite(result) else None


def derive_capture_timestamp_basis(
    capture_observation: Any,
    expected_capture_scope: Mapping[str, Any],
) -> tuple[CaptureTimestampBasis | None, list[str]]:
    """Derive a stable time-basis identity from one exact observed interface.

    This intentionally fails closed when the capture observer did not retain
    timestamp resolution/source/offset metadata. It never assumes UTC or a
    zero offset. The input digest binds the basis to the exact captured file.
    """
    errors: list[str] = []
    if not isinstance(capture_observation, Mapping):
        return None, ["capture_timestamp_observation_unavailable"]
    if not isinstance(expected_capture_scope, Mapping):
        return None, ["capture_timestamp_scope_unavailable"]

    capture_id = _identifier(expected_capture_scope.get("capture_id"))
    section_index = expected_capture_scope.get("section_index")
    interface_id = expected_capture_scope.get("interface_id")
    if capture_id is None:
        errors.append("capture_timestamp_capture_id_missing")
    if isinstance(section_index, bool) or not isinstance(section_index, int) or section_index < 0:
        errors.append("capture_timestamp_section_index_invalid")
    if isinstance(interface_id, bool) or not isinstance(interface_id, int) or interface_id < 0:
        errors.append("capture_timestamp_interface_id_invalid")

    input_sha256 = _identifier(capture_observation.get("input_sha256"))
    if input_sha256 is None or len(input_sha256) != 64:
        errors.append("capture_timestamp_input_digest_missing")
    else:
        try:
            bytes.fromhex(input_sha256)
        except ValueError:
            errors.append("capture_timestamp_input_digest_invalid")

    interfaces = capture_observation.get("interfaces")
    if not isinstance(interfaces, list):
        errors.append("capture_timestamp_interface_metadata_unavailable")
        interfaces = []
    matching = [
        item for item in interfaces
        if isinstance(item, Mapping)
        and item.get("section_index") == section_index
        and item.get("interface_id") == interface_id
    ]
    if len(matching) != 1:
        errors.append(
            "capture_timestamp_interface_scope_ambiguous"
            if len(matching) > 1
            else "capture_timestamp_interface_scope_not_found"
        )
        row: Mapping[str, Any] = {}
    else:
        row = matching[0]

    resolution = _number(row.get("timestamp_resolution_seconds"))
    if resolution is None or resolution <= 0:
        errors.append("capture_timestamp_resolution_unavailable")
    source = _identifier(row.get("timestamp_resolution_source"))
    if source is None:
        errors.append("capture_timestamp_resolution_source_unavailable")
    offset = _number(row.get("timestamp_offset_seconds"))
    if offset is None:
        errors.append("capture_timestamp_offset_unavailable")

    if errors:
        return None, sorted(set(errors))

    basis_payload = {
        "schema_version": "capture-timestamp-basis-1",
        "capture_id": capture_id,
        "input_sha256": input_sha256.lower(),
        "section_index": section_index,
        "interface_id": interface_id,
        "timestamp_resolution_seconds": resolution,
        "timestamp_resolution_source": source,
        "timestamp_offset_seconds": offset,
    }
    canonical = json.dumps(
        basis_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    basis_id = "sha256:" + hashlib.sha256(canonical).hexdigest()
    return CaptureTimestampBasis(
        capture_id=capture_id,
        input_sha256=input_sha256.lower(),
        section_index=section_index,
        interface_id=interface_id,
        resolution_seconds=resolution,
        resolution_source=source,
        offset_seconds=offset,
        basis_id=basis_id,
    ), []


def resolve_rtp_stop_trust_inputs(
    *,
    provider: RtpStopTrustProvider | None,
    capture_observation: Any,
    policy_scope: Mapping[str, Any],
    capture_scope: Mapping[str, Any],
    media_leg_identity: Mapping[str, Any],
    dialog_state: Mapping[str, Any],
    expected_rtp_direction: str,
    expected_packet_direction: str,
    assessment_time_utc: str | None,
    last_rtp_timestamp: float | None,
    observation_end_timestamp: float | None,
    now_timestamp: float,
    key_resolver: RtpStopTrustKeyResolver | None = None,
    collector_registry: RtpStopCollectorRegistry | None = None,
) -> dict[str, Any]:
    """Resolve signed trust inputs through an application-injected provider.

    A missing provider, incomplete CaptureObservation, ambiguous time basis,
    or missing/ambiguous record returns no normalized trust inputs. This
    function never creates an RTP-stop candidate.
    """
    if provider is None:
        return {
            "expected_media_policy": None,
            "continuity_evidence": None,
            "trust_status": "incomplete",
            "reason_codes": ["trusted_rtp_stop_provider_not_configured"],
            "timestamp_basis": None,
        }

    basis, basis_errors = derive_capture_timestamp_basis(
        capture_observation,
        capture_scope,
    )
    if basis is None:
        return {
            "expected_media_policy": None,
            "continuity_evidence": None,
            "trust_status": "incomplete",
            "reason_codes": basis_errors,
            "timestamp_basis": None,
        }

    if not isinstance(media_leg_identity, Mapping) or not isinstance(dialog_state, Mapping):
        return {
            "expected_media_policy": None,
            "continuity_evidence": None,
            "trust_status": "incomplete",
            "reason_codes": ["rtp_stop_exact_dialog_context_unavailable"],
            "timestamp_basis": basis.as_dict(),
        }

    # The trust provider is called only after the application has an exact,
    # previously-derived Dialog and a complete media identity. It must perform
    # unique registry resolution; the verifier below authenticates its records.
    dialog_tags = dialog_state.get("dialog_tags")
    if (
        dialog_state.get("association_status") != "DERIVED"
        or not isinstance(dialog_tags, (list, tuple))
        or len(dialog_tags) != 2
        or not all(_identifier(tag) for tag in dialog_tags)
        or not _identifier(media_leg_identity.get("call_id"))
        or not _identifier(media_leg_identity.get("negotiation_id"))
        or isinstance(media_leg_identity.get("media_index"), bool)
        or not isinstance(media_leg_identity.get("media_index"), int)
        or media_leg_identity.get("media_index") < 0
        or media_leg_identity.get("offer_frame") is None
        or media_leg_identity.get("answer_frame") is None
    ):
        return {
            "expected_media_policy": None,
            "continuity_evidence": None,
            "trust_status": "incomplete",
            "reason_codes": ["rtp_stop_exact_dialog_context_not_derived"],
            "timestamp_basis": basis.as_dict(),
        }

    if collector_registry is None:
        return {
            "expected_media_policy": None,
            "continuity_evidence": None,
            "trust_status": "incomplete",
            "reason_codes": ["trusted_rtp_stop_collector_registry_not_configured"],
            "timestamp_basis": basis.as_dict(),
        }

    request = RtpStopTrustRequest(
        policy_scope=dict(policy_scope),
        capture_scope=dict(capture_scope),
        timestamp_basis=basis,
        media_leg_identity=dict(media_leg_identity),
        dialog_state=dict(dialog_state),
        expected_rtp_direction=expected_rtp_direction,
        expected_packet_direction=expected_packet_direction,
        assessment_time_utc=assessment_time_utc or "",
        last_rtp_timestamp=last_rtp_timestamp if last_rtp_timestamp is not None else float("nan"),
        observation_end_timestamp=(
            observation_end_timestamp if observation_end_timestamp is not None else float("nan")
        ),
        now_timestamp=now_timestamp,
    )
    try:
        records = provider.get_signed_records(request)
    except Exception:
        return {
            "expected_media_policy": None,
            "continuity_evidence": None,
            "trust_status": "incomplete",
            "reason_codes": ["trusted_rtp_stop_record_provider_failed"],
            "timestamp_basis": basis.as_dict(),
        }
    if not isinstance(records, SignedRtpStopTrustRecords):
        return {
            "expected_media_policy": None,
            "continuity_evidence": None,
            "trust_status": "incomplete",
            "reason_codes": ["trusted_rtp_stop_records_missing_or_ambiguous"],
            "timestamp_basis": basis.as_dict(),
        }

    if (
        not isinstance(records.media_policy_envelope, dict)
        or not isinstance(records.continuity_envelope, dict)
    ):
        return {
            "expected_media_policy": None,
            "continuity_evidence": None,
            "trust_status": "incomplete",
            "reason_codes": ["trusted_rtp_stop_record_envelope_invalid"],
            "timestamp_basis": basis.as_dict(),
        }

    if key_resolver is None:
        return {
            "expected_media_policy": None,
            "continuity_evidence": None,
            "trust_status": "incomplete",
            "reason_codes": ["trusted_rtp_stop_key_resolver_not_configured"],
            "timestamp_basis": basis.as_dict(),
        }

    # Resolve each verification key independently from the system that stores
    # signed records. The untrusted record source cannot supply or authorize
    # the key used to authenticate its own envelope.
    trusted_keys: dict[tuple[str, str, str], bytes] = {}
    for record_type, envelope in (
        ("media_policy", records.media_policy_envelope),
        ("capture_continuity", records.continuity_envelope),
    ):
        if not isinstance(envelope, Mapping) or envelope.get("record_type") != record_type:
            continue
        issuer_id = _identifier(envelope.get("issuer_id"))
        key_id = _identifier(envelope.get("key_id"))
        if issuer_id is None or key_id is None:
            continue
        try:
            secret = key_resolver.resolve_key(
                record_type=record_type,
                issuer_id=issuer_id,
                key_id=key_id,
                now_timestamp=now_timestamp,
            )
        except Exception:
            return {
                "expected_media_policy": None,
                "continuity_evidence": None,
                "trust_status": "incomplete",
                "reason_codes": ["trusted_rtp_stop_key_resolution_failed"],
                "timestamp_basis": basis.as_dict(),
            }
        if isinstance(secret, bytes) and len(secret) >= 32:
            trusted_keys[(record_type, issuer_id, key_id)] = secret

    resolved = resolve_trusted_rtp_stop_inputs(
        media_policy_envelope=dict(records.media_policy_envelope),
        continuity_envelope=dict(records.continuity_envelope),
        trusted_keys=trusted_keys,
        expected_policy_scope=policy_scope,
        expected_capture_scope=capture_scope,
        expected_rtp_direction=expected_rtp_direction,
        expected_packet_direction=expected_packet_direction,
        expected_timestamp_basis_id=basis.basis_id,
        expected_timestamp_resolution_seconds=basis.resolution_seconds,
        assessment_time_utc=assessment_time_utc,
        last_rtp_timestamp=last_rtp_timestamp,
        observation_end_timestamp=observation_end_timestamp,
        now_timestamp=now_timestamp,
        collector_registry=collector_registry,
    )
    return {
        **resolved,
        "timestamp_basis": basis.as_dict(),
    }
