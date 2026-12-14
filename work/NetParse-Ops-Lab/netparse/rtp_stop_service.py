from __future__ import annotations

"""Application-side boundary for resolving authenticated RTP-stop trust inputs.

A provider is injected by trusted application bootstrap code. It is never
accepted from HTTP form fields, capture metadata, or user-controlled JSON.
This module only resolves signed records; it does not enable an assessment by
itself. The caller must still prove an exact, active Dialog/SDP relationship.
"""

from dataclasses import dataclass
import hashlib
import json
import math
from typing import Any, Mapping, Protocol

from .rtp_stop_trust import resolve_trusted_rtp_stop_inputs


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
    media_policy_envelope: Mapping[str, Any]
    continuity_envelope: Mapping[str, Any]
    trusted_keys: Mapping[tuple[str, str, str], bytes]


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
    records = provider.get_signed_records(request)
    if not isinstance(records, SignedRtpStopTrustRecords):
        return {
            "expected_media_policy": None,
            "continuity_evidence": None,
            "trust_status": "incomplete",
            "reason_codes": ["trusted_rtp_stop_records_missing_or_ambiguous"],
            "timestamp_basis": basis.as_dict(),
        }

    resolved = resolve_trusted_rtp_stop_inputs(
        media_policy_envelope=records.media_policy_envelope,
        continuity_envelope=records.continuity_envelope,
        trusted_keys=records.trusted_keys,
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
    )
    return {
        **resolved,
        "timestamp_basis": basis.as_dict(),
    }
