from __future__ import annotations

from hashlib import sha256
from typing import Any


TRANSPORT_FINDING_SCHEMA_VERSION = "transport-finding.v1"
MAX_TRANSPORT_EVIDENCE_FRAMES = 16

_OBSERVED_TCP_CODES = {
    "TCP_RST_SEEN",
    "TCP_ZERO_WINDOW_SEEN",
    "TCP_WINDOW_UPDATE",
    "TCP_FIN_CLOSE",
    "TCP_WINDOW_SCALE_CONTEXT",
    "TCP_MSS_CONTEXT",
    "TCP_SACK_CONTEXT",
    "TCP_ECN_SIGNALING_OBSERVED",
    "TCP_TIMESTAMP_OPTION_OBSERVED",
    "TCP_FRAGMENTED_TRANSPORT",
}


def transport_capture_completeness(capture_quality: dict[str, Any] | None) -> str:
    """Map scope-matched capture metadata to a conservative completeness label.

    A single offline capture cannot prove FULL completeness. Missing metadata is
    UNKNOWN, not zero or complete. Explicit truncation/drop evidence is PARTIAL;
    complete direction metadata showing only one direction is ONE_SIDE.
    """
    if not isinstance(capture_quality, dict):
        return "UNKNOWN"

    degradation_signals = capture_quality.get("degradation_signals")
    if (
        capture_quality.get("status") == "degraded_observed"
        or bool(degradation_signals)
        or int(capture_quality.get("truncated_packet_count") or 0) > 0
        or capture_quality.get("drop_counter_status") == "nonzero"
    ):
        return "PARTIAL"

    if capture_quality.get("direction_metadata_coverage") == "complete":
        counts = capture_quality.get("direction_counts")
        if isinstance(counts, dict):
            inbound = int(counts.get("inbound") or 0)
            outbound = int(counts.get("outbound") or 0)
            if (inbound > 0) != (outbound > 0):
                return "ONE_SIDE"

    return "UNKNOWN"


def _packet_indices(finding: dict[str, Any]) -> list[int]:
    values = finding.get("packet_indices")
    if not isinstance(values, (list, tuple)):
        return []
    result: list[int] = []
    seen: set[int] = set()
    for value in values:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            continue
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def _evidence_kind(code: str, category: str) -> str:
    if code in _OBSERVED_TCP_CODES or category == "format":
        return "OBSERVED"
    return "DERIVED"


def _relation_status(code: str) -> str:
    return "candidate" if "CANDIDATE" in code else "not_applicable"


def project_tcp_session_findings(
    session: dict[str, Any],
    capture_completeness: str = "UNKNOWN",
) -> list[dict[str, Any]]:
    """Create compact transport-finding.v1 indexes for legacy TCP session findings.

    The legacy finding remains the source of operator text and triage metadata.
    This projection adds stable identifiers, protocol/category/severity semantics,
    scope and bounded frame references without copying payload or endpoint data.
    """
    if not isinstance(session, dict):
        return []
    findings = session.get("findings")
    if not isinstance(findings, list):
        return []

    scope = session.get("observation_scope")
    if not isinstance(scope, dict):
        scope = {}
    capture_id = scope.get("capture_id")
    section_index = scope.get("section_index")
    interface_id = scope.get("interface_id")
    generation = session.get("connection_generation", 1)
    flow_fingerprint = session.get("connection_fingerprint") or session.get("flow_key") or session.get("id") or "unknown-flow"

    if capture_completeness not in {"FULL", "ONE_SIDE", "PARTIAL", "UNKNOWN"}:
        capture_completeness = "UNKNOWN"

    projected: list[dict[str, Any]] = []
    for legacy_index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        code = str(finding.get("code") or "UNKNOWN_FINDING")
        category = str(finding.get("category") or "general")
        frame_indices = _packet_indices(finding)
        selected_frames = frame_indices[:MAX_TRANSPORT_EVIDENCE_FRAMES]
        identity = "|".join((
            str(capture_id or "unknown-capture"),
            str(flow_fingerprint),
            str(generation),
            code,
            str(legacy_index),
        ))
        finding_id = sha256(identity.encode("utf-8")).hexdigest()[:24]
        confidence = str(finding.get("confidence") or "medium").upper()
        if confidence not in {"HIGH", "MEDIUM", "LOW"}:
            confidence = "MEDIUM"

        projected.append({
            "schema_version": TRANSPORT_FINDING_SCHEMA_VERSION,
            "finding_id": finding_id,
            "rule_id": code,
            "rule_version": 1,
            "protocol": "TCP",
            "category": category,
            "technical_alert": str(finding.get("severity") or "info"),
            "business_severity": "UNKNOWN",
            "confidence": confidence,
            "capture_completeness": capture_completeness,
            "evidence_kind": _evidence_kind(code, category),
            "relation_status": _relation_status(code),
            "scope": {
                "capture_id": capture_id,
                "section_index": section_index,
                "interface_id": interface_id,
                "connection_generation": generation,
            },
            "evidence_refs": [
                {"type": "frame", "frame": frame}
                for frame in selected_frames
            ],
            "evidence_total_count": len(frame_indices),
            "evidence_truncated": len(frame_indices) > MAX_TRANSPORT_EVIDENCE_FRAMES,
            "legacy_finding_index": legacy_index,
        })

    return projected

_UDP_DIAGNOSTIC_CATEGORIES = {
    "UDP_HEADER_TRUNCATED": "format",
    "UDP_LENGTH_LT8": "format",
    "UDP_TRUNCATED": "capture_quality",
    "IP_FRAGMENT_UPPER_LAYER_NOT_DECODED": "capture_quality",
}


def project_udp_datagram_findings(
    packet: Any,
    capture_id: str,
    capture_completeness: str = "UNKNOWN",
    capture_scope_evidence: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Project directly observed UDP datagram diagnostics into transport-finding.v1.

    UDP remains datagram-oriented: this adapter does not invent connections,
    acknowledgements, retransmissions, or generic request/response relations.
    It intentionally omits endpoint identities and diagnostic prose; the
    packet's legacy diagnostic remains the source of operator-facing text.
    """
    if not packet:
        return []

    protocol_stack = getattr(packet, "protocol_stack", []) or []
    ip = getattr(packet, "ip", None) or {}
    if ip.get("protocol") != 17 and "UDP" not in protocol_stack:
        return []

    transport = getattr(packet, "transport", None) or {}
    diagnostics = getattr(packet, "diagnostics", None) or []
    frame_index = getattr(packet, "index", None)
    if isinstance(frame_index, bool) or not isinstance(frame_index, int) or frame_index < 1:
        return []

    if capture_completeness not in {"FULL", "ONE_SIDE", "PARTIAL", "UNKNOWN"}:
        capture_completeness = "UNKNOWN"

    section_index = getattr(packet, "section_index", None)
    interface_id = getattr(packet, "interface_id", None)
    raw_checksum = transport.get("checksum")
    has_raw_checksum = (
        isinstance(raw_checksum, int)
        and not isinstance(raw_checksum, bool)
        and 0 <= raw_checksum <= 0xFFFF
    )
    facts: dict[str, Any] = {
        "checksum_validation": "NOT_VERIFIED" if has_raw_checksum else "UNKNOWN",
        "capture_direction": {
            "metadata_coverage": "unknown",
            "counts": None,
        },
    }
    if has_raw_checksum:
        # Preserve the exact 16-bit field without interpreting zero as invalid:
        # IPv4 permits checksum omission and capture offload can affect visibility.
        facts["udp_checksum_raw"] = raw_checksum

    expected_scope = {
        "capture_id": capture_id,
        "section_index": section_index,
        "interface_id": interface_id,
    }
    if isinstance(capture_scope_evidence, dict):
        observed_scope = capture_scope_evidence.get("scope")
        scope_matches = (
            isinstance(observed_scope, dict)
            and all(observed_scope.get(key) == value for key, value in expected_scope.items())
        )
        if scope_matches:
            coverage = str(
                capture_scope_evidence.get("direction_metadata_coverage") or "unknown"
            )
            if coverage not in {
                "complete", "partial", "not_encoded_or_unavailable", "unknown"
            }:
                coverage = "unknown"
            observed_counts = capture_scope_evidence.get("direction_counts")
            counts = None
            if isinstance(observed_counts, dict):
                counts = {}
                for direction in ("inbound", "outbound", "unknown"):
                    value = observed_counts.get(direction)
                    counts[direction] = (
                        value if isinstance(value, int) and not isinstance(value, bool) and value >= 0
                        else None
                    )
            facts["capture_direction"] = {
                "metadata_coverage": coverage,
                "counts": counts,
            }

    if isinstance(transport.get("length"), int):
        facts["udp_length"] = transport["length"]
    if isinstance(transport.get("payload_length"), int):
        facts["captured_payload_length"] = transport["payload_length"]
    if "ip_fragmented" in transport:
        facts["ip_fragmented"] = bool(transport["ip_fragmented"])
    if "payload_complete" in transport:
        facts["payload_complete"] = bool(transport["payload_complete"])

    projected: list[dict[str, Any]] = []
    for diagnostic_index, diagnostic in enumerate(diagnostics):
        code = (
            diagnostic.get("code")
            if isinstance(diagnostic, dict)
            else getattr(diagnostic, "code", None)
        )
        category = _UDP_DIAGNOSTIC_CATEGORIES.get(str(code))
        if category is None:
            continue

        severity = (
            diagnostic.get("severity")
            if isinstance(diagnostic, dict)
            else getattr(diagnostic, "severity", "info")
        )
        confidence = (
            diagnostic.get("confidence")
            if isinstance(diagnostic, dict)
            else getattr(diagnostic, "confidence", "medium")
        )
        confidence = str(confidence or "medium").upper()
        if confidence not in {"HIGH", "MEDIUM", "LOW"}:
            confidence = "MEDIUM"

        identity = "|".join((
            str(capture_id or "unknown-capture"),
            str(section_index),
            str(interface_id),
            str(frame_index),
            str(code),
            str(diagnostic_index),
        ))
        finding_id = sha256(identity.encode("utf-8")).hexdigest()[:24]

        projected.append({
            "schema_version": TRANSPORT_FINDING_SCHEMA_VERSION,
            "finding_id": finding_id,
            "rule_id": str(code),
            "rule_version": 1,
            "protocol": "UDP",
            "category": category,
            "technical_alert": str(severity or "info"),
            "business_severity": "UNKNOWN",
            "confidence": confidence,
            "capture_completeness": capture_completeness,
            "evidence_kind": "OBSERVED",
            "relation_status": "not_applicable",
            "scope": {
                "capture_id": capture_id,
                "section_index": section_index,
                "interface_id": interface_id,
            },
            "evidence_refs": [{"type": "frame", "frame": frame_index}],
            "evidence_total_count": 1,
            "evidence_truncated": False,
            "facts": dict(facts),
            "legacy_diagnostic_index": diagnostic_index,
        })

    return projected

