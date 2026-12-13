"""Lazy, read-only index over existing transport Findings.

The index intentionally keeps legacy report storage locations intact. It yields
references to existing Finding dictionaries plus small source/entity metadata;
it never clones full Findings or creates a second serialized Finding array.
"""
from __future__ import annotations

from collections.abc import Iterator
from typing import Any


SUPPORTED_TRANSPORT_PROTOCOLS = frozenset({"TCP", "UDP", "SCTP"})
SUPPORTED_SCOPE_KEYS = frozenset({"capture_id", "section_index", "interface_id", "connection_generation"})


def _valid_finding(value: Any, protocol: str | None, rule_id: str | None) -> bool:
    if not isinstance(value, dict):
        return False
    if value.get("schema_version") != "transport-finding.v1":
        return False
    found_protocol = str(value.get("protocol") or "").upper()
    if found_protocol not in SUPPORTED_TRANSPORT_PROTOCOLS:
        return False
    if protocol is not None and found_protocol != protocol:
        return False
    if rule_id is not None and value.get("rule_id") != rule_id:
        return False
    return True


def _scope_matches(
    finding: dict[str, Any],
    scope_filter: dict[str, Any] | None,
) -> bool:
    if not scope_filter:
        return True
    finding_scope = finding.get("scope")
    if not isinstance(finding_scope, dict):
        return False
    return all(finding_scope.get(key) == value for key, value in scope_filter.items())


def _evidence_frames(finding: dict[str, Any]) -> tuple[int, ...]:
    refs = finding.get("evidence_refs")
    if not isinstance(refs, list):
        return ()
    frames: list[int] = []
    for item in refs:
        if not isinstance(item, dict) or item.get("type") != "frame":
            continue
        frame = item.get("frame")
        if isinstance(frame, int) and not isinstance(frame, bool) and frame > 0:
            frames.append(frame)
        if len(frames) >= 16:
            break
    return tuple(frames)


def _record(
    finding: dict[str, Any],
    *,
    source_path: str,
    source_collection: str,
    container_index: int | None,
    finding_index: int,
    entity_ref: dict[str, Any],
    protocol: str,
    observation_index: int | None = None,
) -> dict[str, Any]:
    """Wrap an existing Finding by reference; do not copy its evidence or facts."""
    return {
        "finding": finding,
        "finding_id": finding.get("finding_id"),
        "protocol": protocol,
        "rule_id": finding.get("rule_id"),
        "source_path": source_path,
        "source_collection": source_collection,
        "container_index": container_index,
        "finding_index": finding_index,
        "observation_index": observation_index,
        "entity_ref": entity_ref,
        "scope": finding.get("scope"),
        "evidence_frames": _evidence_frames(finding),
    }


def _iter_findings(
    values: Any,
    *,
    path_prefix: str,
    source_collection: str,
    container_index: int | None,
    entity_ref: dict[str, Any],
    protocol_filter: str | None,
    rule_filter: str | None,
    scope_filter: dict[str, Any] | None,
    observation_index: int | None = None,
) -> Iterator[dict[str, Any]]:
    if not isinstance(values, list):
        return
    for finding_index, finding in enumerate(values):
        if not _valid_finding(finding, protocol_filter, rule_filter):
            continue
        if not _scope_matches(finding, scope_filter):
            continue
        protocol = str(finding.get("protocol") or "").upper()
        yield _record(
            finding,
            source_path=f"{path_prefix}[{finding_index}]",
            source_collection=source_collection,
            container_index=container_index,
            finding_index=finding_index,
            entity_ref=entity_ref,
            protocol=protocol,
            observation_index=observation_index,
        )


def iter_transport_finding_records(
    report: dict[str, Any],
    *,
    protocol: str | None = None,
    rule_id: str | None = None,
    scope: dict[str, Any] | None = None,
) -> Iterator[dict[str, Any]]:
    """Iterate TCP, UDP and SCTP Findings from all existing report locations.

    Traversal order is stable: TCP sessions, packet-local Findings, then SCTP
    communication/reassembly Findings. The iterator is lazy and does not sort or
    materialize the full result set. Each record's finding and scope fields
    reference the original report objects.

    Scope performs an exact subset match on capture_id, section_index and
    interface_id. Unknown scope keys are rejected rather than silently ignored.
    """
    if not isinstance(report, dict):
        raise TypeError("report must be a dictionary")

    protocol_filter = None
    if protocol is not None:
        protocol_filter = str(protocol).upper()
        if protocol_filter not in SUPPORTED_TRANSPORT_PROTOCOLS:
            raise ValueError(
                f"protocol must be one of {', '.join(sorted(SUPPORTED_TRANSPORT_PROTOCOLS))}"
            )

    if rule_id is not None and (not isinstance(rule_id, str) or not rule_id):
        raise ValueError("rule_id must be a non-empty string when provided")

    if scope is not None:
        if not isinstance(scope, dict):
            raise TypeError("scope must be a dictionary when provided")
        unknown_keys = set(scope) - SUPPORTED_SCOPE_KEYS
        if unknown_keys:
            raise ValueError(f"unsupported scope keys: {', '.join(sorted(unknown_keys))}")
    scope_filter = scope or None

    sessions = report.get("sessions")
    if protocol_filter in (None, "TCP") and isinstance(sessions, list):
        for session_index, session in enumerate(sessions):
            if not isinstance(session, dict):
                continue
            entity_ref = {
                "kind": "tcp_connection",
                "session_index": session_index,
                "connection_generation": session.get("connection_generation"),
            }
            yield from _iter_findings(
                session.get("transport_findings"),
                path_prefix=f"sessions[{session_index}].transport_findings",
                source_collection="sessions",
                container_index=session_index,
                entity_ref=entity_ref,
                protocol_filter="TCP" if protocol_filter is None else protocol_filter,
                rule_filter=rule_id,
                scope_filter=scope_filter,
            )

    packets = report.get("packets")
    if isinstance(packets, list):
        for packet_index, packet in enumerate(packets):
            if not isinstance(packet, dict):
                continue
            findings = packet.get("transport_findings")
            if not isinstance(findings, list):
                continue
            frame = packet.get("index")
            for finding_index, finding in enumerate(findings):
                if not _valid_finding(finding, protocol_filter, rule_id):
                    continue
                if not _scope_matches(finding, scope_filter):
                    continue
                found_protocol = str(finding.get("protocol") or "").upper()
                if found_protocol == "UDP":
                    entity_ref = {
                        "kind": "udp_datagram",
                        "packet_index": packet_index,
                        "frame": frame,
                    }
                elif found_protocol == "SCTP":
                    entity_ref = {
                        "kind": "sctp_packet",
                        "packet_index": packet_index,
                        "frame": frame,
                    }
                else:
                    entity_ref = {
                        "kind": "packet_transport",
                        "packet_index": packet_index,
                        "frame": frame,
                    }
                yield _record(
                    finding,
                    source_path=f"packets[{packet_index}].transport_findings[{finding_index}]",
                    source_collection="packets",
                    container_index=packet_index,
                    finding_index=finding_index,
                    entity_ref=entity_ref,
                    protocol=found_protocol,
                )

    communication = report.get("communication_analysis")
    if not isinstance(communication, dict):
        return

    def iter_sctp_analysis(
        sctp_analysis: Any,
        *,
        path: str,
        container_index: int | None,
        observation_index: int | None,
    ) -> Iterator[dict[str, Any]]:
        if not isinstance(sctp_analysis, dict):
            return
        findings = sctp_analysis.get("transport_findings")
        if not isinstance(findings, list):
            return
        for finding_index, finding in enumerate(findings):
            if not _valid_finding(finding, protocol_filter, rule_id):
                continue
            if str(finding.get("protocol") or "").upper() != "SCTP":
                continue
            if not _scope_matches(finding, scope_filter):
                continue
            facts = finding.get("facts")
            association_id = facts.get("association_id") if isinstance(facts, dict) else None
            if isinstance(association_id, str) and association_id:
                entity_ref = {
                    "kind": "sctp_association",
                    "association_id": association_id,
                }
            else:
                entity_ref = {"kind": "sctp_communication_scope"}
            yield _record(
                finding,
                source_path=f"{path}[{finding_index}]",
                source_collection="communication_analysis",
                container_index=container_index,
                finding_index=finding_index,
                entity_ref=entity_ref,
                protocol="SCTP",
                observation_index=observation_index,
            )

    direct_sctp = communication.get("sctp")
    if isinstance(direct_sctp, dict):
        yield from iter_sctp_analysis(
            direct_sctp,
            path="communication_analysis.sctp.transport_findings",
            container_index=None,
            observation_index=None,
        )
    else:
        observations = communication.get("observations")
        if not isinstance(observations, list):
            return
        for observation_index, observation in enumerate(observations):
            if not isinstance(observation, dict):
                continue
            analysis = observation.get("analysis")
            if not isinstance(analysis, dict):
                continue
            yield from iter_sctp_analysis(
                analysis.get("sctp"),
                path=(
                    f"communication_analysis.observations[{observation_index}]"
                    ".analysis.sctp.transport_findings"
                ),
                container_index=observation_index,
                observation_index=observation_index,
            )

    # A report has either a direct SCTP summary or scope-partitioned summaries.
    # Avoid yielding the same association findings twice if a caller supplies a
    # hybrid/legacy report that happens to contain both shapes.
    return
