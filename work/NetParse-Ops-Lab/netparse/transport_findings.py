from __future__ import annotations

from hashlib import sha256
import math
from typing import Any


TRANSPORT_FINDING_SCHEMA_VERSION = "transport-finding.v1"
MAX_TRANSPORT_EVIDENCE_FRAMES = 16
MAX_TRANSPORT_FINDINGS_PER_CAPTURE = 20_000
MAX_TRANSPORT_EVIDENCE_REFS_PER_CAPTURE = 100_000
MAX_SCTP_REASSEMBLY_FINDING_INPUTS = 200
MAX_RTP_STOP_FINDINGS = 4000
TRANSPORT_FINDING_BUDGET_SCHEMA_VERSION = "transport-finding-budget.v1"
RTP_STOP_FINDING_RULE_ID = "RTP_STOP_CANDIDATE"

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



def _safe_evidence_total(finding: dict[str, Any], evidence_refs: list[Any]) -> int:
    value = finding.get("evidence_total_count")
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return max(value, len(evidence_refs))
    return len(evidence_refs)


def _collect_transport_projection_lists(value: Any):
    """Collect normalized Finding lists and count already-reported upstream caps."""
    finding_lists: list[list] = []
    seen_lists: set[int] = set()
    upstream_truncations = 0

    def add_finding_list(records: Any) -> None:
        if not isinstance(records, list) or not records:
            return
        identity = id(records)
        if identity not in seen_lists:
            seen_lists.add(identity)
            finding_lists.append(records)

    def walk_communication(node: Any) -> None:
        nonlocal upstream_truncations
        if isinstance(node, dict):
            for key, child in node.items():
                if key == "transport_finding_projection" and isinstance(child, dict):
                    if child.get("status") == "truncated":
                        upstream_truncations += 1
                if key == "transport_findings" and isinstance(child, list):
                    add_finding_list(child)
                    continue
                if isinstance(child, (dict, list)):
                    walk_communication(child)
        elif isinstance(node, list):
            for child in node:
                if isinstance(child, (dict, list)):
                    walk_communication(child)

    # Keep the hot TCP session path shallow: stream_analysis can contain a large
    # sequence-space model and is unrelated to normalized Finding discovery.
    # Sessions are indexed directly; only the compact communication projection
    # needs a recursive walk for SCTP and per-Dialog RTP Findings.
    sessions = value.get("sessions")
    if isinstance(sessions, list):
        for session in sessions:
            if isinstance(session, dict):
                add_finding_list(session.get("transport_findings"))
    add_finding_list(value.get("transport_findings"))
    walk_communication(value.get("communication_analysis"))
    return finding_lists, upstream_truncations


def apply_transport_finding_budget(
    report: dict[str, Any],
    packet_findings_by_frame: dict[int, list[dict[str, Any]]] | None = None,
    *,
    finding_limit: int | None = None,
    evidence_ref_limit: int | None = None,
) -> dict[str, Any]:
    """Bound normalized Finding/Evidence projection before API/export serialization.

    The allowance is per capture. Source projection order is preserved, so the
    same report input always retains the same Finding and evidence prefix.
    Packet-level lists can be supplied separately for on-demand paging; callers
    must pass the exact lists later attached to each selected packet summary.
    """
    if not isinstance(report, dict):
        raise TypeError("report must be a dictionary")
    finding_limit = (
        MAX_TRANSPORT_FINDINGS_PER_CAPTURE if finding_limit is None else finding_limit
    )
    evidence_ref_limit = (
        MAX_TRANSPORT_EVIDENCE_REFS_PER_CAPTURE
        if evidence_ref_limit is None else evidence_ref_limit
    )
    for name, value in (
        ("finding_limit", finding_limit),
        ("evidence_ref_limit", evidence_ref_limit),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")

    finding_lists, upstream_truncations = _collect_transport_projection_lists(report)
    if packet_findings_by_frame is not None:
        if not isinstance(packet_findings_by_frame, dict):
            raise TypeError("packet_findings_by_frame must be a dictionary")
        known_lists = {id(records) for records in finding_lists}
        for frame in sorted(packet_findings_by_frame):
            records = packet_findings_by_frame[frame]
            if isinstance(records, list) and id(records) not in known_lists:
                finding_lists.append(records)
                known_lists.add(id(records))

    finding_count_discovered = 0
    evidence_ref_count_discovered = 0
    for records in finding_lists:
        for finding in records:
            if not isinstance(finding, dict):
                continue
            finding_count_discovered += 1
            refs = finding.get("evidence_refs")
            refs = refs if isinstance(refs, list) else []
            total = _safe_evidence_total(finding, refs)
            evidence_ref_count_discovered += total

    finding_count_emitted = 0
    evidence_omitted_before_capture_budget = 0
    evidence_ref_count_emitted = 0
    findings_omitted_by_finding_limit = 0
    findings_omitted_by_evidence_limit = 0
    evidence_omitted_by_finding_limit = 0
    evidence_omitted_by_evidence_limit = 0
    malformed_entries_removed = 0

    for records in finding_lists:
        # Compact in place. Most captures stay below the generous output ceiling;
        # avoid allocating a second list for every Finding collection on that path.
        original_length = len(records)
        write_index = 0
        for read_index in range(original_length):
            finding = records[read_index]
            if not isinstance(finding, dict):
                malformed_entries_removed += 1
                continue
            refs = finding.get("evidence_refs")
            refs = refs if isinstance(refs, list) else []
            total = _safe_evidence_total(finding, refs)

            if finding_count_emitted >= finding_limit:
                findings_omitted_by_finding_limit += 1
                evidence_omitted_by_finding_limit += total
                continue

            remaining_refs = max(0, evidence_ref_limit - evidence_ref_count_emitted)
            selected_count = min(len(refs), remaining_refs)
            if total > 0 and selected_count == 0:
                findings_omitted_by_evidence_limit += 1
                evidence_omitted_by_evidence_limit += total
                continue

            evidence_omitted_before_capture_budget += max(0, total - len(refs))
            if selected_count < len(refs):
                evidence_omitted_by_evidence_limit += len(refs) - selected_count
                finding["evidence_refs"] = refs[:selected_count]
            finding["evidence_truncated"] = bool(
                finding.get("evidence_truncated") or total > selected_count
            )
            finding["evidence_omitted_count"] = max(0, total - selected_count)
            evidence_ref_count_emitted += selected_count
            finding_count_emitted += 1

            if write_index != read_index:
                records[write_index] = finding
            write_index += 1
        if write_index < original_length:
            del records[write_index:]

    def sync_projection_metadata(node: Any) -> None:
        if isinstance(node, dict):
            projection = node.get("transport_finding_projection")
            records = node.get("transport_findings")
            if isinstance(projection, dict) and isinstance(records, list):
                prior_returned = projection.get("returned_count")
                if (
                    isinstance(prior_returned, int)
                    and not isinstance(prior_returned, bool)
                    and prior_returned > len(records)
                ):
                    projection.setdefault("pre_capture_budget_returned_count", prior_returned)
                    projection["returned_count"] = len(records)
                    projection["capture_budget_omitted_count"] = prior_returned - len(records)
                    projection["capture_budget_truncated"] = True
                    projection["status"] = "truncated"
            for child in node.values():
                sync_projection_metadata(child)
        elif isinstance(node, list):
            for child in node:
                sync_projection_metadata(child)

    findings_removed = bool(
        findings_omitted_by_finding_limit
        or findings_omitted_by_evidence_limit
        or malformed_entries_removed
    )
    if findings_removed:
        sync_projection_metadata(report.get("communication_analysis"))

    def sync_rtp_dialog_projection_metadata(node: Any) -> None:
        if isinstance(node, dict):
            records = node.get("transport_findings")
            dialogs = node.get("dialogs")
            if isinstance(records, list) and isinstance(dialogs, list):
                emitted_by_dialog: dict[str, int] = {}
                for finding in records:
                    if not isinstance(finding, dict):
                        continue
                    facts = finding.get("facts")
                    dialog_ref = facts.get("dialog_ref") if isinstance(facts, dict) else None
                    if isinstance(dialog_ref, str) and dialog_ref:
                        emitted_by_dialog[dialog_ref] = emitted_by_dialog.get(dialog_ref, 0) + 1
                for dialog in dialogs:
                    if not isinstance(dialog, dict):
                        continue
                    dialog_ref = dialog.get("dialog_ref")
                    projection = dialog.get("transport_finding_projection")
                    if not isinstance(dialog_ref, str) or not isinstance(projection, dict):
                        continue
                    prior_returned = projection.get("returned_count")
                    actual_returned = emitted_by_dialog.get(dialog_ref, 0)
                    if (
                        isinstance(prior_returned, int)
                        and not isinstance(prior_returned, bool)
                        and prior_returned > actual_returned
                    ):
                        projection.setdefault("pre_capture_budget_returned_count", prior_returned)
                        projection["returned_count"] = actual_returned
                        projection["capture_budget_omitted_count"] = prior_returned - actual_returned
                        projection["capture_budget_truncated"] = True
                        projection["status"] = "truncated"
            for child in node.values():
                sync_rtp_dialog_projection_metadata(child)
        elif isinstance(node, list):
            for child in node:
                sync_rtp_dialog_projection_metadata(child)

    if findings_removed:
        sync_rtp_dialog_projection_metadata(report.get("communication_analysis"))

    finding_count_omitted = finding_count_discovered - finding_count_emitted
    evidence_ref_count_omitted = evidence_ref_count_discovered - evidence_ref_count_emitted
    status = (
        "truncated"
        if (
            finding_count_omitted
            or evidence_ref_count_omitted
            or upstream_truncations
            or malformed_entries_removed
        )
        else "complete"
    )
    summary = {
        "schema_version": TRANSPORT_FINDING_BUDGET_SCHEMA_VERSION,
        "scope": "per_capture",
        "measurement_scope": "materialized_normalized_transport_findings_only",
        "enforcement_stage": "post_protocol_projection_pre_report_serialization",
        "counts_are_lower_bounds_when_upstream_projection_truncated": True,
        "status": status,
        "ordering": "stable_source_projection_order",
        "limits": {
            "findings": finding_limit,
            "evidence_refs": evidence_ref_limit,
            "evidence_refs_per_tcp_finding": MAX_TRANSPORT_EVIDENCE_FRAMES,
        },
        "findings": {
            "discovered": finding_count_discovered,
            "emitted": finding_count_emitted,
            "omitted": finding_count_omitted,
        },
        "evidence_refs": {
            "discovered": evidence_ref_count_discovered,
            "emitted": evidence_ref_count_emitted,
            "omitted": evidence_ref_count_omitted,
        },
        "omission_reasons": {
            "finding_limit": {
                "findings": findings_omitted_by_finding_limit,
                "evidence_refs": evidence_omitted_by_finding_limit,
            },
            "capture_evidence_limit": {
                "findings": findings_omitted_by_evidence_limit,
                "evidence_refs": evidence_omitted_by_evidence_limit,
            },
            "prior_per_finding_evidence_limit": {
                "evidence_refs": evidence_omitted_before_capture_budget,
            },
            "upstream_projection_limit": {
                "projections": upstream_truncations,
            },
            "malformed_entries": {
                "removed": malformed_entries_removed,
            },
        },
    }
    report["transport_finding_budget"] = summary
    return summary


def aggregate_transport_finding_budgets(
    reports: list[dict[str, Any]],
) -> dict[str, Any]:
    """Summarize independently bounded captures without sharing their allowances."""
    summaries = [
        (index, report.get("transport_finding_budget"))
        for index, report in enumerate(reports)
        if isinstance(report, dict)
        and isinstance(report.get("transport_finding_budget"), dict)
    ]
    finding_totals = {
        key: sum(int(summary.get("findings", {}).get(key, 0)) for _, summary in summaries)
        for key in ("discovered", "emitted", "omitted")
    }
    evidence_totals = {
        key: sum(int(summary.get("evidence_refs", {}).get(key, 0)) for _, summary in summaries)
        for key in ("discovered", "emitted", "omitted")
    }
    upstream_truncations = sum(
        int(summary.get("omission_reasons", {}).get("upstream_projection_limit", {}).get("projections", 0))
        for _, summary in summaries
    )
    if len(summaries) != len(reports):
        status = "not_available"
    elif any(summary.get("status") == "truncated" for _, summary in summaries):
        status = "truncated"
    else:
        status = "complete"
    return {
        "schema_version": TRANSPORT_FINDING_BUDGET_SCHEMA_VERSION,
        "scope": "multi_capture_batch",
        "measurement_scope": "materialized_normalized_transport_findings_only",
        "enforcement_stage": "post_protocol_projection_pre_report_serialization",
        "counts_are_lower_bounds_when_upstream_projection_truncated": True,
        "budget_model": "independent_per_capture_no_shared_finding_allowance",
        "status": status,
        "capture_count": len(reports),
        "captures_with_budget": len(summaries),
        "findings": finding_totals,
        "evidence_refs": evidence_totals,
        "upstream_projection_truncation_count": upstream_truncations,
        "per_capture": [
            {
                "capture_index": index,
                "status": summary.get("status", "unknown"),
                "limits": summary.get("limits", {}),
                "findings": summary.get("findings", {}),
                "evidence_refs": summary.get("evidence_refs", {}),
            }
            for index, summary in summaries
        ],
    }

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
            "layer": "L2",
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
            "layer": "L2",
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

_SCTP_DIAGNOSTIC_CATEGORIES = {
    "SCTP_HEADER_TRUNCATED": "format",
    "SCTP_PACKET_MALFORMED": "format",
    "IP_FRAGMENT_UPPER_LAYER_NOT_DECODED": "capture_quality",
}

_SCTP_ASSOCIATION_FINDINGS = {
    "conflicting_tsn": ("SCTP_TSN_CONFLICT", "reassembly", "warning", "HIGH"),
    "incomplete_user_message": ("SCTP_DATA_MESSAGE_INCOMPLETE", "reassembly", "warning", "MEDIUM"),
    "orphan_fragment": ("SCTP_DATA_ORPHAN_FRAGMENT", "reassembly", "warning", "MEDIUM"),
    "ambiguous_interleaving": ("SCTP_DATA_INTERLEAVING_AMBIGUOUS", "reassembly", "warning", "MEDIUM"),
    "resource_limit": ("SCTP_REASSEMBLY_RESOURCE_LIMIT", "resource", "warning", "HIGH"),
}


def _safe_sctp_int(source: dict[str, Any], key: str, maximum: int = 0xFFFFFFFF) -> int | None:
    value = source.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        return None
    return value


def _sctp_finding(
    *, capture_id: str, section_index: int | None, interface_id: int | None,
    frames: list[int], rule_id: str, category: str, technical_alert: str,
    confidence: str, capture_completeness: str, evidence_kind: str,
    relation_status: str = "not_applicable", facts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    selected_frames = frames[:MAX_TRANSPORT_EVIDENCE_FRAMES]
    identity = "|".join((
        str(capture_id or "unknown-capture"),
        str(section_index), str(interface_id), rule_id,
        ",".join(str(frame) for frame in selected_frames),
        str((facts or {}).get("status", "")),
        str((facts or {}).get("chunk_index", "")),
        repr(sorted((facts or {}).items())),
    ))
    return {
        "schema_version": TRANSPORT_FINDING_SCHEMA_VERSION,
        "layer": "L2",
        "finding_id": sha256(identity.encode("utf-8")).hexdigest()[:24],
        "rule_id": rule_id,
        "rule_version": 1,
        "protocol": "SCTP",
        "category": category,
        "technical_alert": technical_alert,
        "business_severity": "UNKNOWN",
        "confidence": confidence,
        "capture_completeness": (
            capture_completeness
            if capture_completeness in {"FULL", "ONE_SIDE", "PARTIAL", "UNKNOWN"}
            else "UNKNOWN"
        ),
        "evidence_kind": evidence_kind,
        "relation_status": relation_status,
        "scope": {
            "capture_id": capture_id,
            "section_index": section_index,
            "interface_id": interface_id,
        },
        "evidence_refs": [{"type": "frame", "frame": frame} for frame in selected_frames],
        "evidence_total_count": len(frames),
        "evidence_truncated": len(frames) > MAX_TRANSPORT_EVIDENCE_FRAMES,
        "facts": dict(facts or {}),
    }


def project_sctp_packet_findings(
    packet: Any,
    capture_id: str,
    capture_completeness: str = "UNKNOWN",
) -> list[dict[str, Any]]:
    """Project low-noise, packet-local SCTP observations into transport-finding.v1.

    Only directly observed control signals, incomplete/unsupported chunks and
    decoder format errors are emitted. Ordinary valid DATA chunks do not create
    an alert. No addresses, ports, user payload or Diameter AVPs are copied.
    """
    if packet is None:
        return []
    ip = getattr(packet, "ip", None) or {}
    application = getattr(packet, "application", None) or {}
    if (
        ip.get("protocol") != 132
        and "SCTP" not in (getattr(packet, "protocol_stack", []) or [])
        and application.get("protocol") != "SCTP"
    ):
        return []

    frame = getattr(packet, "index", None)
    if isinstance(frame, bool) or not isinstance(frame, int) or frame < 1:
        return []
    section_index = getattr(packet, "section_index", None)
    interface_id = getattr(packet, "interface_id", None)
    sctp = application.get("sctp") if isinstance(application, dict) else None
    if not isinstance(sctp, dict):
        sctp = {}
    findings: list[dict[str, Any]] = []

    common_facts: dict[str, Any] = {
        "checksum_validation": "NOT_VERIFIED",
    }
    verification_tag = _safe_sctp_int(sctp, "verification_tag")
    if verification_tag is not None:
        common_facts["verification_tag"] = verification_tag
    checksum = _safe_sctp_int(sctp, "checksum")
    if checksum is not None:
        common_facts["checksum_raw"] = checksum

    for diagnostic_index, diagnostic in enumerate(getattr(packet, "diagnostics", None) or []):
        code = diagnostic.get("code") if isinstance(diagnostic, dict) else getattr(diagnostic, "code", None)
        category = _SCTP_DIAGNOSTIC_CATEGORIES.get(str(code))
        if category is None:
            continue
        severity = diagnostic.get("severity") if isinstance(diagnostic, dict) else getattr(diagnostic, "severity", "warning")
        confidence = diagnostic.get("confidence") if isinstance(diagnostic, dict) else getattr(diagnostic, "confidence", "high")
        facts = dict(common_facts)
        facts["diagnostic_index"] = diagnostic_index
        findings.append(_sctp_finding(
            capture_id=capture_id, section_index=section_index, interface_id=interface_id,
            frames=[frame], rule_id=str(code), category=category,
            technical_alert=str(severity or "warning"),
            confidence=str(confidence or "high").upper(),
            capture_completeness=capture_completeness,
            evidence_kind="OBSERVED",
            relation_status="not_applicable",
            facts=facts,
        ))

    chunk_rules = {
        1: ("SCTP_INIT_OBSERVED", "association", "info"),
        2: ("SCTP_INIT_ACK_OBSERVED", "association", "info"),
        6: ("SCTP_ABORT_OBSERVED", "association", "warning"),
        7: ("SCTP_SHUTDOWN_OBSERVED", "association", "info"),
        8: ("SCTP_SHUTDOWN_ACK_OBSERVED", "association", "info"),
        14: ("SCTP_SHUTDOWN_COMPLETE_OBSERVED", "association", "info"),
        64: ("SCTP_IDATA_UNSUPPORTED", "unsupported", "info"),
    }
    for chunk_index, chunk in enumerate(sctp.get("chunks") or []):
        if not isinstance(chunk, dict):
            continue
        chunk_type = _safe_sctp_int(chunk, "type", 255)
        if chunk_type is None:
            continue
        rule: tuple[str, str, str] | None = None
        relation_status = "not_applicable"
        evidence_kind = "OBSERVED"
        if chunk.get("status") == "malformed":
            rule = ("SCTP_CHUNK_MALFORMED", "format", "warning")
        elif chunk_type == 0 and chunk.get("status") == "fragment":
            rule = ("SCTP_DATA_FRAGMENT_OBSERVED", "reassembly", "info")
            relation_status = "candidate"
        elif chunk_type == 3 and chunk.get("gap_blocks"):
            rule = ("SCTP_SACK_GAP_BLOCKS_OBSERVED", "delivery", "warning")
            relation_status = "candidate"
        elif chunk_type in chunk_rules:
            rule = chunk_rules[chunk_type]
        elif str(chunk.get("name", "")).startswith("Chunk-"):
            rule = ("SCTP_UNKNOWN_CHUNK_OBSERVED", "unsupported", "info")
        if rule is None:
            continue

        rule_id, category, alert = rule
        facts = dict(common_facts)
        facts.update({
            "chunk_index": chunk_index,
            "chunk_type": chunk_type,
            "chunk_name": str(chunk.get("name") or f"Chunk-{chunk_type}")[:32],
        })
        chunk_length = _safe_sctp_int(chunk, "length", 0xFFFF)
        if chunk_length is not None:
            facts["chunk_length"] = chunk_length
        if chunk_type in {1, 2}:
            for key, maximum in (
                ("initiate_tag", 0xFFFFFFFF),
                ("advertised_receiver_window", 0xFFFFFFFF),
                ("outbound_streams", 0xFFFF),
                ("inbound_streams", 0xFFFF),
                ("initial_tsn", 0xFFFFFFFF),
            ):
                value = _safe_sctp_int(chunk, key, maximum)
                if value is not None:
                    facts[key] = value
        elif chunk_type == 3:
            for key in ("cumulative_tsn_ack",):
                value = _safe_sctp_int(chunk, key)
                if value is not None:
                    facts[key] = value
            facts["gap_block_count"] = len(chunk.get("gap_blocks") or [])
            facts["duplicate_tsn_count"] = len(chunk.get("duplicate_tsns") or [])
            facts["gap_blocks"] = [
                [int(pair[0]), int(pair[1])]
                for pair in (chunk.get("gap_blocks") or [])[:MAX_TRANSPORT_EVIDENCE_FRAMES]
                if isinstance(pair, (list, tuple)) and len(pair) == 2
                and all(isinstance(item, int) and not isinstance(item, bool) for item in pair)
            ]
        elif chunk_type in {0, 64}:
            key_map = (
                ("tsn", 0xFFFFFFFF), ("stream_id", 0xFFFF),
                ("stream_sequence", 0xFFFF), ("message_id", 0xFFFFFFFF),
                ("ppid", 0xFFFFFFFF), ("data_length", 0xFFFF),
            )
            for key, maximum in key_map:
                value = _safe_sctp_int(chunk, key, maximum)
                if value is not None:
                    facts[key] = value
            for key in ("beginning", "ending", "unordered"):
                if key in chunk:
                    facts[key] = bool(chunk[key])
            if chunk_type == 64:
                facts["support_status"] = "UNSUPPORTED_INTERLEAVING"
        findings.append(_sctp_finding(
            capture_id=capture_id, section_index=section_index, interface_id=interface_id,
            frames=[frame], rule_id=rule_id, category=category,
            technical_alert=alert, confidence="HIGH",
            capture_completeness=capture_completeness,
            evidence_kind=evidence_kind, relation_status=relation_status, facts=facts,
        ))
    return findings


def project_sctp_reassembly_findings(
    sctp_analysis: dict[str, Any] | None,
    capture_id: str,
    section_index: int | None,
    interface_id: int | None,
    capture_completeness: str = "UNKNOWN",
) -> list[dict[str, Any]]:
    """Project association-level SCTP reassembly outcomes, with bounded frame evidence."""
    if not isinstance(sctp_analysis, dict):
        return []
    incomplete = sctp_analysis.get("incomplete_messages")
    if not isinstance(incomplete, list):
        return []

    findings: list[dict[str, Any]] = []
    inspected = incomplete[:MAX_SCTP_REASSEMBLY_FINDING_INPUTS]
    for item in inspected:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "")
        mapped = _SCTP_ASSOCIATION_FINDINGS.get(status)
        if mapped is None:
            # I-DATA is already represented by a packet-local observed Finding;
            # application-layer Diameter framing errors are not transport Findings.
            continue
        rule_id, category, alert, confidence = mapped
        frames: list[int] = []
        seen: set[int] = set()
        for value in item.get("frame_indices") or []:
            if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value in seen:
                continue
            seen.add(value)
            frames.append(value)
        frames.sort()
        if not frames:
            continue
        facts: dict[str, Any] = {"status": status}
        association_id = item.get("association_id")
        if isinstance(association_id, str) and association_id and len(association_id) <= 128:
            facts["association_id"] = association_id
        for key, maximum in (
            ("stream_id", 0xFFFF), ("stream_sequence", 0xFFFF),
            ("ppid", 0xFFFFFFFF),
        ):
            value = _safe_sctp_int(item, key, maximum)
            if value is not None:
                facts[key] = value
        findings.append(_sctp_finding(
            capture_id=capture_id, section_index=section_index, interface_id=interface_id,
            frames=frames, rule_id=rule_id, category=category,
            technical_alert=alert, confidence=confidence,
            capture_completeness=capture_completeness,
            evidence_kind="DERIVED", relation_status="candidate", facts=facts,
        ))
    input_truncated = len(incomplete) > len(inspected)
    sctp_analysis["transport_finding_projection"] = {
        "status": "truncated" if input_truncated else "complete",
        "input_count": len(incomplete),
        "inspected_input_count": len(inspected),
        "eligible_count": len(findings),
        "eligible_count_is_lower_bound": input_truncated,
        "returned_count": len(findings),
        "input_limit": MAX_SCTP_REASSEMBLY_FINDING_INPUTS,
    }
    return findings



def _safe_opaque_ref(value: Any, prefix: str) -> str | None:
    if not isinstance(value, str) or not value.startswith(prefix):
        return None
    digest = value[len(prefix):]
    if len(digest) != 24 or any(char not in "0123456789abcdef" for char in digest):
        return None
    return value


def _finite_nonnegative(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number) or number < 0:
        return None
    return int(number) if number.is_integer() else number


def project_rtp_stop_findings(
    media_lifecycle: dict[str, Any] | None,
    capture_completeness: str = "UNKNOWN",
) -> list[dict[str, Any]]:
    """Project only fully trusted RTP-stop candidates into transport-finding.v1.

    This is an additive local-report projection. Unknown, not_assessed and
    not_triggered assessments never become Findings. Identity uses only
    opaque lifecycle references; Call-ID, SIP tags and media endpoints are
    deliberately excluded.
    """
    if not isinstance(media_lifecycle, dict):
        return []
    if (
        media_lifecycle.get("schema_version") != "per_dialog_media_lifecycle.v1"
        or media_lifecycle.get("status") != "analyzed"
    ):
        return []

    scope = media_lifecycle.get("observation_scope")
    if not isinstance(scope, dict):
        return []
    capture_id = scope.get("capture_id")
    section_index = scope.get("section_index")
    interface_id = scope.get("interface_id")
    if (
        not isinstance(capture_id, str)
        or not capture_id
        or len(capture_id) > 256
        or isinstance(section_index, bool)
        or not isinstance(section_index, int)
        or section_index < 0
        or "interface_id" not in scope
        or (
            interface_id is not None
            and (
                isinstance(interface_id, bool)
                or not isinstance(interface_id, int)
                or interface_id < 0
            )
        )
    ):
        return []

    if capture_completeness not in {"FULL", "ONE_SIDE", "PARTIAL", "UNKNOWN"}:
        capture_completeness = "UNKNOWN"

    dialogs = media_lifecycle.get("dialogs")
    if not isinstance(dialogs, list):
        return []

    projected: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    eligible_count = 0
    assessment_input_truncated = False
    inspected_dialogs = dialogs[:2000]
    for dialog in inspected_dialogs:
        if not isinstance(dialog, dict) or dialog.get("association_status") != "DERIVED":
            continue
        dialog_ref = _safe_opaque_ref(dialog.get("dialog_ref"), "dialog-")
        if dialog_ref is None:
            continue
        assessments = dialog.get("rtp_stop_assessments")
        if not isinstance(assessments, list):
            continue

        dialog_eligible_count = 0
        dialog_returned_count = 0
        inspected_assessments = assessments[:64]
        dialog_assessments_truncated = len(assessments) > len(inspected_assessments)
        assessment_input_truncated = assessment_input_truncated or dialog_assessments_truncated
        for assessment in inspected_assessments:
            if not isinstance(assessment, dict):
                continue
            if assessment.get("status") != "candidate" or assessment.get("candidate") is not True:
                continue
            if assessment.get("evidence_kind") != "DERIVED":
                continue

            contract_ref = _safe_opaque_ref(assessment.get("contract_ref"), "media-contract-")
            media_section_ref = _safe_opaque_ref(
                assessment.get("media_section_ref"), "media-section-",
            )
            frame = assessment.get("last_rtp_frame")
            media_index = assessment.get("media_index")
            if (
                contract_ref is None
                or media_section_ref is None
                or isinstance(frame, bool)
                or not isinstance(frame, int)
                or frame < 1
                or isinstance(media_index, bool)
                or not isinstance(media_index, int)
                or not 0 <= media_index <= 65535
            ):
                continue

            identity = "|".join((
                capture_id,
                str(section_index),
                str(interface_id),
                dialog_ref,
                media_section_ref,
                contract_ref,
                RTP_STOP_FINDING_RULE_ID,
                "1",
            ))
            finding_id = sha256(identity.encode("utf-8")).hexdigest()[:24]
            if finding_id in seen_ids:
                continue
            seen_ids.add(finding_id)
            eligible_count += 1
            dialog_eligible_count += 1
            if len(projected) >= MAX_RTP_STOP_FINDINGS:
                continue

            facts: dict[str, Any] = {
                "status": "candidate",
                "dialog_ref": dialog_ref,
                "contract_ref": contract_ref,
                "media_section_ref": media_section_ref,
                "media_index": media_index,
                "interpretation": "rtp_not_observed_within_validated_continuous_media_policy",
            }
            for source_key in ("last_rtp_timestamp", "quiet_interval_ms", "max_silence_ms"):
                value = _finite_nonnegative(assessment.get(source_key))
                if value is not None:
                    facts[source_key] = value

            projected.append({
                "schema_version": TRANSPORT_FINDING_SCHEMA_VERSION,
                "layer": "L5",
                "finding_id": finding_id,
                "rule_id": RTP_STOP_FINDING_RULE_ID,
                "rule_version": 1,
                "protocol": "RTP",
                "category": "media_activity",
                "technical_alert": "warning",
                "business_severity": "UNKNOWN",
                "confidence": "LOW",
                "capture_completeness": capture_completeness,
                "evidence_kind": "DERIVED",
                "relation_status": "candidate",
                "scope": {
                    "capture_id": capture_id,
                    "section_index": section_index,
                    "interface_id": interface_id,
                    "dialog_ref": dialog_ref,
                    "media_section_ref": media_section_ref,
                },
                "evidence_refs": [{
                    "type": "frame",
                    "frame": frame,
                    "capture_id": capture_id,
                    "section_index": section_index,
                    "interface_id": interface_id,
                }],
                "evidence_total_count": 1,
                "evidence_truncated": False,
                "facts": facts,
            })
            dialog_returned_count += 1

        dialog["transport_finding_projection"] = {
            "status": "truncated"
            if (
                dialog_returned_count < dialog_eligible_count
                or dialog_assessments_truncated
            ) else "complete",
            "eligible_count": dialog_eligible_count,
            "eligible_count_is_lower_bound": dialog_assessments_truncated,
            "input_assessment_count": len(assessments),
            "inspected_assessment_count": len(inspected_assessments),
            "returned_count": dialog_returned_count,
            "global_limit": MAX_RTP_STOP_FINDINGS,
            "assessment_limit": 64,
        }

    dialogs_truncated = len(dialogs) > len(inspected_dialogs)
    media_lifecycle["transport_finding_projection"] = {
        "status": "truncated"
        if (
            eligible_count > len(projected)
            or dialogs_truncated
            or assessment_input_truncated
        ) else "complete",
        "eligible_count": eligible_count,
        "eligible_count_is_lower_bound": dialogs_truncated or assessment_input_truncated,
        "assessment_input_truncated": assessment_input_truncated,
        "inspected_dialog_count": len(inspected_dialogs),
        "input_dialog_count": len(dialogs),
        "returned_count": len(projected),
        "finding_limit": MAX_RTP_STOP_FINDINGS,
        "dialog_limit": 2000,
        "assessment_limit_per_dialog": 64,
    }
    return projected
