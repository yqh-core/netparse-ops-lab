from __future__ import annotations

from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
import json
from typing import Any


_MAX_CANDIDATE_EDGES = 2000
_MAX_TRANSACTION_FRAME_PREVIEW = 64
_MAX_EVIDENCE_REFS_PER_MESSAGE_TYPE = 16
_MAX_TOTAL_CANDIDATE_EVIDENCE_REFS = 40000
_IDENTITY_FIELD_NAMES = ("call_id", "via_branch", "via_sent_by", "cseq_number", "cseq_method")


def _fingerprint(value: Any) -> str:
    return sha256(str(value).encode("utf-8", errors="replace")).hexdigest()[:16]


def _identity_key(transaction: dict[str, Any]) -> tuple[str, str, str, int, str] | None:
    """Return the exact five-field SIP transaction identity only when complete."""
    if transaction.get("correlation_quality") != "strong":
        return None
    call_id = transaction.get("call_id")
    via_branch = transaction.get("via_branch")
    via_sent_by = transaction.get("via_sent_by")
    cseq_number = transaction.get("cseq_number")
    cseq_method = transaction.get("method")
    if not all(isinstance(value, str) and value.strip() for value in (
        call_id, via_branch, via_sent_by, cseq_method,
    )):
        return None
    if isinstance(cseq_number, bool) or not isinstance(cseq_number, int) or cseq_number < 0:
        return None
    return (
        call_id.strip(), via_branch.strip(), via_sent_by.strip(),
        cseq_number, cseq_method.strip().upper(),
    )


def _scope_analyses(communication: Any):
    if not isinstance(communication, dict):
        return
    scoped = communication.get("observations")
    if communication.get("status") == "scope_partitioned" and isinstance(scoped, list):
        for item in scoped:
            if isinstance(item, dict) and isinstance(item.get("analysis"), dict):
                yield item["analysis"]
        return
    yield communication


def _context(report: dict[str, Any]) -> dict[str, Any]:
    observation = report.get("capture_observation")
    if not isinstance(observation, dict):
        return {}
    value = observation.get("observation_context") or {}
    if not isinstance(value, dict):
        return {}
    capture_context = value.get("capture_context")
    return capture_context if isinstance(capture_context, dict) else {}


def _transaction_evidence(
    report: dict[str, Any],
    communication: dict[str, Any],
    transaction: dict[str, Any],
    observation_index: int,
) -> dict[str, Any] | None:
    observation = report.get("capture_observation") or {}
    context = _context(report)
    identity = communication.get("observation_scope") or {}
    if not isinstance(identity, dict):
        identity = {}
    sip = communication.get("sip") or {}
    messages = sip.get("messages") or []
    if not isinstance(messages, list):
        return None

    target_frames = {
        int(frame)
        for name in ("request_frames", "response_frames")
        for frame in (transaction.get(name) or [])
        if isinstance(frame, int) and not isinstance(frame, bool)
    }
    if not target_frames:
        return None

    # Keep request and response provenance visible even for retransmission-heavy
    # transactions, while enforcing a strict per-side preview bound.
    refs_by_type: dict[str, dict[tuple[Any, ...], dict[str, Any]]] = {
        "request": {},
        "response": {},
    }
    refs_observed = 0
    refs_truncated = False
    for message in messages:
        if not isinstance(message, dict):
            continue
        message_type = message.get("message_type")
        if message_type not in refs_by_type:
            # The legacy SIP report projection intentionally exposes a compact
            # display label instead of all parser-internal message fields.
            # Request labels are method tokens (e.g. OPTIONS); response labels
            # are rendered as "SIP/<status> <reason>" by _message_label().
            label = message.get("message")
            if isinstance(label, str) and label.startswith("SIP/"):
                message_type = "response"
            elif isinstance(label, str) and label.strip():
                message_type = "request"
            else:
                continue
        try:
            message_frame = int(message.get("frame"))
        except (TypeError, ValueError):
            continue
        if message_frame not in target_frames:
            continue
        locations = message.get("evidence_locations")
        if not isinstance(locations, list) or not locations:
            continue
        for location in locations[:256]:
            if not isinstance(location, dict):
                continue
            frame = location.get("frame")
            if not isinstance(frame, int) or isinstance(frame, bool):
                continue
            refs_observed += 1
            key = (
                message_frame, frame,
                location.get("section_index", identity.get("section_index")),
                location.get("interface_id", identity.get("interface_id")),
            )
            per_type = refs_by_type[message_type]
            if key in per_type:
                continue
            if len(per_type) >= _MAX_EVIDENCE_REFS_PER_MESSAGE_TYPE:
                refs_truncated = True
                continue
            per_type[key] = {
                "message_type": message_type,
                "message_frame": message_frame,
                "frame": frame,
                "section_index": key[2],
                "interface_id": key[3],
                "transport": location.get("transport") or message.get("transport"),
                "source_ip": location.get("source_ip"),
                "destination_ip": location.get("destination_ip"),
                "source_port": location.get("source_port"),
                "destination_port": location.get("destination_port"),
            }

    evidence_refs = []
    for message_type in ("request", "response"):
        ordered = [
            refs_by_type[message_type][key]
            for key in sorted(
                refs_by_type[message_type],
                key=lambda item: (
                    item[0], item[1],
                    -1 if item[2] is None else int(item[2]),
                    -1 if item[3] is None else int(item[3]),
                ),
            )
        ]
        evidence_refs.extend(ordered)
    if not evidence_refs:
        return None

    request_frames = [
        int(frame) for frame in (transaction.get("request_frames") or [])
        if isinstance(frame, int) and not isinstance(frame, bool)
    ]
    response_frames = [
        int(frame) for frame in (transaction.get("response_frames") or [])
        if isinstance(frame, int) and not isinstance(frame, bool)
    ]
    capture_sha = observation.get("input_sha256") or report.get("capture_sha256")
    return {
        "observation_index": observation_index,
        "capture_id": observation.get("capture_id"),
        "input_sha256": capture_sha,
        "capture_point": report.get("capture_point") or context.get("capture_point"),
        "capture_point_source": (observation.get("observation_context") or {}).get("capture_point_source"),
        "capture_role": report.get("capture_role") or context.get("sensor_role") or "unknown",
        "sensor_id": context.get("sensor_id"),
        "sensor_role": context.get("sensor_role"),
        "observation_id": context.get("observation_id"),
        "section_index": identity.get("section_index"),
        "interface_id": identity.get("interface_id"),
        "local_transaction_state": transaction.get("state"),
        "correlation_quality": transaction.get("correlation_quality"),
        "request_frames": request_frames[:_MAX_TRANSACTION_FRAME_PREVIEW],
        "request_frame_count": len(request_frames),
        "request_frames_truncated": len(request_frames) > _MAX_TRANSACTION_FRAME_PREVIEW,
        "response_frames": response_frames[:_MAX_TRANSACTION_FRAME_PREVIEW],
        "response_frame_count": len(response_frames),
        "response_frames_truncated": len(response_frames) > _MAX_TRANSACTION_FRAME_PREVIEW,
        "evidence_refs": evidence_refs,
        "evidence_refs_count": len(evidence_refs),
        "evidence_refs_observed": refs_observed,
        "evidence_refs_truncated": refs_truncated,
    }

def _duplicate_uploads_have_distinct_scope(left: dict[str, Any], right: dict[str, Any]) -> bool:
    """Identical file bytes alone do not establish two independent observations."""
    if not left.get("input_sha256") or left.get("input_sha256") != right.get("input_sha256"):
        return True
    left_sensor, right_sensor = left.get("sensor_id"), right.get("sensor_id")
    if left_sensor and right_sensor and left_sensor != right_sensor:
        return True
    left_observation, right_observation = left.get("observation_id"), right.get("observation_id")
    if left_observation and right_observation and left_observation != right_observation:
        return True
    return False


def _public_identity_basis(key: tuple[str, str, str, int, str]) -> dict[str, Any]:
    # Do not repeat raw Call-ID, Via sent-by or branch values in the new projection.
    return {
        "call_id_fingerprint": _fingerprint(key[0]),
        "via_branch_fingerprint": _fingerprint(key[1]),
        "via_sent_by_fingerprint": _fingerprint(key[2]),
        "cseq_number": key[3],
        "cseq_method": key[4],
        "match": "exact_all_five_fields",
    }


def _make_edge(
    key: tuple[str, str, str, int, str],
    left: dict[str, Any],
    right: dict[str, Any],
) -> dict[str, Any]:
    edge_material = [
        _fingerprint(key[0]), _fingerprint(key[1]), _fingerprint(key[2]),
        key[3], key[4], left["observation_index"], right["observation_index"],
        left.get("capture_id"), right.get("capture_id"),
    ]
    edge_id = "siptx-" + sha256(
        json.dumps(edge_material, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()[:20]
    return {
        "edge_id": edge_id,
        "schema_version": "sip-transaction-correlation-1",
        "entity_type": "sip_transaction",
        "method": "sip_transaction_exact_identity",
        "status": "candidate",
        "confidence": "medium",
        "identity_basis": _public_identity_basis(key),
        "left": {
            "observation_index": left["observation_index"],
            "capture_id": left.get("capture_id"),
            "capture_point": left.get("capture_point"),
            "capture_point_source": left.get("capture_point_source"),
            "capture_role": left.get("capture_role"),
            "sensor_id": left.get("sensor_id"),
            "sensor_role": left.get("sensor_role"),
            "observation_id": left.get("observation_id"),
            "section_index": left.get("section_index"),
            "interface_id": left.get("interface_id"),
            "local_transaction_state": left.get("local_transaction_state"),
            "request_frames": left.get("request_frames", []),
            "request_frame_count": left.get("request_frame_count", 0),
            "request_frames_truncated": left.get("request_frames_truncated", False),
            "response_frames": left.get("response_frames", []),
            "response_frame_count": left.get("response_frame_count", 0),
            "response_frames_truncated": left.get("response_frames_truncated", False),
            "evidence_refs": left["evidence_refs"],
            "evidence_refs_count": left.get("evidence_refs_count", len(left["evidence_refs"])),
            "evidence_refs_observed": left.get("evidence_refs_observed", len(left["evidence_refs"])),
            "evidence_refs_truncated": left.get("evidence_refs_truncated", False),
        },
        "right": {
            "observation_index": right["observation_index"],
            "capture_id": right.get("capture_id"),
            "capture_point": right.get("capture_point"),
            "capture_point_source": right.get("capture_point_source"),
            "capture_role": right.get("capture_role"),
            "sensor_id": right.get("sensor_id"),
            "sensor_role": right.get("sensor_role"),
            "observation_id": right.get("observation_id"),
            "section_index": right.get("section_index"),
            "interface_id": right.get("interface_id"),
            "local_transaction_state": right.get("local_transaction_state"),
            "request_frames": right.get("request_frames", []),
            "request_frame_count": right.get("request_frame_count", 0),
            "request_frames_truncated": right.get("request_frames_truncated", False),
            "response_frames": right.get("response_frames", []),
            "response_frame_count": right.get("response_frame_count", 0),
            "response_frames_truncated": right.get("response_frames_truncated", False),
            "evidence_refs": right["evidence_refs"],
            "evidence_refs_count": right.get("evidence_refs_count", len(right["evidence_refs"])),
            "evidence_refs_observed": right.get("evidence_refs_observed", len(right["evidence_refs"])),
            "evidence_refs_truncated": right.get("evidence_refs_truncated", False),
        },
        "time_comparability": {
            "status": "NOT_COMPARABLE",
            "reason_codes": ["CLOCK_ALIGNMENT_NOT_PERFORMED_IN_B1"],
            "normalized_time_order": None,
            "delay_seconds": None,
            "jitter_seconds": None,
        },
        "limitations": [
            "Exact SIP transaction identity is a candidate association, not proof of a network path or a confirmed end-to-end call.",
            "Capture timestamps are not compared or normalized in D2.4.3-B1.",
            "A frame observed at one point and absent at another is not, by itself, proof of packet loss.",
            "The candidate does not prove endpoint processing, media playback or a physical sensor path.",
        ],
        "rule_version": "d2.4.3-b1",
    }


def build_sip_transaction_correlations(capture_reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Build additive, candidate-only SIP transaction edges across batch observations.

    This function never mutates per-capture reports and never compares timestamps.
    It accepts only the exact five-field identity and only local strong transactions.
    """
    groups: dict[tuple[str, str, str, int, str], list[dict[str, Any]]] = defaultdict(list)
    skipped = Counter()

    for observation_index, report in enumerate(capture_reports):
        communication = report.get("communication_analysis") if isinstance(report, dict) else None
        found_any = False
        for scoped_analysis in _scope_analyses(communication) or ():
            if not isinstance(scoped_analysis, dict):
                continue
            for transaction in (scoped_analysis.get("sip") or {}).get("transactions", []):
                if not isinstance(transaction, dict):
                    continue
                key = _identity_key(transaction)
                if key is None:
                    skipped["identity_incomplete_or_not_strong"] += 1
                    continue
                evidence = _transaction_evidence(report, scoped_analysis, transaction, observation_index)
                if evidence is None:
                    skipped["missing_original_frame_evidence"] += 1
                    continue
                groups[key].append(evidence)
                found_any = True
        if not found_any:
            skipped["capture_observations_without_eligible_sip_transactions"] += 1

    edges = []
    ambiguous_groups = 0
    emitted_evidence_refs = 0
    for key, entries in sorted(groups.items(), key=lambda item: (
        _fingerprint(item[0][0]), _fingerprint(item[0][1]),
        _fingerprint(item[0][2]), item[0][3], item[0][4],
    )):
        by_observation: dict[int, list[dict[str, Any]]] = defaultdict(list)
        for entry in entries:
            by_observation[int(entry["observation_index"])].append(entry)
        ambiguous = {index for index, owners in by_observation.items() if len(owners) != 1}
        if ambiguous:
            ambiguous_groups += 1
            skipped["ambiguous_identity_within_capture_observation"] += len(ambiguous)
        eligible = [
            owners[0] for index, owners in sorted(by_observation.items())
            if index not in ambiguous
        ]
        if len(eligible) < 2:
            continue
        for left, right in combinations(eligible, 2):
            if not _duplicate_uploads_have_distinct_scope(left, right):
                skipped["same_content_without_distinct_sensor_or_observation_id"] += 1
                continue
            if len(edges) >= _MAX_CANDIDATE_EDGES:
                skipped["candidate_edge_output_limit"] += 1
                continue
            edge_evidence_refs = len(left["evidence_refs"]) + len(right["evidence_refs"])
            if emitted_evidence_refs + edge_evidence_refs > _MAX_TOTAL_CANDIDATE_EVIDENCE_REFS:
                skipped["candidate_evidence_output_limit"] += 1
                continue
            if int(left["observation_index"]) > int(right["observation_index"]):
                left, right = right, left
            edges.append(_make_edge(key, left, right))
            emitted_evidence_refs += edge_evidence_refs

    edges.sort(key=lambda item: (
        item["left"]["observation_index"], item["right"]["observation_index"],
        item["edge_id"],
    ))
    return {
        "schema_version": "sip-transaction-correlation-1",
        "status": "candidate_edges_only",
        "edge_count": len(edges),
        "ambiguous_identity_group_count": ambiguous_groups,
        "edges": edges,
        "emitted_evidence_ref_count": emitted_evidence_refs,
        "output_limits": {
            "candidate_edges": _MAX_CANDIDATE_EDGES,
            "evidence_refs_per_message_type_per_observation": _MAX_EVIDENCE_REFS_PER_MESSAGE_TYPE,
            "transaction_frame_preview": _MAX_TRANSACTION_FRAME_PREVIEW,
            "total_candidate_evidence_refs": _MAX_TOTAL_CANDIDATE_EVIDENCE_REFS,
        },
        "skipped_counts": dict(sorted(skipped.items())),
        "limitations": [
            "Only exact five-field SIP transaction identity with local strong correlation quality is eligible.",
            "One transaction owner per capture observation is required; duplicate scope ownership is treated as ambiguous.",
            "Identical file content is not treated as an independent observation unless explicit sensor_id or observation_id values differ.",
            "Per-capture REGISTER, transaction, Dialog, SDP and media facts remain independent and are not mutated.",
            "All edges remain candidate-only; no clock normalization, cross-point time order, delay, jitter or packet-loss inference is performed.",
            "This projection does not replace or change the existing TCP multi-point correlator.",
        ],
    }
