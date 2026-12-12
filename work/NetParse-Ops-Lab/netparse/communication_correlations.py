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
        for scoped_analysis in _dialog_scope_analyses(report) or ():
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
            if not _dialog_uploads_are_distinct(left, right):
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


from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
from typing import Any
import json


def _dialog_scope_analyses(report: dict[str, Any]):
    communication = report.get("communication_analysis") or {}
    if not isinstance(communication, dict):
        return
    if communication.get("status") == "scope_partitioned":
        for observation in communication.get("observations") or []:
            if not isinstance(observation, dict):
                continue
            analysis = observation.get("analysis")
            if isinstance(analysis, dict):
                yield analysis
        return
    yield communication


def _dialog_uploads_are_distinct(left: dict[str, Any], right: dict[str, Any]) -> bool:
    left_hash = left.get("input_sha256")
    right_hash = right.get("input_sha256")
    if not left_hash or not right_hash or left_hash != right_hash:
        return True
    left_sensor = left.get("sensor_id")
    right_sensor = right.get("sensor_id")
    if left_sensor and right_sensor and left_sensor != right_sensor:
        return True
    left_observation = left.get("observation_id")
    right_observation = right.get("observation_id")
    return bool(left_observation and right_observation and left_observation != right_observation)


_MAX_DIALOG_EVIDENCE_REFS_PER_OBSERVATION = 256
_MAX_DIALOG_MESSAGE_PREVIEW = 32


def _dialog_root_transaction(
    messages: list[dict[str, Any]],
    call_id: str,
    initiating_tag: str,
    initial_invite_frame: Any,
) -> tuple[tuple[str, str, str, int, str] | None, str | None]:
    """Prove a unique initial INVITE transaction root for a local Dialog.

    Retransmitted INVITE messages share the existing five-field transaction
    identity and count as one root. Missing identity fields are not guessed.
    """
    roots: dict[tuple[str, str, str, int, str], set[int]] = defaultdict(set)
    incomplete_root_seen = False
    for message in messages:
        if not isinstance(message, dict):
            continue
        if message.get("call_id") != call_id or message.get("from_tag") != initiating_tag:
            continue
        if message.get("to_tag"):
            continue
        label = message.get("message")
        cseq = message.get("cseq")
        cseq = cseq if isinstance(cseq, dict) else {}
        method = cseq.get("method") or message.get("method") or label
        if not isinstance(method, str) or method.strip().upper() != "INVITE":
            continue

        via_branch = message.get("via_branch")
        via_sent_by = message.get("via_sent_by")
        cseq_number = cseq.get("number", message.get("cseq_number"))
        try:
            cseq_number = int(cseq_number) if not isinstance(cseq_number, bool) else -1
        except (TypeError, ValueError):
            cseq_number = -1
        if (
            not isinstance(call_id, str) or not call_id.strip()
            or not isinstance(via_branch, str) or not via_branch.strip()
            or not isinstance(via_sent_by, str) or not via_sent_by.strip()
            or cseq_number < 0
        ):
            incomplete_root_seen = True
            continue
        key = (
            call_id.strip(), via_branch.strip(), via_sent_by.strip(),
            cseq_number, "INVITE",
        )
        frame = message.get("frame")
        if isinstance(frame, int) and not isinstance(frame, bool):
            roots[key].add(frame)

    if incomplete_root_seen:
        return None, "initial_invite_root_identity_incomplete"
    if not roots:
        return None, "initial_invite_root_not_found"
    if len(roots) != 1:
        return None, "initial_invite_root_ambiguous"
    root_key = next(iter(roots))
    frames = roots[root_key]
    try:
        expected_frame = int(initial_invite_frame)
    except (TypeError, ValueError):
        return None, "initial_invite_root_frame_missing"
    if expected_frame not in frames:
        return None, "initial_invite_root_frame_mismatch"
    return root_key, None


def _dialog_evidence(
    report: dict[str, Any],
    communication: dict[str, Any],
    call_group: dict[str, Any],
    dialog: dict[str, Any],
    observation_index: int,
) -> tuple[dict[str, Any] | None, str | None]:
    call_id = call_group.get("call_id")
    initiating_tag = dialog.get("initiating_tag")
    responding_tag = dialog.get("responding_tag")
    if not all(isinstance(value, str) and value.strip() for value in (
        call_id, initiating_tag, responding_tag,
    )):
        return None, "dialog_identity_incomplete"
    if dialog.get("tag_role_source") != "initial_invite_from_to_tags":
        return None, "dialog_tag_role_not_from_initial_invite"
    if dialog.get("tag_role_confidence") != "high":
        return None, "dialog_tag_role_not_high_confidence"

    sip = communication.get("sip") or {}
    messages = sip.get("messages") or []
    if not isinstance(messages, list):
        return None, "sip_message_projection_missing"
    root_key, root_error = _dialog_root_transaction(
        messages, call_id, initiating_tag, dialog.get("initial_invite_frame")
    )
    if root_error:
        return None, root_error

    timeline = dialog.get("timeline")
    if not isinstance(timeline, list) or not timeline:
        return None, "dialog_timeline_missing"

    messages_by_frame: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for message in messages:
        if not isinstance(message, dict):
            continue
        frame = message.get("frame")
        if isinstance(frame, int) and not isinstance(frame, bool):
            messages_by_frame[frame].append(message)

    scope = communication.get("observation_scope") or {}
    if not isinstance(scope, dict):
        scope = {}
    identity_frames: set[int] = set()
    evidence_refs_by_key: dict[tuple[Any, ...], dict[str, Any]] = {}
    evidence_refs_observed = 0
    message_preview = []
    missing_message_evidence = 0

    for event in timeline:
        if not isinstance(event, dict):
            continue
        frame = event.get("frame")
        if not isinstance(frame, int) or isinstance(frame, bool):
            missing_message_evidence += 1
            continue
        frame_messages = messages_by_frame.get(frame, [])
        event_from_tag = event.get("from_tag")
        event_to_tag = event.get("to_tag")
        event_cseq = event.get("cseq")
        matching = []
        for message in frame_messages:
            if message.get("call_id") != call_id:
                continue
            if event_from_tag is not None and message.get("from_tag") != event_from_tag:
                continue
            if event_to_tag is not None and message.get("to_tag") != event_to_tag:
                continue
            if isinstance(event_cseq, dict) and message.get("cseq") != event_cseq:
                continue
            matching.append(message)
        if not matching:
            missing_message_evidence += 1
            continue

        locations_for_event = []
        for message in matching:
            locations = message.get("evidence_locations")
            if not isinstance(locations, list) or not locations:
                continue
            for location in locations[:256]:
                if not isinstance(location, dict):
                    continue
                contributing_frame = location.get("frame")
                if not isinstance(contributing_frame, int) or isinstance(contributing_frame, bool):
                    continue
                section_index = location.get("section_index", scope.get("section_index"))
                interface_id = location.get("interface_id", scope.get("interface_id"))
                if (
                    scope.get("section_index") is not None
                    and section_index is not None
                    and section_index != scope.get("section_index")
                ):
                    continue
                if (
                    scope.get("interface_id") is not None
                    and interface_id is not None
                    and interface_id != scope.get("interface_id")
                ):
                    continue
                message_label = message.get("message")
                message_type = "response" if (
                    isinstance(message_label, str) and message_label.startswith("SIP/")
                ) else "request"
                ref = {
                    "message_type": message_type,
                    "message_frame": frame,
                    "frame": contributing_frame,
                    "section_index": section_index,
                    "interface_id": interface_id,
                    "transport": location.get("transport") or message.get("transport"),
                    "source_ip": location.get("source_ip"),
                    "destination_ip": location.get("destination_ip"),
                    "source_port": location.get("source_port"),
                    "destination_port": location.get("destination_port"),
                    "direction": location.get("direction"),
                }
                key = (
                    frame, contributing_frame, section_index, interface_id,
                    ref["transport"], ref["source_ip"], ref["destination_ip"],
                    ref["source_port"], ref["destination_port"],
                )
                locations_for_event.append((key, ref))
        if not locations_for_event:
            missing_message_evidence += 1
            continue
        identity_frames.add(frame)
        message_label = event.get("message")
        if len(message_preview) < _MAX_DIALOG_MESSAGE_PREVIEW:
            message_preview.append({
                "frame": frame,
                "message_type": (
                    "response" if isinstance(message_label, str) and message_label.startswith("SIP/")
                    else "request"
                ),
                "label": message_label if isinstance(message_label, str) else "unknown",
            })
        for key, ref in locations_for_event:
            evidence_refs_observed += 1
            evidence_refs_by_key.setdefault(key, ref)

    if missing_message_evidence:
        return None, "dialog_message_original_frame_evidence_missing"
    if not evidence_refs_by_key:
        return None, "dialog_original_frame_evidence_missing"
    try:
        root_frame = int(dialog.get("initial_invite_frame"))
    except (TypeError, ValueError):
        return None, "initial_invite_root_frame_missing"
    if root_frame not in identity_frames:
        return None, "initial_invite_root_not_in_dialog_timeline"

    ordered_refs = [
        evidence_refs_by_key[key]
        for key in sorted(
            evidence_refs_by_key,
            key=lambda item: (
                item[0], item[1],
                "" if item[2] is None else str(item[2]),
                "" if item[3] is None else str(item[3]),
                str(item[4]), str(item[5]), str(item[6]),
                "" if item[7] is None else str(item[7]),
                "" if item[8] is None else str(item[8]),
            ),
        )
    ]
    truncated = len(ordered_refs) > _MAX_DIALOG_EVIDENCE_REFS_PER_OBSERVATION
    evidence_refs = ordered_refs[:_MAX_DIALOG_EVIDENCE_REFS_PER_OBSERVATION]
    observation = report.get("capture_observation") or {}
    if not isinstance(observation, dict):
        observation = {}
    try:
        context = _context(report)
    except (AttributeError, KeyError, TypeError, ValueError):
        context = {}
    if not isinstance(context, dict):
        context = {}
    observation_context = observation.get("observation_context")
    observation_context = observation_context if isinstance(observation_context, dict) else {}
    nested_context = observation_context.get("capture_context")
    nested_context = nested_context if isinstance(nested_context, dict) else {}
    input_sha256 = (
        observation.get("input_sha256")
        or observation.get("capture_sha256")
        or observation.get("content_sha256")
        or report.get("capture_sha256")
        or context.get("input_sha256")
    )
    return {
        "observation_index": observation_index,
        "capture_id": observation.get("capture_id"),
        "input_sha256": input_sha256,
        "capture_point": report.get("capture_point") or context.get("capture_point") or nested_context.get("capture_point"),
        "capture_point_source": observation_context.get("capture_point_source"),
        "capture_role": report.get("capture_role") or context.get("sensor_role") or nested_context.get("sensor_role") or "unknown",
        "sensor_id": context.get("sensor_id") or nested_context.get("sensor_id"),
        "sensor_role": context.get("sensor_role") or nested_context.get("sensor_role"),
        "observation_id": context.get("observation_id") or nested_context.get("observation_id"),
        "section_index": scope.get("section_index"),
        "interface_id": scope.get("interface_id"),
        "dialog_state": dialog.get("state"),
        "dialog_message_count": dialog.get("message_count", len(timeline)),
        "initial_invite_frame": root_frame,
        "root_transaction_fingerprint": sha256(repr(root_key).encode("utf-8")).hexdigest(),
        "message_preview": message_preview,
        "message_preview_truncated": len(timeline) > _MAX_DIALOG_MESSAGE_PREVIEW,
        "evidence_refs": evidence_refs,
        "evidence_refs_count": len(evidence_refs),
        "evidence_refs_observed": evidence_refs_observed,
        "evidence_refs_truncated": truncated,
        "dialog_timeline_count": len(timeline),
    }, None


def _make_dialog_edge(
    key: tuple[str, str, str],
    left: dict[str, Any],
    right: dict[str, Any],
) -> dict[str, Any]:
    identity_fingerprints = [_fingerprint(value) for value in key]
    edge_material = [
        *identity_fingerprints,
        left["observation_index"], right["observation_index"],
        left.get("capture_id"), right.get("capture_id"),
        left.get("sensor_id"), right.get("sensor_id"),
        left.get("observation_id"), right.get("observation_id"),
        left.get("section_index"), left.get("interface_id"),
        right.get("section_index"), right.get("interface_id"),
    ]
    edge_id = "sipdlg-" + sha256(
        json.dumps(edge_material, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()[:20]

    def side(entry: dict[str, Any]) -> dict[str, Any]:
        return {
            "observation_index": entry["observation_index"],
            "capture_id": entry.get("capture_id"),
            "capture_point": entry.get("capture_point"),
            "capture_point_source": entry.get("capture_point_source"),
            "capture_role": entry.get("capture_role"),
            "sensor_id": entry.get("sensor_id"),
            "sensor_role": entry.get("sensor_role"),
            "observation_id": entry.get("observation_id"),
            "section_index": entry.get("section_index"),
            "interface_id": entry.get("interface_id"),
            "dialog_state": entry.get("dialog_state"),
            "dialog_message_count": entry.get("dialog_message_count"),
            "initial_invite_frame": entry.get("initial_invite_frame"),
            "root_transaction_fingerprint": entry.get("root_transaction_fingerprint"),
            "message_preview": entry.get("message_preview", []),
            "message_preview_truncated": entry.get("message_preview_truncated", False),
            "evidence_refs": entry.get("evidence_refs", []),
            "evidence_refs_count": entry.get("evidence_refs_count", 0),
            "evidence_refs_observed": entry.get("evidence_refs_observed", 0),
            "evidence_refs_truncated": entry.get("evidence_refs_truncated", False),
            "dialog_timeline_count": entry.get("dialog_timeline_count", 0),
        }

    return {
        "edge_id": edge_id,
        "schema_version": "sip-dialog-correlation-1",
        "entity_type": "sip_dialog",
        "method": "exact_dialog_identity",
        "status": "candidate",
        "confidence": "medium",
        "identity_basis": {
            "call_id_fingerprint": identity_fingerprints[0],
            "initiating_tag_fingerprint": identity_fingerprints[1],
            "responding_tag_fingerprint": identity_fingerprints[2],
            "match": "exact_call_id_and_initiating_responding_tags",
            "fork_branch_isolated_by_responding_tag": True,
        },
        "left": side(left),
        "right": side(right),
        "time_comparability": {
            "status": "NOT_COMPARABLE",
            "reason_codes": ["CLOCK_ALIGNMENT_NOT_PERFORMED_IN_B2"],
            "normalized_time_order": None,
            "delay_seconds": None,
            "jitter_seconds": None,
        },
        "limitations": [
            "Exact SIP Dialog identity is a candidate association, not proof of a network path or a confirmed end-to-end call.",
            "Only a unique initial INVITE root transaction with high-confidence local tag roles is eligible.",
            "All emitted SIP message evidence is limited to captured message frames and their contributing transport frames.",
            "Capture timestamps are not compared or normalized in D2.4.3-B2.",
            "B2BUA rewritten Call-ID/tag legs are not heuristically merged.",
            "A frame observed at one point and absent at another is not, by itself, proof of packet loss or endpoint failure.",
        ],
        "rule_version": "d2.4.3-b2-a",
    }


def build_sip_dialog_correlations(capture_reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Build bounded, candidate-only SIP Dialog/fork edges across batch observations.

    The function is opt-in, does not mutate per-capture reports and does not
    compare capture timestamps. Only exact Dialog tag identity with a unique
    initial INVITE transaction root and original-frame evidence is eligible.
    """
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    skipped = Counter()
    for observation_index, report in enumerate(capture_reports):
        if not isinstance(report, dict):
            skipped["invalid_capture_report"] += 1
            continue
        communication = report.get("communication_analysis")
        found_any = False
        for scoped_analysis in _scope_analyses(communication) or ():
            if not isinstance(scoped_analysis, dict):
                continue
            sip = scoped_analysis.get("sip") or {}
            calls = sip.get("calls") or {}
            call_groups = calls.get("groups") or []
            if not isinstance(call_groups, list):
                continue
            for call_group in call_groups:
                if not isinstance(call_group, dict):
                    continue
                call_id = call_group.get("call_id")
                dialogs = call_group.get("dialogs") or []
                if not isinstance(dialogs, list):
                    continue
                for dialog in dialogs:
                    if not isinstance(dialog, dict):
                        continue
                    if dialog.get("tag_role_source") != "initial_invite_from_to_tags":
                        skipped["dialog_tag_role_not_from_initial_invite"] += 1
                        continue
                    if dialog.get("tag_role_confidence") != "high":
                        skipped["dialog_tag_role_not_high_confidence"] += 1
                        continue
                    key_values = (call_id, dialog.get("initiating_tag"), dialog.get("responding_tag"))
                    if not all(isinstance(value, str) and value.strip() for value in key_values):
                        skipped["dialog_identity_incomplete"] += 1
                        continue
                    key = (key_values[0], key_values[1], key_values[2])
                    evidence, reason = _dialog_evidence(
                        report, scoped_analysis, call_group, dialog, observation_index
                    )
                    if evidence is None:
                        skipped[reason or "dialog_evidence_unavailable"] += 1
                        continue
                    groups[key].append(evidence)
                    found_any = True
        if not found_any:
            skipped["capture_observations_without_eligible_sip_dialogs"] += 1

    edges = []
    ambiguous_groups = 0
    emitted_evidence_refs = 0
    for key, entries in sorted(
        groups.items(),
        key=lambda item: tuple(_fingerprint(value) for value in item[0]),
    ):
        by_observation: dict[int, list[dict[str, Any]]] = defaultdict(list)
        for entry in entries:
            by_observation[int(entry["observation_index"])].append(entry)
        ambiguous = {index for index, owners in by_observation.items() if len(owners) != 1}
        if ambiguous:
            ambiguous_groups += 1
            skipped["ambiguous_dialog_owner_within_capture_observation"] += len(ambiguous)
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
                skipped["dialog_candidate_edge_output_limit"] += 1
                continue
            edge_evidence_refs = len(left["evidence_refs"]) + len(right["evidence_refs"])
            if emitted_evidence_refs + edge_evidence_refs > _MAX_TOTAL_CANDIDATE_EVIDENCE_REFS:
                skipped["dialog_candidate_evidence_output_limit"] += 1
                continue
            if int(left["observation_index"]) > int(right["observation_index"]):
                left, right = right, left
            edges.append(_make_dialog_edge(key, left, right))
            emitted_evidence_refs += edge_evidence_refs

    edges.sort(key=lambda item: (
        item["left"]["observation_index"], item["right"]["observation_index"],
        item["edge_id"],
    ))
    return {
        "schema_version": "sip-dialog-correlation-1",
        "status": "candidate_edges_only",
        "edge_count": len(edges),
        "ambiguous_dialog_identity_group_count": ambiguous_groups,
        "edges": edges,
        "emitted_evidence_ref_count": emitted_evidence_refs,
        "output_limits": {
            "candidate_edges": _MAX_CANDIDATE_EDGES,
            "dialog_evidence_refs_per_observation": _MAX_DIALOG_EVIDENCE_REFS_PER_OBSERVATION,
            "dialog_message_preview": _MAX_DIALOG_MESSAGE_PREVIEW,
            "total_candidate_evidence_refs": _MAX_TOTAL_CANDIDATE_EVIDENCE_REFS,
        },
        "skipped_counts": dict(sorted(skipped.items())),
        "limitations": [
            "Only exact Call-ID + initiating tag + responding tag with a unique initial INVITE root and high-confidence local tag roles are eligible.",
            "A separate Dialog candidate is emitted for each responding To-tag; fork siblings are never merged.",
            "One local Dialog owner per capture observation and scope is required; ambiguous duplicate ownership is rejected.",
            "Identical file content is not treated as an independent observation unless explicit sensor_id or observation_id values differ.",
            "SIP-over-TCP evidence includes all contributing segment frames only when per-message evidence_locations are available.",
            "All edges remain candidate-only; no clock normalization, cross-point time order, delay, jitter or packet-loss inference is performed.",
            "B2BUA rewritten legs remain separate in the absence of explicit trustworthy mapping evidence.",
        ],
    }
