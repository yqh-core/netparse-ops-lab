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


_MAX_DIALOG_MESSAGE_FRAME_PREVIEW = 64
_MAX_DIALOG_EVIDENCE_REFS_PER_TYPE = 64
_MAX_DIALOG_TOTAL_EVIDENCE_REFS_PER_SIDE = 128


def _dialog_root_transaction_key(message: dict[str, Any]) -> tuple[str, str, str, int, str] | None:
    """Return the existing five-field INVITE transaction identity when complete."""
    cseq = message.get("cseq")
    if not isinstance(cseq, dict):
        return None
    call_id = message.get("call_id")
    via_branch = message.get("via_branch")
    via_sent_by = message.get("via_sent_by")
    cseq_number = cseq.get("number")
    cseq_method = cseq.get("method")
    if not all(isinstance(value, str) and value.strip() for value in (
        call_id, via_branch, via_sent_by, cseq_method,
    )):
        return None
    if isinstance(cseq_number, bool) or not isinstance(cseq_number, int) or cseq_number < 0:
        return None
    normalized_method = cseq_method.strip().upper()
    if normalized_method != "INVITE":
        return None
    # Match B1 canonical five-field identity normalization exactly.
    return (
        call_id.strip(), via_branch.strip(), via_sent_by.strip(),
        cseq_number, normalized_method,
    )


def _dialog_event_message_matches(
    event: dict[str, Any], message: dict[str, Any], call_id: str,
) -> bool:
    """Join a local Dialog timeline event to exactly one exported SIP message."""
    if message.get("call_id") != call_id:
        return False
    try:
        if int(message.get("frame")) != int(event.get("frame")):
            return False
    except (TypeError, ValueError):
        return False
    for field in ("message", "from_tag", "to_tag", "cseq"):
        if event.get(field) != message.get(field):
            return False
    return True


def _dialog_side_evidence(
    report: dict[str, Any],
    communication: dict[str, Any],
    sip: dict[str, Any],
    call_group: dict[str, Any],
    dialog: dict[str, Any],
    observation_index: int,
) -> tuple[dict[str, Any] | None, str | None, tuple[str, str, str] | None]:
    """Validate Dialog identity/root/evidence and return a bounded side projection."""
    call_id = call_group.get("call_id")
    initiating_tag = dialog.get("initiating_tag")
    responding_tag = dialog.get("responding_tag")
    if not all(isinstance(value, str) and value.strip() for value in (
        call_id, initiating_tag, responding_tag,
    )):
        return None, "dialog_identity_incomplete", None
    if (
        dialog.get("tag_role_source") != "initial_invite_from_to_tags"
        or dialog.get("tag_role_confidence") != "high"
    ):
        return None, "dialog_tag_role_not_high_confidence", None

    try:
        initial_invite_frame = int(dialog.get("initial_invite_frame"))
    except (TypeError, ValueError):
        return None, "initial_invite_frame_missing", None

    messages = sip.get("messages")
    if not isinstance(messages, list):
        return None, "sip_message_evidence_missing", None

    # All same-initiator initial INVITEs are examined. A missing identity field
    # is not silently ignored because it could hide a second, conflicting root.
    roots = []
    incomplete_root = False
    for message in messages:
        if not isinstance(message, dict) or message.get("call_id") != call_id:
            continue
        if message.get("message") != "INVITE":
            continue
        if message.get("from_tag") != initiating_tag or message.get("to_tag") not in (None, ""):
            continue
        key = _dialog_root_transaction_key(message)
        if key is None:
            incomplete_root = True
            continue
        try:
            root_frame = int(message.get("frame"))
        except (TypeError, ValueError):
            incomplete_root = True
            continue
        roots.append((key, root_frame))

    unique_roots = {key for key, _ in roots}
    root_frames = {frame for key, frame in roots}
    if incomplete_root:
        return None, "initial_invite_root_identity_incomplete", None
    if len(unique_roots) != 1:
        reason = "initial_invite_root_missing" if not unique_roots else "initial_invite_root_ambiguous"
        return None, reason, None
    root_key = next(iter(unique_roots))
    if initial_invite_frame not in root_frames:
        return None, "initial_invite_frame_not_owned_by_unique_root", None

    timeline = dialog.get("timeline")
    if not isinstance(timeline, list) or not timeline:
        return None, "dialog_timeline_missing", None

    by_frame: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for message in messages:
        if not isinstance(message, dict):
            continue
        try:
            frame = int(message.get("frame"))
        except (TypeError, ValueError):
            continue
        by_frame[frame].append(message)

    observation_scope = communication.get("observation_scope")
    if not isinstance(observation_scope, dict):
        observation_scope = {}
    expected_section = observation_scope.get("section_index")
    expected_interface = observation_scope.get("interface_id")

    refs_by_type: dict[str, dict[tuple[Any, ...], dict[str, Any]]] = {
        "request": {},
        "response": {},
    }
    observed_ref_count = 0
    source_locator_gap = False
    message_frames: set[int] = set()
    message_observed_count = 0

    for event in timeline:
        if not isinstance(event, dict):
            source_locator_gap = True
            continue
        matches = [
            message for message in by_frame.get(int(event["frame"]), [])
            if _dialog_event_message_matches(event, message, call_id)
        ] if isinstance(event.get("frame"), int) and not isinstance(event.get("frame"), bool) else []
        if len(matches) != 1:
            return None, "dialog_timeline_message_join_missing_or_ambiguous", None
        message = matches[0]
        try:
            message_frame = int(message.get("frame"))
        except (TypeError, ValueError):
            return None, "sip_message_frame_missing", None

        locations = message.get("evidence_locations")
        if not isinstance(locations, list) or not locations:
            return None, "sip_message_frame_evidence_missing", None

        raw_frame_indices = message.get("frame_indices")
        if isinstance(raw_frame_indices, list):
            expected_frames = {
                int(frame) for frame in raw_frame_indices
                if isinstance(frame, int) and not isinstance(frame, bool)
            }
            # Reject malformed source frame arrays rather than inventing locators.
            if len(expected_frames) != len(raw_frame_indices):
                return None, "sip_message_contributing_frame_list_invalid", None
        else:
            expected_frames = {message_frame}
        if not expected_frames or message_frame not in expected_frames:
            return None, "sip_message_contributing_frame_list_invalid", None

        location_frames: set[int] = set()
        normalized_locations = []
        for location in locations:
            if not isinstance(location, dict):
                continue
            frame = location.get("frame")
            if not isinstance(frame, int) or isinstance(frame, bool):
                continue
            if location.get("message_frame", message_frame) != message_frame:
                return None, "sip_message_evidence_frame_join_mismatch", None
            if expected_section is not None and location.get("section_index") != expected_section:
                return None, "sip_message_evidence_section_mismatch", None
            if expected_interface is not None and location.get("interface_id") != expected_interface:
                return None, "sip_message_evidence_interface_mismatch", None
            location_frames.add(frame)
            normalized_locations.append(location)

        # The batch service intentionally bounds source locator expansion at 256.
        # If not every original contributing frame is represented, do not claim a
        # complete Dialog candidate based only on the primary SIP message frame.
        if not expected_frames.issubset(location_frames):
            return None, "sip_message_contributing_frame_evidence_incomplete", None

        label = message.get("message")
        message_type = "response" if isinstance(label, str) and label.startswith("SIP/") else "request"
        message_observed_count += 1
        message_frames.add(message_frame)

        for location in normalized_locations:
            observed_ref_count += 1
            ref_key = (
                message_frame, location["frame"],
                location.get("section_index"), location.get("interface_id"),
                message_type,
            )
            per_type = refs_by_type[message_type]
            if ref_key in per_type:
                continue
            if len(per_type) >= _MAX_DIALOG_EVIDENCE_REFS_PER_TYPE:
                source_locator_gap = True
                continue
            per_type[ref_key] = {
                "message_type": message_type,
                "message": label,
                "message_frame": message_frame,
                "frame": location["frame"],
                "section_index": location.get("section_index"),
                "interface_id": location.get("interface_id"),
                "transport": location.get("transport") or message.get("transport"),
                "source_ip": location.get("source_ip"),
                "destination_ip": location.get("destination_ip"),
                "source_port": location.get("source_port"),
                "destination_port": location.get("destination_port"),
                "direction": location.get("direction"),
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
        return None, "dialog_evidence_refs_empty", None
    if len(evidence_refs) > _MAX_DIALOG_TOTAL_EVIDENCE_REFS_PER_SIDE:
        evidence_refs = evidence_refs[:_MAX_DIALOG_TOTAL_EVIDENCE_REFS_PER_SIDE]
        source_locator_gap = True

    message_frame_list = sorted(message_frames)
    message_frames_truncated = len(message_frame_list) > _MAX_DIALOG_MESSAGE_FRAME_PREVIEW
    message_frame_preview = message_frame_list[:_MAX_DIALOG_MESSAGE_FRAME_PREVIEW]
    dialog_message_count = dialog.get("message_count")
    if not isinstance(dialog_message_count, int) or isinstance(dialog_message_count, bool):
        dialog_message_count = message_observed_count
    timeline_truncated = dialog_message_count > len(timeline)

    observation = report.get("capture_observation")
    if not isinstance(observation, dict):
        observation = {}
    context = _context(report)
    capture_sha = observation.get("input_sha256") or report.get("capture_sha256")
    root_fingerprint = _fingerprint(json.dumps(
        [root_key[0], root_key[1], root_key[2], root_key[3], root_key[4]],
        ensure_ascii=True, separators=(",", ":"),
    ))
    side = {
        "observation_index": observation_index,
        "capture_id": observation.get("capture_id"),
        "capture_point": report.get("capture_point") or context.get("capture_point"),
        "capture_point_source": (observation.get("observation_context") or {}).get("capture_point_source"),
        "capture_role": report.get("capture_role") or context.get("sensor_role") or "unknown",
        "sensor_id": context.get("sensor_id"),
        "sensor_role": context.get("sensor_role"),
        "observation_id": context.get("observation_id"),
        "input_sha256": capture_sha,
        "section_index": expected_section,
        "interface_id": expected_interface,
        "local_dialog_state": dialog.get("state"),
        "dialog_message_count": dialog_message_count,
        "timeline_event_count": len(timeline),
        "timeline_truncated": timeline_truncated,
        "unique_initial_invite_root": True,
        "initial_invite_frame": initial_invite_frame,
        "initial_invite_root_fingerprint": root_fingerprint,
        "message_frames": message_frame_preview,
        "message_frame_count": len(message_frame_list),
        "message_frames_truncated": message_frames_truncated,
        "evidence_refs": evidence_refs,
        "evidence_refs_count": len(evidence_refs),
        "evidence_refs_observed": observed_ref_count,
        "evidence_refs_truncated": source_locator_gap or observed_ref_count > len(evidence_refs),
    }
    identity = (call_id, initiating_tag, responding_tag)
    return side, None, identity


def _make_dialog_edge(
    identity: tuple[str, str, str],
    left: dict[str, Any],
    right: dict[str, Any],
) -> dict[str, Any]:
    fingerprints = [_fingerprint(value) for value in identity]
    edge_material = [
        *fingerprints,
        left["observation_index"], right["observation_index"],
        left.get("capture_id"), right.get("capture_id"),
        left.get("section_index"), left.get("interface_id"),
        right.get("section_index"), right.get("interface_id"),
    ]
    edge_id = "sipdlg-" + sha256(
        json.dumps(edge_material, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()[:20]
    return {
        "edge_id": edge_id,
        "schema_version": "sip-dialog-correlation-1",
        "entity_type": "sip_dialog",
        "method": "sip_dialog_exact_identity",
        "status": "candidate",
        "confidence": "medium",
        "identity_basis": {
            "call_id_fingerprint": fingerprints[0],
            "initiating_tag_fingerprint": fingerprints[1],
            "responding_tag_fingerprint": fingerprints[2],
            "match": "exact_call_id_and_dialog_tags",
            "fork_branch_preserved": True,
        },
        "left": {
            key: value for key, value in left.items() if key != "input_sha256"
        },
        "right": {
            key: value for key, value in right.items() if key != "input_sha256"
        },
        "time_comparability": {
            "status": "NOT_COMPARABLE",
            "reason_codes": ["CLOCK_ALIGNMENT_NOT_PROVEN"],
            "normalized_time_order": None,
            "delay_seconds": None,
            "jitter_seconds": None,
        },
        "limitations": [
            "Exact Call-ID and Dialog-tag identity is a candidate association, not proof of a network path or a confirmed end-to-end dispatch call.",
            "Fork branches remain separate by responding To-tag; B2BUA-rewritten identities are not heuristically joined.",
            "Capture timestamps are not normalized or compared; no delay, jitter or packet-loss inference is made.",
            "The candidate does not prove endpoint processing, media playback or a physical sensor path.",
            "Frame previews and evidence references may be bounded; source counts and truncation flags must be reviewed before drill-down.",
        ],
        "rule_version": "d2.4.3-b2-a",
    }


def build_sip_dialog_correlations(capture_reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Build bounded, candidate-only cross-observation SIP Dialog/fork links.

    Local Dialog state and SIP transaction correlations are never mutated. The
    projection accepts only high-confidence initial-INVITE roles with one
    de-duplicated five-field root transaction and complete original-frame
    locators for every timeline message.
    """
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    skipped = Counter()

    for observation_index, report in enumerate(capture_reports):
        if not isinstance(report, dict):
            skipped["invalid_capture_report"] += 1
            continue
        communication = report.get("communication_analysis")
        found_dialog = False
        for scoped_analysis in _scope_analyses(communication) or ():
            if not isinstance(scoped_analysis, dict):
                continue
            sip = scoped_analysis.get("sip")
            if not isinstance(sip, dict):
                continue
            calls = scoped_analysis.get("calls") or {}
            call_groups = calls.get("groups") if isinstance(calls, dict) else None
            if not isinstance(call_groups, list):
                continue
            for call_group in call_groups:
                if not isinstance(call_group, dict):
                    continue
                dialogs = call_group.get("dialogs")
                if not isinstance(dialogs, list):
                    continue
                for dialog in dialogs:
                    if not isinstance(dialog, dict):
                        continue
                    side, reason, identity = _dialog_side_evidence(
                        report, scoped_analysis, sip, call_group, dialog, observation_index,
                    )
                    if reason:
                        skipped[reason] += 1
                        continue
                    if side is None or identity is None:
                        skipped["dialog_evidence_invalid"] += 1
                        continue
                    groups[identity].append(side)
                    found_dialog = True
        if not found_dialog:
            skipped["capture_observations_without_eligible_dialogs"] += 1

    edges = []
    ambiguous_dialog_owner_count = 0
    emitted_evidence_refs = 0
    for identity, entries in sorted(
        groups.items(),
        key=lambda item: tuple(_fingerprint(value) for value in item[0]),
    ):
        by_observation: dict[int, list[dict[str, Any]]] = defaultdict(list)
        for entry in entries:
            by_observation[int(entry["observation_index"])].append(entry)
        ambiguous = {
            index for index, owners in by_observation.items() if len(owners) != 1
        }
        if ambiguous:
            ambiguous_dialog_owner_count += len(ambiguous)
            skipped["ambiguous_dialog_owner_within_observation"] += len(ambiguous)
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
            edges.append(_make_dialog_edge(identity, left, right))
            emitted_evidence_refs += edge_evidence_refs

    edges.sort(key=lambda item: (
        item["left"]["observation_index"], item["right"]["observation_index"], item["edge_id"],
    ))
    return {
        "schema_version": "sip-dialog-correlation-1",
        "status": "candidate_edges_only",
        "edge_count": len(edges),
        "ambiguous_dialog_owner_count": ambiguous_dialog_owner_count,
        "edges": edges,
        "emitted_evidence_ref_count": emitted_evidence_refs,
        "output_limits": {
            "candidate_edges": _MAX_CANDIDATE_EDGES,
            "message_frames_per_observation": _MAX_DIALOG_MESSAGE_FRAME_PREVIEW,
            "evidence_refs_per_message_type_per_observation": _MAX_DIALOG_EVIDENCE_REFS_PER_TYPE,
            "total_evidence_refs_per_observation": _MAX_DIALOG_TOTAL_EVIDENCE_REFS_PER_SIDE,
            "total_candidate_evidence_refs": _MAX_TOTAL_CANDIDATE_EVIDENCE_REFS,
        },
        "skipped_counts": dict(sorted(skipped.items())),
        "limitations": [
            "Only exact Call-ID + initiating-tag + responding-tag identity with high-confidence initial-INVITE roles is eligible.",
            "Exactly one distinct initial INVITE transaction root is required after five-field transaction retransmission de-duplication.",
            "One local Dialog owner per capture observation is required; duplicate same-observation owners are ambiguous.",
            "SIP message timeline events must join to original evidence_locations, including every contributing TCP segment frame.",
            "Identical file content is not treated as an independent observation unless explicit sensor_id or observation_id values differ.",
            "All edges remain candidate-only and NOT_COMPARABLE; no clock normalization, cross-point time order, delay, jitter, loss or root-cause inference is performed.",
            "This projection does not replace or modify the existing SIP transaction or TCP multi-observation correlators.",
        ],
    }
