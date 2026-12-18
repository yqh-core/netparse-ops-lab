"""Evidence-linked, per-Dialog SIP communication lifecycle projection.

This module intentionally consumes the existing SIP/Dialog analysis. It does
not parse SIP a second time, retain payloads, or join different Call-IDs.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any


SCHEMA_VERSION = "communication_lifecycle.v1"
MAX_CALL_GROUPS = 500
MAX_DIALOGS = 2000
MAX_EVENTS = 40000
MAX_EVENTS_PER_DIALOG = 2000
MAX_EVIDENCE_FRAMES = 16


def _opaque_ref(prefix: str, *parts: Any) -> str:
    """Hash internal identities so public lifecycle output does not expose SIP IDs."""
    material = json.dumps(parts, ensure_ascii=True, separators=(",", ":"), default=str)
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]
    return f"{prefix}-{digest}"


def _message_parts(item: dict[str, Any]) -> dict[str, Any]:
    label = str(item.get("message") or "").strip()
    is_response = label.upper().startswith("SIP/")
    status_match = re.match(r"^SIP/(\d{3})\b", label, re.IGNORECASE)
    status_code = int(status_match.group(1)) if status_match else None
    cseq = item.get("cseq") if isinstance(item.get("cseq"), dict) else {}
    method = str(cseq.get("method") or "").upper() or None
    if method and not re.fullmatch(r"[A-Z][A-Z0-9.-]{0,31}", method):
        method = "UNKNOWN"
    if not is_response and method is None:
        token = label.split(None, 1)[0] if label else ""
        method = token.upper() if token.isalpha() else None
    return {
        "label": label,
        "is_response": is_response,
        "status_code": status_code,
        "method": method,
        "cseq_number": cseq.get("number"),
    }


def _event_classification(
    item: dict[str, Any],
    *,
    initial_invite_cseq: int | None,
    matched_prack_frames: set[int],
) -> tuple[str, str, str, str | None]:
    """Return (phase, event_type, method, correlation_note)."""
    parts = _message_parts(item)
    method = parts["method"]
    code = parts["status_code"]
    response = parts["is_response"]
    cseq_number = parts["cseq_number"]
    initial_invite = (
        method == "INVITE"
        and initial_invite_cseq is not None
        and cseq_number == initial_invite_cseq
    )

    if method == "INVITE" and initial_invite:
        if not response:
            return "call_setup", "SIP_INVITE_REQUEST", method, None
        if code is not None and 100 <= code < 200:
            suffix = {100: "100_TRYING", 180: "180_RINGING", 183: "183_SESSION_PROGRESS"}.get(
                code, f"{code}_PROVISIONAL"
            )
            return "call_setup", f"SIP_INVITE_{suffix}", method, None
        if code is not None and 200 <= code < 300:
            return "call_confirmation", "SIP_INVITE_FINAL_2XX", method, None
        if code is not None and 300 <= code <= 699:
            return "call_setup", f"SIP_INVITE_FINAL_{code}", method, None
        return "call_setup", "SIP_INVITE_RESPONSE", method, None

    if method == "INVITE":
        if not response:
            return "session_update", "SIP_REINVITE_REQUEST", method, None
        return "session_update", (
            f"SIP_REINVITE_RESPONSE_{code}" if code is not None else "SIP_REINVITE_RESPONSE"
        ), method, None

    if method == "UPDATE":
        return "session_update", (
            f"SIP_UPDATE_RESPONSE_{code}" if response and code is not None
            else "SIP_UPDATE_RESPONSE" if response
            else "SIP_UPDATE_REQUEST"
        ), method, None

    if method == "PRACK":
        frame = item.get("frame")
        matched = isinstance(frame, int) and frame in matched_prack_frames
        if not response:
            return "reliable_provisional", (
                "SIP_PRACK_MATCHED_REQUEST" if matched else "SIP_PRACK_UNMATCHED_CANDIDATE"
            ), method, None if matched else "No exact RSeq/RAck match to a reliable provisional response was established."
        return "reliable_provisional", (
            f"SIP_PRACK_RESPONSE_{code}" if code is not None else "SIP_PRACK_RESPONSE"
        ), method, None

    if method == "ACK":
        if initial_invite_cseq is not None and cseq_number == initial_invite_cseq:
            return "call_confirmation", "SIP_INVITE_2XX_ACK", method, None
        return "session_update", "SIP_REINVITE_ACK", method, None

    if method == "CANCEL":
        return "call_cancellation", (
            f"SIP_CANCEL_RESPONSE_{code}" if response and code is not None
            else "SIP_CANCEL_RESPONSE" if response
            else "SIP_CANCEL_REQUEST"
        ), method, None

    if method == "BYE":
        return "call_release", (
            f"SIP_BYE_RESPONSE_{code}" if response and code is not None
            else "SIP_BYE_RESPONSE" if response
            else "SIP_BYE_REQUEST"
        ), method, None

    return "signaling", (
        f"SIP_{method}_RESPONSE_{code}" if response and method and code is not None
        else f"SIP_{method}_RESPONSE" if response and method
        else f"SIP_{method}_REQUEST" if method
        else "SIP_SIGNALING_MESSAGE"
    ), method or "UNKNOWN", None


def _transaction_ref(call_id: str, dialog_ref: str, item: dict[str, Any], scope_parts: tuple[Any, ...]) -> str | None:
    parts = _message_parts(item)
    cseq_number = parts["cseq_number"]
    method = parts["method"]
    branch = item.get("via_branch")
    sent_by = item.get("via_sent_by")
    if (
        not isinstance(cseq_number, int) or isinstance(cseq_number, bool)
        or not method or not isinstance(branch, str) or not branch
        or not isinstance(sent_by, str) or not sent_by
    ):
        return None
    return _opaque_ref(
        "siptx", *scope_parts, call_id, dialog_ref, cseq_number, method, branch, sent_by,
    )


def _source_frame_map(analysis: dict[str, Any]) -> dict[int, list[int]]:
    result: dict[int, list[int]] = {}
    sip = analysis.get("sip") if isinstance(analysis.get("sip"), dict) else {}
    sources = list(sip.get("messages") or [])
    tcp_sip = analysis.get("tcp_sip") if isinstance(analysis.get("tcp_sip"), dict) else {}
    sources.extend(tcp_sip.get("messages") or [])
    for message in sources:
        if not isinstance(message, dict):
            continue
        try:
            frame = int(message.get("frame"))
        except (TypeError, ValueError, OverflowError):
            continue
        frames = message.get("frame_indices")
        if not isinstance(frames, list):
            frames = [frame]
        cleaned = []
        for value in frames:
            if isinstance(value, int) and not isinstance(value, bool) and value > 0:
                cleaned.append(value)
        result[frame] = sorted(set(cleaned or [frame]))[:MAX_EVIDENCE_FRAMES]
    return result


def _lifecycle_state(dialog_state: str | None) -> str:
    return {
        "established_observed": "established",
        "invite_2xx_ack_pending": "awaiting_ack",
        "release_pending": "release_pending",
        "released_observed": "released",
        "cancelled_observed": "cancelled",
        "cancel_accepted_invite_outcome_pending": "cancellation_outcome_pending",
        "failed_or_rejected_observed": "rejected",
        "setup_observed_incomplete": "setup_incomplete",
        "trying_observed": "trying",
        "ringing_observed": "ringing",
        "session_progress_observed": "session_progress",
        "signaling_observed": "signaling_observed",
    }.get(str(dialog_state or ""), "unknown")


def _dialog_checks(timeline: list[dict[str, Any]], reliable_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    parts = [(item, _message_parts(item)) for item in timeline if isinstance(item, dict)]
    invite_2xx = [
        (item, parsed) for item, parsed in parts
        if parsed["is_response"] and parsed["method"] == "INVITE"
        and parsed["status_code"] is not None and 200 <= parsed["status_code"] < 300
    ]
    acknowledgements = [
        (item, parsed) for item, parsed in parts
        if not parsed["is_response"] and parsed["method"] == "ACK"
    ]
    checks: list[dict[str, Any]] = []

    for invite, parsed in invite_2xx:
        number = parsed["cseq_number"]
        matching = [
            item for item, ack in acknowledgements
            if (
                number is not None
                and ack["cseq_number"] == number
                and item.get("via_branch")
                and invite.get("via_branch")
                and item.get("via_branch") != invite.get("via_branch")
            )
        ]
        checks.append({
            "check": "invite_2xx_ack",
            "status": "OBSERVED" if matching else "NOT_OBSERVED_IN_CAPTURE",
            "trigger_frame": invite.get("frame"),
            "evidence_frames": [invite.get("frame")] + [item.get("frame") for item in matching],
            "reason": (
                "A 2xx INVITE response and an ACK with the same CSeq number are visible in this Dialog."
                if matching else
                "A 2xx INVITE response is visible, but a matching ACK is not present in this Dialog's captured messages."
            ),
            "limitation": "A missing ACK in this capture does not prove that the endpoint failed to send it.",
        })

    reliable = [
        item for item in reliable_rows if isinstance(item, dict)
    ]
    for row in reliable:
        state = row.get("state")
        if state == "prack_2xx_observed":
            status = "OBSERVED"
        elif state == "prack_not_observed_in_capture":
            status = "NOT_OBSERVED_IN_CAPTURE"
        elif state == "prack_failure_observed":
            status = "FAILURE_OBSERVED"
        elif state in {"rseq_missing_or_invalid", "prack_response_not_observed"}:
            status = "INCOMPLETE"
        else:
            status = "UNKNOWN"
        checks.append({
            "check": "reliable_provisional_prack",
            "status": status,
            "trigger_frame": row.get("reliable_response_frame"),
            "evidence_frames": [
                frame for frame in (
                    row.get("reliable_response_frame"),
                    row.get("matching_prack_frame"),
                    row.get("prack_response_frame"),
                ) if isinstance(frame, int)
            ],
            "rseq": row.get("rseq"),
            "invite_cseq": row.get("invite_cseq"),
            "reason": "PRACK is correlated only through the existing exact RSeq/RAck evidence for this provisional response.",
            "limitation": "An absent PRACK or PRACK response may be outside the capture window or observation point.",
        })

    bye_requests = [
        (item, parsed) for item, parsed in parts
        if not parsed["is_response"] and parsed["method"] == "BYE"
    ]
    bye_successes = [
        (item, parsed) for item, parsed in parts
        if parsed["is_response"] and parsed["method"] == "BYE"
        and parsed["status_code"] is not None and 200 <= parsed["status_code"] < 300
    ]
    for request, request_parts in bye_requests:
        matches = [
            item for item, response in bye_successes
            if request_parts["cseq_number"] is not None
            and response["cseq_number"] == request_parts["cseq_number"]
            and item.get("via_branch") == request.get("via_branch")
            and item.get("via_sent_by") == request.get("via_sent_by")
            and request.get("via_branch") and request.get("via_sent_by")
        ]
        checks.append({
            "check": "bye_2xx",
            "status": "OBSERVED" if matches else "NOT_OBSERVED_IN_CAPTURE",
            "trigger_frame": request.get("frame"),
            "evidence_frames": [request.get("frame")] + [item.get("frame") for item in matches],
            "reason": (
                "A matching 2xx response to this Dialog's BYE transaction is visible."
                if matches else
                "A BYE request is visible, but its matching 2xx response is not present in this capture."
            ),
            "limitation": "A missing BYE response in the capture does not establish that the remote endpoint failed to release the Dialog.",
        })

    cancel_requests = [
        (item, parsed) for item, parsed in parts
        if not parsed["is_response"] and parsed["method"] == "CANCEL"
    ]
    for request, request_parts in cancel_requests:
        cancel_ok = [
            item for item, response in parts
            if response["is_response"] and response["method"] == "CANCEL"
            and response["status_code"] is not None and 200 <= response["status_code"] < 300
            and response["cseq_number"] == request_parts["cseq_number"]
            and item.get("via_branch") == request.get("via_branch")
            and item.get("via_sent_by") == request.get("via_sent_by")
        ]
        invite_487 = [
            item for item, response in parts
            if response["is_response"] and response["method"] == "INVITE"
            and response["status_code"] == 487
            and response["cseq_number"] == request_parts["cseq_number"]
            and item.get("via_branch") == request.get("via_branch")
            and item.get("via_sent_by") == request.get("via_sent_by")
        ]
        status = (
            "OBSERVED" if cancel_ok and invite_487
            else "INCOMPLETE" if cancel_ok or invite_487
            else "NOT_OBSERVED_IN_CAPTURE"
        )
        checks.append({
            "check": "cancel_200_and_invite_487",
            "status": status,
            "trigger_frame": request.get("frame"),
            "evidence_frames": [request.get("frame")]
            + [item.get("frame") for item in cancel_ok + invite_487],
            "reason": "CANCEL response and the original INVITE final response are tracked as separate transactions.",
            "limitation": "CANCEL 2xx alone does not prove that the INVITE was terminated; a forked Dialog may still succeed.",
        })
    return checks


def build_communication_lifecycle(
    analysis: dict[str, Any],
    *,
    observation_scope: dict[str, Any],
    capture_completeness: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Project existing Dialog timelines into a bounded, privacy-safe lifecycle view."""
    calls_section = analysis.get("calls") if isinstance(analysis.get("calls"), dict) else {}
    call_groups = calls_section.get("groups")
    if not isinstance(call_groups, list):
        call_groups = []
    source_frames = _source_frame_map(analysis)
    events: list[dict[str, Any]] = []
    dialogs_output: list[dict[str, Any]] = []
    dialogs_truncated = 0
    source_call_group_count = len(call_groups)
    source_dialog_count = sum(
        sum(1 for dialog in (call.get("dialogs") or []) if isinstance(dialog, dict))
        for call in call_groups if isinstance(call, dict) and isinstance(call.get("dialogs"), list)
    )
    source_timeline_entry_count = sum(
        len(dialog.get("timeline") or [])
        for call in call_groups if isinstance(call, dict)
        for dialog in (call.get("dialogs") or [])
        if isinstance(dialog, dict) and isinstance(dialog.get("timeline"), list)
    )
    call_groups_truncated = max(0, source_call_group_count - MAX_CALL_GROUPS)
    dialogs_omitted_by_call_group_limit = sum(
        sum(1 for dialog in (call.get("dialogs") or []) if isinstance(dialog, dict))
        for call in call_groups[MAX_CALL_GROUPS:] if isinstance(call, dict)
    )
    events_truncated_by_call_group_limit = sum(
        len(dialog.get("timeline") or [])
        for call in call_groups[MAX_CALL_GROUPS:] if isinstance(call, dict)
        for dialog in (call.get("dialogs") or [])
        if isinstance(dialog, dict) and isinstance(dialog.get("timeline"), list)
    )
    events_truncated_by_dialog_limit = 0
    events_truncated_by_per_dialog_limit = 0
    events_truncated_by_total_limit = 0
    chronology = analysis.get("chronology") if isinstance(analysis.get("chronology"), dict) else {}
    time_basis = chronology.get("source", "unknown")

    for call_index, call in enumerate(call_groups[:MAX_CALL_GROUPS]):
        if not isinstance(call, dict):
            continue
        call_id = call.get("call_id")
        if not isinstance(call_id, str) or not call_id:
            call_id = f"missing-call-id-{call_index}"
            call_identity_quality = "limited"
        else:
            call_identity_quality = "high"
        scope_parts = (
            observation_scope.get("capture_id"),
            observation_scope.get("section_index"),
            observation_scope.get("interface_id"),
        )
        call_ref = _opaque_ref("call", *scope_parts, call_id)
        dialog_rows = call.get("dialogs")
        if not isinstance(dialog_rows, list):
            continue

        for dialog_index, dialog in enumerate(dialog_rows):
            if not isinstance(dialog, dict):
                continue
            if len(dialogs_output) >= MAX_DIALOGS:
                dialogs_truncated += 1
                skipped_timeline = dialog.get("timeline")
                if isinstance(skipped_timeline, list):
                    events_truncated_by_dialog_limit += len(skipped_timeline)
                continue

            tags = dialog.get("local_or_remote_tags")
            if not isinstance(tags, list):
                tags = []
            safe_tags = sorted({str(tag) for tag in tags if isinstance(tag, str) and tag})
            dialog_ref = _opaque_ref("dialog", *scope_parts, call_id, safe_tags)
            tag_confidence = (
                "high" if dialog.get("tag_role_confidence") == "high" and call_identity_quality == "high"
                else "limited"
            )
            timeline = dialog.get("timeline")
            if not isinstance(timeline, list):
                timeline = []
            timeline = [item for item in timeline if isinstance(item, dict)]
            try:
                initial_frame = int(dialog.get("initial_invite_frame"))
            except (TypeError, ValueError, OverflowError):
                initial_frame = None
            initial_invite = next(
                (item for item in timeline if item.get("frame") == initial_frame),
                None,
            )
            initial_cseq = (
                _message_parts(initial_invite)["cseq_number"]
                if isinstance(initial_invite, dict) else None
            )
            reliable_rows = dialog.get("reliable_provisional_responses")
            if not isinstance(reliable_rows, list):
                reliable_rows = []
            matched_prack_frames = {
                int(row["matching_prack_frame"])
                for row in reliable_rows
                if isinstance(row, dict)
                and isinstance(row.get("matching_prack_frame"), int)
            }
            prack_rows_by_provisional_frame = {
                int(row["reliable_response_frame"]): row
                for row in reliable_rows
                if isinstance(row, dict)
                and isinstance(row.get("reliable_response_frame"), int)
            }
            prack_rows_by_prack_frame = {
                int(row["matching_prack_frame"]): row
                for row in reliable_rows
                if isinstance(row, dict)
                and isinstance(row.get("matching_prack_frame"), int)
            }

            per_dialog_events: list[dict[str, Any]] = []
            available_slots = min(
                MAX_EVENTS_PER_DIALOG,
                max(0, MAX_EVENTS - len(events)),
            )
            for sequence, item in enumerate(timeline):
                if sequence >= MAX_EVENTS_PER_DIALOG:
                    events_truncated_by_per_dialog_limit += len(timeline) - MAX_EVENTS_PER_DIALOG
                    break
                try:
                    frame = int(item.get("frame"))
                except (TypeError, ValueError, OverflowError):
                    continue
                phase, event_type, method, correlation_note = _event_classification(
                    item,
                    initial_invite_cseq=initial_cseq,
                    matched_prack_frames=matched_prack_frames,
                )
                parts = _message_parts(item)
                tx_ref = _transaction_ref(call_id, dialog_ref, item, scope_parts)
                related = source_frames.get(frame, [frame])[:MAX_EVIDENCE_FRAMES]
                evidence_refs = [
                    {
                        "type": "frame",
                        "frame": source_frame,
                        "capture_id": observation_scope.get("capture_id"),
                        "section_index": observation_scope.get("section_index"),
                        "interface_id": observation_scope.get("interface_id"),
                    }
                    for source_frame in related
                ]
                evidence_status = "OBSERVED"
                event_correlation = "DERIVED" if tag_confidence == "high" else "CANDIDATE"
                if correlation_note:
                    event_correlation = "CANDIDATE"
                event_id = _opaque_ref(
                    "event", observation_scope.get("capture_id"), dialog_ref,
                    tx_ref, frame, event_type,
                )
                provisional_prack = prack_rows_by_provisional_frame.get(frame)
                matched_prack = prack_rows_by_prack_frame.get(frame)
                prack_link = None
                if provisional_prack is not None:
                    prack_link = _opaque_ref(
                        "prack", dialog_ref,
                        provisional_prack.get("rseq"),
                        provisional_prack.get("invite_cseq"),
                        provisional_prack.get("reliable_response_frame"),
                    )
                elif matched_prack is not None:
                    prack_link = _opaque_ref(
                        "prack", dialog_ref,
                        matched_prack.get("rseq"),
                        matched_prack.get("invite_cseq"),
                        matched_prack.get("reliable_response_frame"),
                    )
                event = {
                    "event_id": event_id,
                    "schema_version": SCHEMA_VERSION,
                    "call_ref": call_ref,
                    "dialog_ref": dialog_ref,
                    "phase": phase,
                    "event_type": event_type,
                    "evidence_status": evidence_status,
                    "correlation_status": event_correlation,
                    "transaction_ref": tx_ref,
                    "method": method,
                    "status_code": parts["status_code"],
                    "cseq": {
                        "number": parts["cseq_number"],
                        "method": parts["method"],
                    },
                    "frame": frame,
                    "timestamp": item.get("timestamp"),
                    "time_basis": time_basis,
                    "sequence": sequence,
                    "direction": item.get("dialog_direction", "unknown"),
                    "message": (
                        f"SIP/{parts['status_code']} response"
                        if parts["is_response"] and parts["status_code"] is not None
                        else (parts["method"] or "SIP signaling message")
                    ),
                    "reliable_100rel": bool(item.get("reliable_100rel")),
                    "rseq": item.get("rseq"),
                    "rack": item.get("rack"),
                    "related_prack_ref": (
                        prack_link if provisional_prack is not None else None
                    ),
                    "related_provisional_ref": (
                        prack_link if matched_prack is not None else None
                    ),
                    "prack_response_state": (
                        matched_prack.get("state") if matched_prack is not None else None
                    ),
                    "observation_scope": dict(observation_scope),
                    "evidence_refs": evidence_refs,
                    "evidence_ref_count": len(related),
                    "evidence_refs_truncated": len(source_frames.get(frame, [])) > MAX_EVIDENCE_FRAMES,
                }
                if correlation_note:
                    event["correlation_note"] = correlation_note
                if len(per_dialog_events) < available_slots:
                    per_dialog_events.append(event)
                    events.append(event)
                else:
                    events_truncated_by_total_limit += 1

            checks = _dialog_checks(timeline, reliable_rows)
            dialog_state = str(dialog.get("state") or "unknown")
            lifecycle_state = _lifecycle_state(dialog_state)
            event_ids = [item["event_id"] for item in per_dialog_events]
            dialogs_output.append({
                "call_ref": call_ref,
                "dialog_ref": dialog_ref,
                "state": "DERIVED" if tag_confidence == "high" else "CANDIDATE",
                "lifecycle_state": lifecycle_state,
                "source_dialog_state": dialog_state,
                "tag_role_confidence": tag_confidence,
                "initial_invite_frame": initial_frame,
                "first_frame": dialog.get("first_frame"),
                "last_frame": dialog.get("last_frame"),
                "message_count": dialog.get("message_count", len(timeline)),
                "event_count": len(per_dialog_events),
                "event_ids": event_ids,
                "checks": checks[:32],
                "observation_scope": dict(observation_scope),
                "capture_completeness": {
                    "status": (capture_completeness or {}).get("status", "unknown"),
                    "completeness_claim": (capture_completeness or {}).get("completeness_claim", "not_proven"),
                    "metadata_status": (capture_completeness or {}).get("metadata_status", "not_available"),
                },
                "limitations": [
                    "A Dialog is kept separate from sibling To-tag forks.",
                    "Missing messages are reported as not observed in this capture, not as proof of endpoint or network failure.",
                    "Cross-Call-ID registration-to-call identity association is not performed in B4-2.",
                ],
            })

    events_truncated = (
        events_truncated_by_call_group_limit
        + events_truncated_by_dialog_limit
        + events_truncated_by_per_dialog_limit
        + events_truncated_by_total_limit
    )
    omitted_dialog_count = max(
        0, source_dialog_count - len(dialogs_output)
    )
    lifecycle_truncated = bool(
        call_groups_truncated or omitted_dialog_count or events_truncated
    )
    dialogs_output.sort(key=lambda item: (
        item.get("initial_invite_frame") is None,
        item.get("initial_invite_frame") or 0,
        item.get("dialog_ref") or "",
    ))
    return {
        "schema_version": SCHEMA_VERSION,
        "status": "truncated" if lifecycle_truncated else (
            "analyzed" if dialogs_output else "no_dialogs_observed"
        ),
        "source": "communication_analysis.calls.groups[].dialogs[].timeline",
        "call_group_count": min(source_call_group_count, MAX_CALL_GROUPS),
        "source_call_group_count": source_call_group_count,
        "call_groups_truncated": call_groups_truncated,
        "dialog_count": len(dialogs_output),
        "source_dialog_count": source_dialog_count,
        "dialogs_truncated": omitted_dialog_count,
        "dialogs_omitted_by_dialog_limit": dialogs_truncated,
        "dialogs_omitted_by_call_group_limit": dialogs_omitted_by_call_group_limit,
        "event_count": len(events),
        "source_timeline_entry_count": source_timeline_entry_count,
        "events_truncated": events_truncated,
        "truncation": {
            "status": "truncated" if lifecycle_truncated else "complete",
            "call_groups": {
                "source": source_call_group_count,
                "emitted": min(source_call_group_count, MAX_CALL_GROUPS),
                "omitted": call_groups_truncated,
            },
            "dialogs": {
                "source": source_dialog_count,
                "emitted": len(dialogs_output),
                "omitted": omitted_dialog_count,
            },
            "events": {
                "source_timeline_entries": source_timeline_entry_count,
                "emitted": len(events),
                "omitted_by_projection_limits": events_truncated,
                "omission_reasons": {
                    "call_group_limit": events_truncated_by_call_group_limit,
                    "dialog_limit": events_truncated_by_dialog_limit,
                    "per_dialog_event_limit": events_truncated_by_per_dialog_limit,
                    "total_event_limit": events_truncated_by_total_limit,
                },
            },
        },
        "limits": {
            "max_call_groups": MAX_CALL_GROUPS,
            "max_dialogs": MAX_DIALOGS,
            "max_events": MAX_EVENTS,
            "max_events_per_dialog": MAX_EVENTS_PER_DIALOG,
            "max_evidence_frames_per_event": MAX_EVIDENCE_FRAMES,
        },
        "observation_scope": dict(observation_scope),
        "chronology": {
            "time_basis": time_basis,
            "timestamp_completeness": chronology.get("timestamp_completeness", "unknown"),
            "caveat": chronology.get("caveat"),
        },
        "dialogs": dialogs_output,
        "events": events,
        "limitations": [
            "This is an additive projection of existing SIP/Dialog facts; it does not introduce a second SIP parser.",
            "Raw Call-ID, From/To tags, Contact URIs, Authorization values and media payload are not copied into this projection.",
            "SIP transaction references are emitted only when CSeq method/number and Via branch/sent-by are available.",
            "A capture-window boundary or missing observation direction can leave a lifecycle check not observed or incomplete.",
        ],
    }
