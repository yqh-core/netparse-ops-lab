"""Per-Dialog SDP/effective-media lifecycle projection.

This module joins already-decoded SDP contracts to the existing
communication_lifecycle.v1 projection. It does not parse SIP/SDP/RTP again,
does not infer Dialog identity from tuples/timestamps, and never exports raw
Call-ID, SIP tags, media endpoints or payload.
"""
from __future__ import annotations

import math
from collections import defaultdict
from typing import Any

from .communication_lifecycle import _opaque_ref


SCHEMA_VERSION = "per_dialog_media_lifecycle.v1"
MAX_DIALOGS = 2000
MAX_CONTRACTS = 40000
MAX_CONTRACTS_PER_DIALOG = 2000
MAX_EVENTS = 40000
MAX_EVENTS_PER_DIALOG = 2000
MAX_EVIDENCE_FRAMES = 8
MAX_RTP_STOP_ASSESSMENTS = 4000
MAX_RTP_STOP_ASSESSMENTS_PER_DIALOG = 64


def _frame_number(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if number > 0 else None


def _tag_set(value: Any) -> tuple[str, ...] | None:
    if not isinstance(value, (list, tuple)):
        return None
    tags = [item for item in value if isinstance(item, str) and item]
    if len(tags) != 2 or len(set(tags)) != 2:
        return None
    return tuple(sorted(tags))


def _finite_time(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _contract_state(contract: dict[str, Any]) -> str:
    source_state = str(contract.get("state") or "").strip().lower()
    if source_state == "not_rtp_media":
        return "non_rtp_media"
    if source_state in {
        "media_rejected_or_disabled",
        "offer_answer_media_section_count_mismatch",
    }:
        return "rejected_or_disabled"
    if source_state == "inactive":
        return "held_or_inactive"
    if source_state == "negotiated" and contract.get("negotiated") is True:
        return "negotiated_active" if contract.get("active") is True else "held_or_inactive"
    return "unresolved"


def _event_type(current: str, previous: str | None) -> str:
    if current == "negotiated_active":
        if previous is None:
            return "media_contract_activated"
        if previous == "held_or_inactive":
            return "media_contract_resumed"
        return "media_contract_changed"
    if current == "held_or_inactive":
        return "media_contract_held"
    if current == "rejected_or_disabled":
        return "media_contract_rejected"
    return "media_contract_unresolved"


def _evidence_ref(frame: int | None, scope: dict[str, Any]) -> dict[str, Any] | None:
    if frame is None:
        return None
    return {
        "type": "frame",
        "frame": frame,
        "capture_id": scope.get("capture_id"),
        "section_index": scope.get("section_index"),
        "interface_id": scope.get("interface_id"),
    }


def _scope_parts(scope: dict[str, Any]) -> tuple[Any, Any, Any]:
    return (
        scope.get("capture_id"),
        scope.get("section_index"),
        scope.get("interface_id"),
    )


def _rtp_contract_identity(
    call_id: Any,
    negotiation_id: Any,
    media_index: Any,
    mid: Any,
    offer_frame: Any,
    answer_frame: Any,
) -> tuple[str, str, int, str | None, int, int] | None:
    """Return a complete SDP identity; never substitute tuple/SSRC/time keys."""
    if not isinstance(call_id, str) or not call_id:
        return None
    if not isinstance(negotiation_id, str) or not negotiation_id:
        return None
    if isinstance(media_index, bool) or not isinstance(media_index, int):
        return None
    if not 0 <= media_index <= 65535:
        return None
    if mid is not None and (not isinstance(mid, str) or not mid):
        return None
    offer = _frame_number(offer_frame)
    answer = _frame_number(answer_frame)
    if offer is None or answer is None:
        return None
    return (call_id, negotiation_id, media_index, mid, offer, answer)


def _index_rtp_stop_assessments(
    analysis: dict[str, Any],
    observation_scope: dict[str, Any],
) -> dict[tuple[str, str, int, str | None, int, int], list[dict[str, Any]]]:
    """Index assessments only through an exact SDP flow/MediaLeg identity."""
    media = analysis.get("media")
    if not isinstance(media, dict):
        return {}
    flows = media.get("rtp_flows")
    legs = media.get("media_legs")
    if not isinstance(flows, list) or not isinstance(legs, list):
        return {}

    indexed: dict[tuple[str, str, int, str | None, int, int], list[dict[str, Any]]] = defaultdict(list)
    for leg in legs[:MAX_RTP_STOP_ASSESSMENTS]:
        if not isinstance(leg, dict):
            continue
        if leg.get("relation_state") != "matched_local_sdp":
            continue
        if leg.get("observation_scope") != observation_scope:
            continue
        flow_index = leg.get("rtp_flow_index")
        if isinstance(flow_index, bool) or not isinstance(flow_index, int):
            continue
        if not 0 <= flow_index < len(flows):
            continue
        flow = flows[flow_index]
        if not isinstance(flow, dict):
            continue
        match = flow.get("media_match")
        if not isinstance(match, dict):
            continue
        identity = _rtp_contract_identity(
            flow.get("call_id"),
            flow.get("negotiation_id"),
            flow.get("media_index"),
            flow.get("mid"),
            match.get("offer_frame"),
            match.get("answer_frame"),
        )
        if identity is None:
            continue
        # The duplicate identity fields in the decoder projection must agree.
        if any((
            match.get("call_id") != flow.get("call_id"),
            match.get("negotiation_id") != flow.get("negotiation_id"),
            match.get("media_index") != flow.get("media_index"),
            match.get("mid") != flow.get("mid"),
        )):
            continue
        media_section = leg.get("media_section")
        negotiation = leg.get("negotiation")
        if not isinstance(media_section, dict) or not isinstance(negotiation, dict):
            continue
        leg_identity = _rtp_contract_identity(
            identity[0], identity[1],
            media_section.get("media_index"), media_section.get("mid"),
            negotiation.get("offer_frame"), negotiation.get("answer_frame"),
        )
        if leg_identity != identity:
            continue
        assessment = leg.get("rtp_stop_assessment")
        if not isinstance(assessment, dict):
            continue
        status = assessment.get("status")
        if status not in {"not_assessed", "unknown", "not_triggered", "candidate"}:
            continue
        reasons = assessment.get("reason_codes")
        if not isinstance(reasons, list):
            reasons = []
        safe_reasons = [
            item for item in reasons
            if isinstance(item, str)
            and 1 <= len(item) <= 80
            and item.isascii()
            and all(char.islower() or char.isdigit() or char == "_" for char in item)
        ][:12]
        last_frame = _frame_number(assessment.get("last_rtp_frame"))
        indexed[identity].append({
            "status": status,
            "candidate": status == "candidate" and assessment.get("candidate") is True,
            "reason_codes": safe_reasons,
            "media_index": identity[2],
            "last_rtp_frame": last_frame,
            "last_rtp_timestamp": _finite_time(assessment.get("last_rtp_timestamp")),
            "quiet_interval_ms": _finite_time(assessment.get("quiet_interval_ms")),
            "max_silence_ms": _finite_time(assessment.get("max_silence_ms")),
            "evidence_kind": assessment.get("evidence_kind")
            if assessment.get("evidence_kind") in {"OBSERVED", "DERIVED", "HYPOTHESIS"}
            else "UNKNOWN",
        })
    return indexed


def build_per_dialog_media_lifecycle(
    analysis: dict[str, Any],
    *,
    observation_scope: dict[str, Any],
    communication_lifecycle: dict[str, Any],
    internal_rtp_stop_context_sink: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Create a bounded, anonymous per-Dialog view of existing media contracts."""
    lifecycle_scope = communication_lifecycle.get("observation_scope")
    scope_valid = (
        isinstance(lifecycle_scope, dict)
        and lifecycle_scope == observation_scope
        and bool(observation_scope.get("capture_id"))
        and "section_index" in observation_scope
        and "interface_id" in observation_scope
    )
    scope_parts = _scope_parts(observation_scope)
    chronology = analysis.get("chronology")
    chronology = chronology if isinstance(chronology, dict) else {}
    timestamp_complete = chronology.get("timestamp_completeness") == "complete"

    lifecycle_dialogs = communication_lifecycle.get("dialogs")
    if not isinstance(lifecycle_dialogs, list):
        lifecycle_dialogs = []
    lifecycle_events = communication_lifecycle.get("events")
    if not isinstance(lifecycle_events, list):
        lifecycle_events = []

    lifecycle_by_ref: dict[str, list[dict[str, Any]]] = defaultdict(list)
    events_by_dialog_frame: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for item in lifecycle_dialogs[:MAX_DIALOGS]:
        if isinstance(item, dict) and isinstance(item.get("dialog_ref"), str):
            lifecycle_by_ref[item["dialog_ref"]].append(item)
    for event in lifecycle_events[:MAX_EVENTS]:
        if not isinstance(event, dict):
            continue
        dialog_ref = event.get("dialog_ref")
        frame = _frame_number(event.get("frame"))
        if isinstance(dialog_ref, str) and frame is not None:
            events_by_dialog_frame[(dialog_ref, frame)].append(event)

    # Only exact Call-ID + complete two-tag Dialog identity is used to derive
    # opaque references. Tuples, addresses, ports, SSRCs and time proximity
    # are deliberately not candidate keys.
    source_dialogs: dict[tuple[str, tuple[str, ...]], list[dict[str, Any]]] = defaultdict(list)
    source_locators: dict[str, list[tuple[int, int]]] = defaultdict(list)
    call_groups = analysis.get("calls")
    call_groups = call_groups.get("groups") if isinstance(call_groups, dict) else []
    if not isinstance(call_groups, list):
        call_groups = []
    for call_index, call in enumerate(call_groups[:500]):
        if not isinstance(call, dict):
            continue
        call_id = call.get("call_id")
        if not isinstance(call_id, str) or not call_id:
            continue
        dialogs = call.get("dialogs")
        if not isinstance(dialogs, list):
            continue
        for dialog_index, dialog in enumerate(dialogs[:MAX_DIALOGS]):
            if not isinstance(dialog, dict):
                continue
            tags = _tag_set(dialog.get("local_or_remote_tags"))
            if tags is None:
                continue
            call_ref = _opaque_ref("call", *scope_parts, call_id)
            dialog_ref = _opaque_ref("dialog", *scope_parts, call_id, list(tags))
            source_dialogs[(call_id, tags)].append({
                "call_ref": call_ref,
                "dialog_ref": dialog_ref,
                "source": dialog,
                "source_call_index": call_index,
                "source_dialog_index": dialog_index,
            })
            source_locators[dialog_ref].append((call_index, dialog_index))

    rtp_assessments_by_contract = _index_rtp_stop_assessments(analysis, observation_scope)
    per_dialog: dict[str, dict[str, Any]] = {}
    for dialog in lifecycle_dialogs[:MAX_DIALOGS]:
        if not isinstance(dialog, dict):
            continue
        dialog_ref = dialog.get("dialog_ref")
        if not isinstance(dialog_ref, str):
            continue
        locators = source_locators.get(dialog_ref, [])
        unique_locator = locators[0] if len(locators) == 1 else (None, None)
        per_dialog[dialog_ref] = {
            "call_ref": dialog.get("call_ref"),
            "dialog_ref": dialog_ref,
            "source_call_index": unique_locator[0],
            "source_dialog_index": unique_locator[1],
            "association_status": "DERIVED" if dialog.get("state") == "DERIVED" else "CANDIDATE",
            "contract_refs": [],
            "events": [],
            "rtp_stop_assessments": [],
            "rtp_stop_assessments_truncated": 0,
            "limitations": [],
        }

    sdp = analysis.get("sdp")
    sdp = sdp if isinstance(sdp, dict) else {}
    negotiations = sdp.get("negotiations")
    negotiations = negotiations if isinstance(negotiations, list) else []
    negotiation_by_id = {
        item.get("negotiation_id"): item
        for item in negotiations
        if isinstance(item, dict) and isinstance(item.get("negotiation_id"), str)
    }
    contracts = sdp.get("effective_media_contracts")
    contracts = contracts if isinstance(contracts, list) else []
    contracts_truncated = max(0, len(contracts) - MAX_CONTRACTS)
    contract_rows: list[dict[str, Any]] = []
    unresolved_contracts: list[dict[str, Any]] = []
    association_counts = {"DERIVED": 0, "CANDIDATE": 0, "UNKNOWN": 0}

    for source_contract in contracts[:MAX_CONTRACTS]:
        if not isinstance(source_contract, dict):
            continue
        call_id = source_contract.get("call_id")
        if not isinstance(call_id, str) or not call_id:
            call_id = None
        tags = _tag_set(source_contract.get("dialog_tags"))
        offer_frame = _frame_number(source_contract.get("offer_frame"))
        answer_frame = _frame_number(source_contract.get("answer_frame"))
        media_index_value = source_contract.get("media_index")
        media_index = (
            int(media_index_value)
            if isinstance(media_index_value, int) and not isinstance(media_index_value, bool)
            and 0 <= media_index_value <= 65535 else None
        )
        mid = source_contract.get("mid")
        media_type = source_contract.get("media")
        negotiation_id = source_contract.get("negotiation_id")
        candidate_ref = _opaque_ref(
            "media-contract-candidate",
            *scope_parts,
            negotiation_id,
            media_index,
            mid,
            answer_frame,
        )
        association_status = "UNKNOWN"
        association_reason = "no_unique_dialog_match"
        linked_dialog: dict[str, Any] | None = None
        lifecycle_event: dict[str, Any] | None = None
        source_dialog: dict[str, Any] | None = None

        if not scope_valid:
            association_reason = "observation_scope_mismatch"
        elif call_id is None or tags is None or media_index is None:
            association_reason = "incomplete_dialog_identity"

        if scope_valid and call_id is not None and tags is not None and media_index is not None:
            matches = source_dialogs.get((call_id, tags), [])
            if len(matches) == 1:
                source_match = matches[0]
                source_dialog = source_match["source"]
                life_matches = lifecycle_by_ref.get(source_match["dialog_ref"], [])
                negotiation = (
                    negotiation_by_id.get(negotiation_id)
                    if isinstance(negotiation_id, str) else None
                )
                negotiation_matches = (
                    isinstance(negotiation, dict)
                    and negotiation.get("call_id") == call_id
                    and _tag_set(negotiation.get("dialog_tags")) == tags
                    and _frame_number(negotiation.get("offer_frame")) == offer_frame
                    and _frame_number(negotiation.get("answer_frame")) == answer_frame
                )
                if len(life_matches) == 1:
                    source_lifecycle_dialog = life_matches[0]
                    timeline = source_dialog.get("timeline")
                    timeline_frames = {
                        _frame_number(item.get("frame"))
                        for item in timeline if isinstance(item, dict)
                    } if isinstance(timeline, list) else set()
                    linked_events = (
                        events_by_dialog_frame.get((source_match["dialog_ref"], answer_frame), [])
                        if answer_frame is not None else []
                    )
                    if not negotiation_matches:
                        # A Dialog match alone is insufficient when the
                        # contract's negotiation identity cannot be verified.
                        association_status = "UNKNOWN"
                        association_reason = "negotiation_identity_mismatch"
                    elif (
                        answer_frame is not None
                        and answer_frame in timeline_frames
                        and len(linked_events) == 1
                    ):
                        linked_dialog = source_lifecycle_dialog
                        lifecycle_event = linked_events[0]
                        association_status = (
                            "DERIVED"
                            if source_dialog.get("tag_role_confidence") == "high"
                            and linked_dialog.get("state") == "DERIVED"
                            else "CANDIDATE"
                        )
                        association_reason = (
                            "exact_dialog_and_event_match"
                            if association_status == "DERIVED"
                            else "dialog_or_tag_role_confidence_limited"
                        )
                    else:
                        linked_dialog = source_lifecycle_dialog
                        association_status = "CANDIDATE"
                        association_reason = "negotiation_event_evidence_incomplete"
                else:
                    association_status = "UNKNOWN"
                    association_reason = "lifecycle_dialog_not_unique"
            elif len(matches) > 1:
                association_status = "UNKNOWN"
                association_reason = "ambiguous_multiple_dialog_matches"

        contract_ref = (
            _opaque_ref(
                "media-contract",
                *scope_parts,
                linked_dialog.get("dialog_ref"),
                negotiation_id,
                media_index,
                mid,
                answer_frame,
            )
            if linked_dialog is not None else candidate_ref
        )
        media_section_ref = (
            _opaque_ref(
                "media-section",
                *scope_parts,
                linked_dialog.get("dialog_ref"),
                media_index,
                mid,
                media_type,
            )
            if linked_dialog is not None else None
        )
        state = _contract_state(source_contract)
        if association_status != "DERIVED":
            state = "incomplete" if association_status == "CANDIDATE" else "unresolved"
        if answer_frame is None or offer_frame is None:
            state = "incomplete"
            association_status = "CANDIDATE" if linked_dialog is not None else "UNKNOWN"

        # This optional side-channel is consumed only by the in-process Service.
        # It deliberately stays out of the public lifecycle schema so raw
        # Call-ID/tags can never leak into a report or packet export.
        if internal_rtp_stop_context_sink is not None and association_status == "DERIVED":
            source_dialog_state = source_dialog.get("state") if isinstance(source_dialog, dict) else None
            if not isinstance(source_dialog_state, str):
                source_dialog_state = "unknown"
            allowed_directions = source_contract.get("rtp_allowed_directions")
            if not isinstance(allowed_directions, (list, tuple)):
                allowed_directions = []
            safe_allowed_directions = [
                item for item in allowed_directions
                if item in {"offerer_to_answerer", "answerer_to_offerer"}
            ]
            dialog_is_established = source_dialog_state in {"established", "established_observed"}
            media_active = (
                dialog_is_established
                and state == "negotiated_active"
                and source_contract.get("active") is True
                and source_contract.get("negotiated") is True
            )
            released = (
                True if source_dialog_state in {"released_observed", "terminated"}
                else False if dialog_is_established
                else None
            )
            held = (
                True if state == "held_or_inactive"
                else False if media_active
                else None
            )
            revision_stable = (
                True
                if dialog_is_established
                and media_active
                and source_contract.get("effective_until") is None
                else False
                if source_contract.get("effective_until") is not None
                else None
            )
            internal_rtp_stop_context_sink.append({
                "observation_scope": dict(observation_scope),
                "dialog_ref": linked_dialog.get("dialog_ref") if linked_dialog else None,
                "media_contract_ref": contract_ref,
                "media_section_ref": media_section_ref,
                "media_leg_identity": {
                    "call_id": call_id,
                    "negotiation_id": negotiation_id,
                    "media_index": media_index,
                    "mid": mid,
                    "offer_frame": offer_frame,
                    "answer_frame": answer_frame,
                },
                "dialog_state": {
                    "association_status": "DERIVED",
                    "dialog_tags": list(tags or ()),
                    "state": "established" if dialog_is_established else source_dialog_state,
                    "media_active": media_active,
                    "released": released,
                    "held": held,
                    "revision_stable": revision_stable,
                },
                "media_contract": {
                    "state": state,
                    "active": source_contract.get("active") is True,
                    "negotiated": source_contract.get("negotiated") is True,
                    "rtp_allowed_directions": safe_allowed_directions,
                    "effective_until": _finite_time(source_contract.get("effective_until")),
                },
            })

        contract_rows.append({
            "contract_ref": contract_ref,
            "media_section_ref": media_section_ref,
            "call_ref": linked_dialog.get("call_ref") if linked_dialog else None,
            "dialog_ref": linked_dialog.get("dialog_ref") if linked_dialog else None,
            "association_status": association_status,
            "association_reason": association_reason,
            "contract_state": state,
            "media_index": media_index,
            "media_type": media_type if isinstance(media_type, str) else None,
            "mid_present": isinstance(mid, str) and bool(mid),
            "exchange_type": source_contract.get("exchange_type"),
            "early_media": bool(source_contract.get("early_media")),
            "offer_frame": offer_frame,
            "answer_frame": answer_frame,
            "effective_from": (
                _finite_time(source_contract.get("effective_from"))
                if timestamp_complete else None
            ),
            "effective_until": (
                _finite_time(source_contract.get("effective_until"))
                if timestamp_complete else None
            ),
            "release_frame": _frame_number(source_contract.get("release_frame")),
            "release_response_code": source_contract.get("release_response_code"),
            "direction_state": source_contract.get("direction_negotiation_state"),
            "offer_direction": source_contract.get("offer_direction"),
            "answer_direction": source_contract.get("answer_direction"),
            "lifecycle_event_ref": lifecycle_event.get("event_id") if lifecycle_event else None,
            "negotiation_present": negotiation_id in negotiation_by_id,
        })
        association_counts[association_status] += 1
        if linked_dialog is None:
            if len(unresolved_contracts) < MAX_EVIDENCE_FRAMES * 32:
                unresolved_contracts.append({
                    "contract_ref": contract_ref,
                    "association_status": association_status,
                    "association_reason": association_reason,
                    "contract_state": state,
                    "offer_frame": offer_frame,
                    "answer_frame": answer_frame,
                    "limitation": (
                        "The contract has no unique two-tag Dialog match in this capture scope; "
                        "no tuple, address or timestamp fallback is attempted."
                    ),
                })
            continue

        row = contract_rows[-1]
        dialog_output = per_dialog.get(linked_dialog["dialog_ref"])
        if dialog_output is None:
            continue
        if len(dialog_output["contract_refs"]) >= MAX_CONTRACTS_PER_DIALOG:
            dialog_output["limitations"].append("Per-Dialog media contract output limit reached.")
            # Exclude the over-limit row from the later event projection as
            # well; otherwise the event cap could be bypassed indirectly.
            row["dialog_ref"] = None
            row["call_ref"] = None
            row["media_section_ref"] = None
            row["contract_state"] = "incomplete"
            row["association_status"] = "CANDIDATE"
            contracts_truncated += 1
            continue
        dialog_output["contract_refs"].append(contract_ref)
        # Only a fully-derived Dialog/SDP match can receive an RTP assessment.
        # Candidate Dialog links remain visible as such, but are not upgraded by
        # a transport tuple, SSRC, endpoint address or timestamp heuristic.
        if association_status == "DERIVED":
            identity = _rtp_contract_identity(
                call_id, negotiation_id, media_index, mid, offer_frame, answer_frame,
            )
            if identity is not None:
                for assessment in rtp_assessments_by_contract.get(identity, []):
                    if len(dialog_output["rtp_stop_assessments"]) >= MAX_RTP_STOP_ASSESSMENTS_PER_DIALOG:
                        dialog_output["rtp_stop_assessments_truncated"] += 1
                        continue
                    dialog_output["rtp_stop_assessments"].append({
                        **assessment,
                        "contract_ref": contract_ref,
                        "media_section_ref": media_section_ref,
                        "media_type": media_type if isinstance(media_type, str) else None,
                    })

    if not scope_valid:
        for item in per_dialog.values():
            item["association_status"] = "UNKNOWN"
            item["limitations"].append("Observation scope is absent or does not match communication_lifecycle.v1.")
        unresolved_contracts = unresolved_contracts[:MAX_EVIDENCE_FRAMES * 32]

    rows_by_section: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in contract_rows:
        if isinstance(row.get("dialog_ref"), str) and isinstance(row.get("media_section_ref"), str):
            rows_by_section[(row["dialog_ref"], row["media_section_ref"])].append(row)

    total_events = 0
    events_truncated = 0
    for (dialog_ref, _section_ref), rows in rows_by_section.items():
        rows.sort(key=lambda item: (
            item.get("answer_frame") is None,
            item.get("answer_frame") or 0,
            item.get("contract_ref") or "",
        ))
        dialog_output = per_dialog.get(dialog_ref)
        if dialog_output is None:
            continue
        previous_state: str | None = None
        for row in rows:
            state = row["contract_state"]
            if state in {"incomplete", "unresolved"}:
                event_type = "media_contract_unresolved"
            else:
                event_type = _event_type(state, previous_state)
            event_frame = row.get("answer_frame")
            evidence_refs = [
                ref for ref in (
                    _evidence_ref(row.get("offer_frame"), observation_scope),
                    _evidence_ref(row.get("answer_frame"), observation_scope),
                ) if ref is not None
            ][:MAX_EVIDENCE_FRAMES]
            event_ref = _opaque_ref(
                "media-event",
                *scope_parts,
                dialog_ref,
                row["contract_ref"],
                event_type,
                event_frame,
            )
            event = {
                "event_ref": event_ref,
                "dialog_ref": dialog_ref,
                "contract_ref": row["contract_ref"],
                "lifecycle_event_ref": row.get("lifecycle_event_ref"),
                "event_type": event_type,
                "contract_state": state,
                "media_section_ref": row["media_section_ref"],
                "media_index": row.get("media_index"),
                "media_type": row.get("media_type"),
                "frame": event_frame,
                "effective_from": row.get("effective_from"),
                "effective_until": row.get("effective_until"),
                "time_basis": "capture_timestamp" if timestamp_complete else "frame_evidence_only",
                "evidence_status": "OBSERVED" if event_frame is not None else "INCOMPLETE",
                "correlation_status": row.get("association_status"),
                "evidence_refs": evidence_refs,
            }
            if len(dialog_output["events"]) < MAX_EVENTS_PER_DIALOG and total_events < MAX_EVENTS:
                dialog_output["events"].append(event)
                total_events += 1
            else:
                events_truncated += 1
                dialog_output["limitations"].append("Media lifecycle event output limit reached.")
            previous_state = state if state not in {"unresolved", "incomplete"} else previous_state

            release_frame = row.get("release_frame")
            if release_frame is not None and row.get("release_response_code") is not None:
                release_ref = _evidence_ref(release_frame, observation_scope)
                release_event_ref = _opaque_ref(
                    "media-event",
                    *scope_parts,
                    dialog_ref,
                    row["contract_ref"],
                    "media_contract_released",
                    release_frame,
                )
                if len(dialog_output["events"]) < MAX_EVENTS_PER_DIALOG and total_events < MAX_EVENTS:
                    dialog_output["events"].append({
                        "event_ref": release_event_ref,
                        "dialog_ref": dialog_ref,
                        "contract_ref": row["contract_ref"],
                        "lifecycle_event_ref": (
                            events_by_dialog_frame.get((dialog_ref, release_frame), [{}])[0].get("event_id")
                        ),
                        "event_type": "media_contract_released",
                        "contract_state": row["contract_state"],
                        "media_section_ref": row["media_section_ref"],
                        "media_index": row.get("media_index"),
                        "media_type": row.get("media_type"),
                        "frame": release_frame,
                        "effective_from": row.get("effective_until"),
                        "effective_until": None,
                        "time_basis": "capture_timestamp" if timestamp_complete else "frame_evidence_only",
                        "evidence_status": "OBSERVED",
                        "correlation_status": row.get("association_status"),
                        "release_response_code": row.get("release_response_code"),
                        "evidence_refs": [release_ref] if release_ref else [],
                    })
                    total_events += 1
                else:
                    events_truncated += 1
                    dialog_output["limitations"].append("Media lifecycle event output limit reached.")

    total_rtp_stop_assessments = 0
    total_rtp_stop_assessments_truncated = 0
    for dialog_output in per_dialog.values():
        dialog_output["contract_count"] = len(dialog_output["contract_refs"])
        dialog_output["event_count"] = len(dialog_output["events"])
        total_rtp_stop_assessments += len(dialog_output["rtp_stop_assessments"])
        total_rtp_stop_assessments_truncated += dialog_output["rtp_stop_assessments_truncated"]
        if not dialog_output["contract_refs"]:
            dialog_output["limitations"].append("No uniquely associated SDP media contracts were observed.")

    status = (
        "scope_mismatch" if not scope_valid else
        "analyzed" if contract_rows else "no_media_contracts_observed"
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "source": "communication_analysis.sdp.effective_media_contracts + communication_lifecycle.v1",
        "observation_scope": dict(observation_scope),
        "timestamp_completeness": chronology.get("timestamp_completeness", "unknown"),
        "dialog_count": len(per_dialog),
        "contract_count": len(contract_rows),
        "event_count": total_events,
        "rtp_stop_assessment_count": total_rtp_stop_assessments,
        "rtp_stop_assessments_truncated": total_rtp_stop_assessments_truncated,
        "association_counts": association_counts,
        "contracts_truncated": contracts_truncated,
        "events_truncated": events_truncated,
        "unmatched_contract_count": max(0, association_counts["UNKNOWN"] + association_counts["CANDIDATE"]),
        "unmatched_contracts": unresolved_contracts,
        "limits": {
            "max_dialogs": MAX_DIALOGS,
            "max_contracts": MAX_CONTRACTS,
            "max_contracts_per_dialog": MAX_CONTRACTS_PER_DIALOG,
            "max_events": MAX_EVENTS,
            "max_events_per_dialog": MAX_EVENTS_PER_DIALOG,
            "max_evidence_frames_per_event": MAX_EVIDENCE_FRAMES,
            "max_rtp_stop_assessments": MAX_RTP_STOP_ASSESSMENTS,
            "max_rtp_stop_assessments_per_dialog": MAX_RTP_STOP_ASSESSMENTS_PER_DIALOG,
        },
        "dialogs": list(per_dialog.values())[:MAX_DIALOGS],
        "limitations": [
            "This is an additive projection of existing SDP facts and communication_lifecycle.v1; no second SIP/SDP parser is introduced.",
            "Dialog correlation requires a unique complete two-tag set and matching observation scope; no IP/port/SSRC/time-nearness fallback is used.",
            "Raw Call-ID, From/To tags, SDP body, media endpoints, authentication data and media payload are not emitted.",
            "RTP packet visibility does not prove endpoint playback or user-perceived audio quality.",
            "Capture timestamp gaps or incomplete observations prevent wall-clock interval claims.",
        ],
    }
