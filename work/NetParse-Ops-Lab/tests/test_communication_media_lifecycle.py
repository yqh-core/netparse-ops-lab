from __future__ import annotations

from netparse.communication_lifecycle import build_communication_lifecycle
from netparse.communication_media_lifecycle import (
    SCHEMA_VERSION,
    build_per_dialog_media_lifecycle,
)


SCOPE = {
    "capture_id": "capture-test-123",
    "section_index": 0,
    "interface_id": 1,
}


def _sip_message(frame: int, label: str, method: str, cseq: int, branch: str):
    return {
        "frame": frame,
        "timestamp": float(frame),
        "message": label,
        "cseq": {"number": cseq, "method": method},
        "via_branch": branch,
        "via_sent_by": "ua.example",
        "from_tag": "private-from-tag",
        "to_tag": "private-to-tag",
        "dialog_direction": "initiator_to_responder",
    }


def _dialog(tags=("private-from-tag", "private-to-tag"), *, duplicate=False):
    timeline = [
        _sip_message(1, "INVITE", "INVITE", 1, "z9hG4bK-invite"),
        _sip_message(2, "SIP/200 OK", "INVITE", 1, "z9hG4bK-invite"),
        _sip_message(3, "ACK", "ACK", 1, "z9hG4bK-ack"),
        _sip_message(4, "BYE", "BYE", 2, "z9hG4bK-bye"),
        _sip_message(5, "SIP/200 OK", "BYE", 2, "z9hG4bK-bye"),
    ]
    return {
        "dialog_id": "private-dialog",
        "local_or_remote_tags": list(tags),
        "tag_role_confidence": "high",
        "initial_invite_frame": 1,
        "first_frame": 1,
        "last_frame": 5,
        "message_count": len(timeline),
        "state": "released_observed",
        "timeline": timeline,
        "reliable_provisional_responses": [],
    }


def _contract(call_id, tags, negotiation_id="neg-1", *, mid="private-audio-mid", release=True, answer=2):
    return {
        "negotiation_id": negotiation_id,
        "call_id": call_id,
        "dialog_tags": list(tags),
        "cseq_number": 1,
        "method": "INVITE",
        "exchange_type": "invite_offer_answer",
        "early_media": False,
        "offer_frame": 1,
        "answer_frame": answer,
        "effective_from": float(answer),
        "effective_until": 5.0 if release else None,
        "media_index": 0,
        "mid": mid,
        "media": "audio",
        "protocol": "RTP/AVP",
        "active": True,
        "negotiated": True,
        "rtcp_eligible": True,
        "state": "negotiated",
        "direction_negotiation_state": "compatible",
        "offer_direction": "sendrecv",
        "answer_direction": "sendrecv",
        "rtp_allowed_directions": ["offerer_to_answerer", "answerer_to_offerer"],
        "release_frame": 5 if release else None,
        "release_response_code": 200 if release else None,
        "offer_rtp_endpoint": ("192.0.2.10", 40000),
        "answer_rtp_endpoint": ("198.51.100.20", 50000),
    }


def _analysis(dialogs, contracts, *, timestamp_completeness="complete"):
    call_id = "private-call-id"
    return {
        "chronology": {
            "source": "capture_timestamp" if timestamp_completeness == "complete" else "capture_frame_order_fallback",
            "timestamp_completeness": timestamp_completeness,
            "caveat": "synthetic test",
        },
        "calls": {"groups": [{"call_id": call_id, "dialogs": dialogs}]},
        "sdp": {
            "negotiations": [
                {
                    "negotiation_id": contract["negotiation_id"],
                    "call_id": call_id,
                    "dialog_tags": contract["dialog_tags"],
                    "offer_frame": contract["offer_frame"],
                    "answer_frame": contract["answer_frame"],
                    "exchange_type": contract["exchange_type"],
                }
                for contract in contracts
            ],
            "effective_media_contracts": contracts,
        },
    }


def _build(analysis, scope=SCOPE):
    lifecycle = build_communication_lifecycle(
        analysis,
        observation_scope=scope,
        capture_completeness={"status": "unknown", "completeness_claim": "not_proven"},
    )
    return lifecycle, build_per_dialog_media_lifecycle(
        analysis,
        observation_scope=scope,
        communication_lifecycle=lifecycle,
    )


def test_media_lifecycle_joins_contract_to_exact_dialog_and_answer_event_without_leaking_identifiers():
    tags = ("private-from-tag", "private-to-tag")
    analysis = _analysis([_dialog(tags)], [_contract("private-call-id", tags)])
    lifecycle, media = _build(analysis)

    assert media["schema_version"] == SCHEMA_VERSION
    assert media["status"] == "analyzed"
    assert media["association_counts"] == {"DERIVED": 1, "CANDIDATE": 0, "UNKNOWN": 0}
    assert media["dialog_count"] == 1
    dialog = media["dialogs"][0]
    source_dialog = lifecycle["dialogs"][0]
    assert dialog["dialog_ref"] == source_dialog["dialog_ref"]
    assert dialog["call_ref"] == source_dialog["call_ref"]
    assert dialog["source_call_index"] == 0
    assert dialog["source_dialog_index"] == 0
    assert dialog["contract_count"] == 1
    events = dialog["events"]
    assert [item["event_type"] for item in events] == [
        "media_contract_activated",
        "media_contract_released",
    ]
    assert events[0]["frame"] == 2
    assert events[0]["lifecycle_event_ref"] == next(
        item["event_id"] for item in lifecycle["events"] if item["dialog_ref"] == dialog["dialog_ref"] and item["frame"] == 2
    )
    assert events[1]["frame"] == 5
    serialized = repr(media)
    assert "offer_rtp_endpoint" not in serialized
    assert "answer_rtp_endpoint" not in serialized
    for private_value in (
        "private-call-id", "private-from-tag", "private-to-tag",
        "192.0.2.10", "198.51.100.20", "private-audio-mid",
    ):
        assert private_value not in serialized
    assert "media_section_ref" in events[0]


def test_forked_media_contracts_are_linked_to_distinct_dialog_refs_and_release_stays_local():
    call_id = "private-call-id"
    left_tags = ("caller-tag", "callee-left")
    right_tags = ("caller-tag", "callee-right")
    left = _dialog(left_tags)
    right = _dialog(right_tags)
    left["timeline"] = [
        _sip_message(1, "INVITE", "INVITE", 1, "z9hG4bK-invite"),
        _sip_message(2, "SIP/200 OK", "INVITE", 1, "z9hG4bK-invite"),
        _sip_message(3, "ACK", "ACK", 1, "z9hG4bK-ack"),
    ]
    left["last_frame"] = 3
    left["message_count"] = 3
    left["state"] = "established_observed"
    left_contract = _contract(call_id, left_tags, "left-neg", release=False)
    right_contract = _contract(call_id, right_tags, "right-neg", release=True)
    analysis = _analysis([left, right], [left_contract, right_contract])
    lifecycle, media = _build(analysis)

    assert media["association_counts"]["DERIVED"] == 2
    assert len(media["dialogs"]) == 2
    by_ref = {item["dialog_ref"]: item for item in media["dialogs"]}
    assert len(by_ref) == 2
    left_dialog = next(item for item in media["dialogs"] if item["events"][0]["frame"] == 2 and not any(e["event_type"] == "media_contract_released" for e in item["events"]))
    right_dialog = next(item for item in media["dialogs"] if any(e["event_type"] == "media_contract_released" for e in item["events"]))
    assert left_dialog["dialog_ref"] != right_dialog["dialog_ref"]
    assert left_dialog["call_ref"] == right_dialog["call_ref"]
    assert all(event["dialog_ref"] == left_dialog["dialog_ref"] for event in left_dialog["events"])
    assert all(event["dialog_ref"] == right_dialog["dialog_ref"] for event in right_dialog["events"])
    assert lifecycle["dialog_count"] == 2


def test_duplicate_source_dialog_identity_is_not_resolved_by_order_or_tuple_fallback():
    tags = ("private-from-tag", "private-to-tag")
    analysis = _analysis([_dialog(tags), _dialog(tags)], [_contract("private-call-id", tags)])
    _lifecycle, media = _build(analysis)

    assert media["association_counts"]["UNKNOWN"] == 1
    assert media["contract_count"] == 1
    assert media["dialogs"][0]["contract_count"] == 0
    assert media["unmatched_contract_count"] == 1
    assert media["unmatched_contracts"][0]["association_status"] == "UNKNOWN"
    assert media["unmatched_contracts"][0]["association_reason"] == "ambiguous_multiple_dialog_matches"
    contract = next(row for row in media["contracts"] if row["association_status"] == "UNKNOWN")
    assert contract["association_reason"] == "ambiguous_multiple_dialog_matches"
    assert "private-call-id" not in repr(media)
    assert "private-from-tag" not in repr(media)
    assert "private-to-tag" not in repr(media)


def test_missing_or_incomplete_dialog_tag_set_remains_unmatched():
    tags = ("private-from-tag", "private-to-tag")
    analysis = _analysis([_dialog(("private-from-tag",))], [_contract("private-call-id", tags)])
    _lifecycle, media = _build(analysis)

    assert media["association_counts"]["UNKNOWN"] == 1
    assert media["unmatched_contracts"][0]["limitation"].startswith("The contract has no unique")


def test_wrong_observation_scope_disables_all_cross_projection():
    tags = ("private-from-tag", "private-to-tag")
    analysis = _analysis([_dialog(tags)], [_contract("private-call-id", tags)])
    lifecycle = build_communication_lifecycle(
        analysis,
        observation_scope=SCOPE,
        capture_completeness={"status": "unknown", "completeness_claim": "not_proven"},
    )
    wrong_scope = {**SCOPE, "interface_id": 2}
    media = build_per_dialog_media_lifecycle(
        analysis,
        observation_scope=wrong_scope,
        communication_lifecycle=lifecycle,
    )

    assert media["status"] == "scope_mismatch"
    assert media["association_counts"]["UNKNOWN"] == 1
    assert media["dialogs"][0]["contract_count"] == 0


def test_untrusted_timestamp_keeps_frame_evidence_but_suppresses_wallclock_intervals():
    tags = ("private-from-tag", "private-to-tag")
    analysis = _analysis(
        [_dialog(tags)],
        [_contract("private-call-id", tags)],
        timestamp_completeness="partial",
    )
    _lifecycle, media = _build(analysis)
    events = media["dialogs"][0]["events"]

    assert events[0]["frame"] == 2
    assert events[0]["effective_from"] is None
    assert events[0]["time_basis"] == "frame_evidence_only"
    assert events[1]["frame"] == 5


def test_media_lifecycle_projection_enforces_contracts_per_dialog_cap(monkeypatch):
    from netparse import communication_media_lifecycle as module

    tags = ("private-from-tag", "private-to-tag")
    first = _contract("private-call-id", tags, "neg-1", mid="audio")
    second = _contract("private-call-id", tags, "neg-2", mid="video", answer=3)
    monkeypatch.setattr(module, "MAX_CONTRACTS_PER_DIALOG", 1)
    analysis = _analysis([_dialog(tags)], [first, second])
    _lifecycle, media = _build(analysis)

    dialog = media["dialogs"][0]
    assert dialog["contract_count"] == 1
    assert media["contracts_truncated"] == 1
    assert dialog["event_count"] == 2
    assert any("limit reached" in item for item in dialog["limitations"])



def test_contract_requires_negotiation_identity_to_match_call_and_dialog():
    tags = ("private-from-tag", "private-to-tag")
    analysis = _analysis([_dialog(tags)], [_contract("private-call-id", tags)])
    analysis["sdp"]["negotiations"][0]["call_id"] = "different-call-id"
    _lifecycle, media = _build(analysis)

    assert media["association_counts"]["UNKNOWN"] == 1
    assert media["unmatched_contracts"][0]["association_status"] == "UNKNOWN"


def test_held_and_rejected_media_contracts_keep_distinct_operator_states():
    tags = ("private-from-tag", "private-to-tag")
    held = _contract("private-call-id", tags, "held-neg", mid="private-held-mid", release=False)
    held["state"] = "inactive"
    held["active"] = False
    rejected = _contract("private-call-id", tags, "rejected-neg", mid="private-rejected-mid", release=False, answer=3)
    rejected["state"] = "media_rejected_or_disabled"
    rejected["active"] = False
    analysis = _analysis([_dialog(tags)], [held, rejected])
    _lifecycle, media = _build(analysis)

    events = [
        event
        for dialog in media["dialogs"]
        for event in dialog["events"]
    ]
    by_contract_state = {event["contract_state"]: event["event_type"] for event in events}
    assert by_contract_state["held_or_inactive"] == "media_contract_held"
    assert by_contract_state["rejected_or_disabled"] == "media_contract_rejected"



def _with_rtp_media_leg(analysis, *, answer_frame=2, assessment_status="not_assessed", scope=SCOPE):
    contract = analysis["sdp"]["effective_media_contracts"][0]
    media_match = {
        "call_id": contract["call_id"],
        "negotiation_id": contract["negotiation_id"],
        "media_index": contract["media_index"],
        "mid": contract["mid"],
        "offer_frame": contract["offer_frame"],
        "answer_frame": answer_frame,
        "rtp_direction": "offerer_to_answerer",
    }
    flow = {
        "call_id": contract["call_id"],
        "negotiation_id": contract["negotiation_id"],
        "media_index": contract["media_index"],
        "mid": contract["mid"],
        "media_match": media_match,
    }
    media_leg = {
        "media_leg_id": "leg-opaque-test-reference",
        "media_epoch_id": "epoch-opaque-test-reference",
        "relation_state": "matched_local_sdp",
        "observation_scope": dict(scope),
        "media_section": {"media_index": contract["media_index"], "mid": contract["mid"]},
        "negotiation": {"offer_frame": contract["offer_frame"], "answer_frame": answer_frame},
        "rtp_flow_index": 0,
        "rtp_stop_assessment": {
            "schema_version": "rtp-stop-assessment-1",
            "status": assessment_status,
            "candidate": False,
            "reason_codes": ["expected_media_policy_not_configured"],
            "last_rtp_frame": 40,
            "last_rtp_timestamp": None,
            "quiet_interval_ms": None,
            "max_silence_ms": None,
            "evidence_kind": "HYPOTHESIS",
        },
    }
    analysis["media"] = {"rtp_flows": [flow], "media_legs": [media_leg]}
    return analysis


def test_internal_rtp_stop_binding_reuses_exact_dialog_and_contract_join_without_public_identity_leak():
    tags = ("private-from-tag", "private-to-tag")
    dialog = _dialog(tags)
    dialog["timeline"] = dialog["timeline"][:3]
    dialog["last_frame"] = 3
    dialog["message_count"] = 3
    dialog["state"] = "established_observed"
    contract = _contract("private-call-id", tags, release=False)
    analysis = _analysis([dialog], [contract])
    lifecycle = build_communication_lifecycle(
        analysis,
        observation_scope=SCOPE,
        capture_completeness={"status": "unknown", "completeness_claim": "not_proven"},
    )
    internal_contexts = []
    media = build_per_dialog_media_lifecycle(
        analysis,
        observation_scope=SCOPE,
        communication_lifecycle=lifecycle,
        internal_rtp_stop_context_sink=internal_contexts,
    )

    assert media["association_counts"] == {"DERIVED": 1, "CANDIDATE": 0, "UNKNOWN": 0}
    assert len(internal_contexts) == 1
    binding = internal_contexts[0]
    assert binding["observation_scope"] == SCOPE
    assert binding["dialog_ref"] == lifecycle["dialogs"][0]["dialog_ref"]
    assert binding["media_leg_identity"] == {
        "call_id": "private-call-id",
        "negotiation_id": "neg-1",
        "media_index": 0,
        "mid": "private-audio-mid",
        "offer_frame": 1,
        "answer_frame": 2,
    }
    assert binding["dialog_state"] == {
        "association_status": "DERIVED",
        "dialog_tags": ["private-from-tag", "private-to-tag"],
        "state": "established",
        "media_active": True,
        "released": False,
        "held": False,
        "revision_stable": True,
    }
    assert binding["media_contract"]["rtp_allowed_directions"] == [
        "offerer_to_answerer", "answerer_to_offerer",
    ]
    public = repr(media)
    for private_value in ("private-call-id", "private-from-tag", "private-to-tag", "private-audio-mid"):
        assert private_value not in public


def test_internal_rtp_stop_binding_is_not_emitted_for_ambiguous_dialog_or_scope():
    tags = ("private-from-tag", "private-to-tag")
    analysis = _analysis([_dialog(tags), _dialog(tags)], [_contract("private-call-id", tags)])
    lifecycle = build_communication_lifecycle(
        analysis,
        observation_scope=SCOPE,
        capture_completeness={"status": "unknown", "completeness_claim": "not_proven"},
    )
    contexts = []
    media = build_per_dialog_media_lifecycle(
        analysis,
        observation_scope=SCOPE,
        communication_lifecycle=lifecycle,
        internal_rtp_stop_context_sink=contexts,
    )
    assert media["association_counts"]["UNKNOWN"] == 1
    assert contexts == []

    one_dialog = _analysis([_dialog(tags)], [_contract("private-call-id", tags)])
    lifecycle = build_communication_lifecycle(
        one_dialog,
        observation_scope=SCOPE,
        capture_completeness={"status": "unknown", "completeness_claim": "not_proven"},
    )
    contexts = []
    wrong_scope = {**SCOPE, "interface_id": 9}
    media = build_per_dialog_media_lifecycle(
        one_dialog,
        observation_scope=wrong_scope,
        communication_lifecycle=lifecycle,
        internal_rtp_stop_context_sink=contexts,
    )
    assert media["status"] == "scope_mismatch"
    assert contexts == []


def test_rtp_stop_assessment_is_projected_only_to_the_exact_derived_dialog():
    tags = ("private-from-tag", "private-to-tag")
    analysis = _with_rtp_media_leg(
        _analysis([_dialog(tags)], [_contract("private-call-id", tags)]),
    )
    _lifecycle, media = _build(analysis)
    dialog = media["dialogs"][0]

    assert media["rtp_stop_assessment_count"] == 1
    assert len(dialog["rtp_stop_assessments"]) == 1
    assessment = dialog["rtp_stop_assessments"][0]
    assert assessment["status"] == "not_assessed"
    assert assessment["candidate"] is False
    assert assessment["reason_codes"] == ["expected_media_policy_not_configured"]
    assert assessment["last_rtp_frame"] == 40
    serialized = repr(media)
    for private_value in (
        "private-call-id", "private-from-tag", "private-to-tag",
        "192.0.2.10", "198.51.100.20", "leg-opaque-test-reference",
    ):
        assert private_value not in serialized


def test_rtp_stop_assessment_is_not_joined_when_sdp_revision_identity_differs():
    tags = ("private-from-tag", "private-to-tag")
    analysis = _with_rtp_media_leg(
        _analysis([_dialog(tags)], [_contract("private-call-id", tags)]),
        answer_frame=99,
    )
    _lifecycle, media = _build(analysis)

    assert media["rtp_stop_assessment_count"] == 0
    assert media["dialogs"][0]["rtp_stop_assessments"] == []


def test_rtp_stop_assessment_is_not_joined_across_observation_scope():
    tags = ("private-from-tag", "private-to-tag")
    wrong_scope = {**SCOPE, "interface_id": 2}
    analysis = _with_rtp_media_leg(
        _analysis([_dialog(tags)], [_contract("private-call-id", tags)]),
        scope=wrong_scope,
    )
    _lifecycle, media = _build(analysis)

    assert media["rtp_stop_assessment_count"] == 0
    assert media["dialogs"][0]["rtp_stop_assessments"] == []


def test_rtp_stop_assessment_public_row_carries_only_opaque_media_contract_references():
    tags = ("private-from-tag", "private-to-tag")
    dialog = _dialog(tags)
    dialog["timeline"] = dialog["timeline"][:3]
    dialog["last_frame"] = 3
    dialog["message_count"] = 3
    dialog["state"] = "established_observed"
    contract = _contract("private-call-id", tags, "neg-1", release=False)
    analysis = _analysis([dialog], [contract])
    identity = {
        "call_id": "private-call-id",
        "negotiation_id": "neg-1",
        "media_index": 0,
        "mid": "private-audio-mid",
        "offer_frame": 1,
        "answer_frame": 2,
    }
    analysis["media"] = {
        "rtp_flows": [{
            **{key: identity[key] for key in ("call_id", "negotiation_id", "media_index", "mid")},
            "media_match": dict(identity),
        }],
        "media_legs": [{
            "relation_state": "matched_local_sdp",
            "observation_scope": dict(SCOPE),
            "rtp_flow_index": 0,
            "media_section": {"media_index": 0, "mid": "private-audio-mid"},
            "negotiation": {"offer_frame": 1, "answer_frame": 2},
            "rtp_stop_assessment": {
                "status": "candidate",
                "candidate": True,
                "reason_codes": [],
                "evidence_kind": "DERIVED",
                "media_index": 0,
                "last_rtp_frame": 500,
                "last_rtp_timestamp": 100.0,
                "quiet_interval_ms": 3000.0,
                "max_silence_ms": 2000,
            },
        }],
    }
    lifecycle, media = _build(analysis)
    assessment = media["dialogs"][0]["rtp_stop_assessments"][0]

    assert assessment["status"] == "candidate"
    assert assessment["contract_ref"].startswith("media-contract-")
    assert assessment["media_section_ref"].startswith("media-section-")
    rendered = repr(assessment)
    for private_value in (
        "private-call-id", "private-from-tag", "private-to-tag",
        "private-audio-mid", "192.0.2.10", "198.51.100.20",
    ):
        assert private_value not in rendered
