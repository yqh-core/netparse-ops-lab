from __future__ import annotations

from netparse.communication_lifecycle import build_communication_lifecycle


SCOPE = {
    "capture_id": "capture-sha-123",
    "section_index": 0,
    "interface_id": 1,
}


def _event(frame, message, method, number, branch, sent_by="ua.example", **extra):
    return {
        "frame": frame,
        "timestamp": float(frame),
        "message": message,
        "cseq": {"number": number, "method": method},
        "via_branch": branch,
        "via_sent_by": sent_by,
        "from_tag": "private-from-tag",
        "to_tag": "private-to-tag",
        "dialog_direction": "initiator_to_responder",
        **extra,
    }


def _analysis(dialogs):
    return {
        "chronology": {
            "source": "capture_timestamp",
            "timestamp_completeness": "complete",
            "caveat": "test capture",
        },
        "sip": {
            "messages": [
                {"frame": frame, "frame_indices": [frame, frame + 100]}
                for frame in range(1, 20)
            ]
        },
        "calls": {
            "groups": [
                {
                    "call_id": "private-call-id-do-not-export",
                    "dialogs": dialogs,
                }
            ]
        },
    }


def _base_dialog(timeline, state="established_observed", **extra):
    return {
        "dialog_id": "private-call-id::private-from-tag::private-to-tag",
        "local_or_remote_tags": ["private-from-tag", "private-to-tag"],
        "tag_role_confidence": "high",
        "initial_invite_frame": 1,
        "first_frame": timeline[0]["frame"] if timeline else None,
        "last_frame": timeline[-1]["frame"] if timeline else None,
        "message_count": len(timeline),
        "state": state,
        "timeline": timeline,
        "reliable_provisional_responses": [],
        **extra,
    }


def test_lifecycle_projection_emits_ordered_events_and_exact_dialog_checks():
    invite = _event(1, "INVITE", "INVITE", 10, "z9hG4bK-invite")
    provisional = _event(
        2, "SIP/183 Session Progress", "INVITE", 10, "z9hG4bK-invite",
        reliable_100rel=True, rseq=77,
    )
    prack = _event(
        3, "PRACK", "PRACK", 11, "z9hG4bK-prack",
        rack={"rseq": 77, "cseq": 10, "method": "INVITE"},
    )
    prack_ok = _event(4, "SIP/200 OK", "PRACK", 11, "z9hG4bK-prack",)
    invite_ok = _event(5, "SIP/200 OK", "INVITE", 10, "z9hG4bK-invite")
    ack = _event(6, "ACK", "ACK", 10, "z9hG4bK-ack")
    bye = _event(7, "BYE", "BYE", 12, "z9hG4bK-bye")
    bye_ok = _event(8, "SIP/200 OK", "BYE", 12, "z9hG4bK-bye")
    dialog = _base_dialog(
        [invite, provisional, prack, prack_ok, invite_ok, ack, bye, bye_ok],
        state="released_observed",
        reliable_provisional_responses=[{
            "reliable_response_frame": 2,
            "rseq": 77,
            "invite_cseq": 10,
            "matching_prack_frame": 3,
            "prack_response_frame": 4,
            "prack_response_code": 200,
            "state": "prack_2xx_observed",
        }],
    )

    lifecycle = build_communication_lifecycle(
        _analysis([dialog]),
        observation_scope=SCOPE,
        capture_completeness={"status": "unknown", "completeness_claim": "not_proven"},
    )

    assert lifecycle["schema_version"] == "communication_lifecycle.v1"
    assert lifecycle["dialog_count"] == 1
    assert lifecycle["event_count"] == 8
    assert [item["frame"] for item in lifecycle["events"]] == list(range(1, 9))
    assert "SIP_INVITE_183_SESSION_PROGRESS" in {
        item["event_type"] for item in lifecycle["events"]
    }
    assert "SIP_PRACK_MATCHED_REQUEST" in {
        item["event_type"] for item in lifecycle["events"]
    }
    checks = lifecycle["dialogs"][0]["checks"]
    assert {item["check"]: item["status"] for item in checks} == {
        "invite_2xx_ack": "OBSERVED",
        "reliable_provisional_prack": "OBSERVED",
        "bye_2xx": "OBSERVED",
    }
    serialized = repr(lifecycle)
    assert "private-call-id-do-not-export" not in serialized
    assert "private-from-tag" not in serialized
    assert lifecycle["events"][0]["observation_scope"] == SCOPE
    assert lifecycle["events"][0]["evidence_refs"] == [{
        "type": "frame", "frame": 1, "capture_id": SCOPE["capture_id"],
        "section_index": 0, "interface_id": 1,
    }, {
        "type": "frame", "frame": 101, "capture_id": SCOPE["capture_id"],
        "section_index": 0, "interface_id": 1,
    }]


def test_missing_ack_and_bye_response_are_not_observed_not_remote_failure():
    timeline = [
        _event(1, "INVITE", "INVITE", 20, "z9hG4bK-invite"),
        _event(2, "SIP/200 OK", "INVITE", 20, "z9hG4bK-invite"),
        _event(3, "BYE", "BYE", 21, "z9hG4bK-bye"),
    ]
    dialog = _base_dialog(timeline, state="release_pending")
    lifecycle = build_communication_lifecycle(
        _analysis([dialog]), observation_scope=SCOPE,
    )

    checks = {item["check"]: item for item in lifecycle["dialogs"][0]["checks"]}
    assert checks["invite_2xx_ack"]["status"] == "NOT_OBSERVED_IN_CAPTURE"
    assert checks["bye_2xx"]["status"] == "NOT_OBSERVED_IN_CAPTURE"
    assert "does not establish" in checks["bye_2xx"]["limitation"]
    assert lifecycle["dialogs"][0]["lifecycle_state"] == "release_pending"


def test_cancel_and_invite_487_remain_distinct_and_require_both_observations():
    branch = "z9hG4bK-invite"
    timeline = [
        _event(1, "INVITE", "INVITE", 30, branch),
        _event(2, "CANCEL", "CANCEL", 30, branch),
        _event(3, "SIP/200 OK", "CANCEL", 30, branch),
        _event(4, "SIP/487 Request Terminated", "INVITE", 30, branch),
    ]
    lifecycle = build_communication_lifecycle(
        _analysis([_base_dialog(timeline, state="cancelled_observed")]),
        observation_scope=SCOPE,
    )

    types = [item["event_type"] for item in lifecycle["events"]]
    assert "SIP_CANCEL_REQUEST" in types
    assert "SIP_CANCEL_RESPONSE_200" in types
    assert "SIP_INVITE_FINAL_487" in types
    check = lifecycle["dialogs"][0]["checks"][0]
    assert check["check"] == "cancel_200_and_invite_487"
    assert check["status"] == "OBSERVED"


def test_forked_dialogs_keep_independent_lifecycle_and_opaque_references():
    left_timeline = [
        _event(1, "INVITE", "INVITE", 40, "z9hG4bK-invite"),
        _event(2, "SIP/200 OK", "INVITE", 40, "z9hG4bK-invite"),
        _event(3, "ACK", "ACK", 40, "z9hG4bK-ack"),
        _event(4, "BYE", "BYE", 41, "z9hG4bK-bye"),
        _event(5, "SIP/200 OK", "BYE", 41, "z9hG4bK-bye"),
    ]
    right_timeline = [
        _event(1, "INVITE", "INVITE", 40, "z9hG4bK-invite"),
        _event(2, "SIP/200 OK", "INVITE", 40, "z9hG4bK-invite"),
        _event(3, "ACK", "ACK", 40, "z9hG4bK-ack"),
    ]
    left = _base_dialog(left_timeline, state="released_observed")
    right = _base_dialog(right_timeline, state="established_observed")
    left["local_or_remote_tags"] = ["from-tag", "fork-one"]
    right["local_or_remote_tags"] = ["from-tag", "fork-two"]
    left["initial_invite_frame"] = 1
    right["initial_invite_frame"] = 1
    lifecycle = build_communication_lifecycle(
        _analysis([left, right]), observation_scope=SCOPE,
    )

    assert lifecycle["dialog_count"] == 2
    states = {item["lifecycle_state"] for item in lifecycle["dialogs"]}
    refs = {item["dialog_ref"] for item in lifecycle["dialogs"]}
    assert states == {"released", "established"}
    assert len(refs) == 2
    assert len({item["call_ref"] for item in lifecycle["dialogs"]}) == 1


def test_limited_dialog_identity_is_explicitly_candidate():
    dialog = _base_dialog(
        [_event(1, "INVITE", "INVITE", 50, "z9hG4bK-invite")],
        state="setup_observed_incomplete",
    )
    dialog["tag_role_confidence"] = "limited"
    lifecycle = build_communication_lifecycle(
        _analysis([dialog]), observation_scope=SCOPE,
    )
    assert lifecycle["dialogs"][0]["state"] == "CANDIDATE"
    assert lifecycle["events"][0]["correlation_status"] == "CANDIDATE"


def test_lifecycle_output_is_bounded_for_large_dialog_timeline():
    timeline = [
        _event(frame, "OPTIONS", "OPTIONS", frame, f"z9hG4bK-{frame}")
        for frame in range(1, 2105)
    ]
    dialog = _base_dialog(timeline, state="signaling_observed")
    lifecycle = build_communication_lifecycle(
        _analysis([dialog]), observation_scope=SCOPE,
    )
    assert lifecycle["event_count"] == 2000
    assert lifecycle["events_truncated"] == 104
    assert lifecycle["dialogs"][0]["event_count"] == 2000
