import json

from netparse.communication_correlations import build_sip_dialog_correlations


def _evidence(frame, *, transport="UDP", contributing_frames=None, section=0, interface=0):
    frames = contributing_frames if contributing_frames is not None else [frame]
    return [
        {
            "message_frame": frame,
            "frame": item,
            "section_index": section,
            "interface_id": interface,
            "transport": transport,
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "source_port": 5060,
            "destination_port": 5060,
            "direction": "packet_source_to_destination",
        }
        for item in frames
    ]


def _sip_message(frame, label, *, to_tag=None, branch="z9hG4bK-root", transport="UDP", frames=None):
    is_root = label == "INVITE"
    return {
        "frame": frame,
        "call_id": "call-id-private-value",
        "from_tag": "initiating-tag-private",
        "to_tag": to_tag,
        "message": label,
        "cseq": {"number": 1, "method": "INVITE"},
        "via_branch": branch,
        "via_sent_by": "ua-a.example:5060",
        "transport": transport,
        "evidence_locations": _evidence(
            frame,
            transport=transport,
            contributing_frames=frames,
        ),
    }


def _dialog(tag="responding-tag-private", *, timeline=None, initial_frame=10):
    return {
        "initiating_tag": "initiating-tag-private",
        "responding_tag": tag,
        "tag_role_source": "initial_invite_from_to_tags",
        "tag_role_confidence": "high",
        "initial_invite_frame": initial_frame,
        "state": "confirmed",
        "message_count": len(timeline or [{"frame": 10}, {"frame": 11}]),
        "timeline": timeline or [
            {"frame": 10, "message": "INVITE"},
            {"frame": 11, "message": "SIP/200 OK"},
        ],
    }


def _report(
    observation,
    *,
    dialogs=None,
    messages=None,
    input_hash=None,
    sensor_id=None,
    observation_id=None,
):
    messages = messages or [
        _sip_message(10, "INVITE"),
        _sip_message(11, "SIP/200 OK", to_tag="responding-tag-private", branch="z9hG4bK-response"),
    ]
    capture_context = {
        "capture_point": f"capture-point-{observation}",
    }
    if sensor_id is not None:
        capture_context["sensor_id"] = sensor_id
    if observation_id is not None:
        capture_context["observation_id"] = observation_id
    group = {
        "call_id": "call-id-private-value",
        "dialogs": dialogs or [_dialog()],
    }
    return {
        "capture_point": f"capture-point-{observation}",
        "capture_role": "unknown",
        "capture_observation": {
            "capture_id": f"capture-{observation}",
            "input_sha256": input_hash or f"{observation:064x}",
            "observation_context": {
                "capture_context": capture_context,
                "capture_point_source": "explicit",
            },
        },
        "communication_analysis": {
            "observation_scope": {"section_index": 0, "interface_id": 0},
            "sip": {
                "messages": messages,
                "calls": {"groups": [group]},
            },
        },
    }


def test_exact_dialog_identity_emits_candidate_without_raw_call_id_or_tags():
    result = build_sip_dialog_correlations([_report(1), _report(2)])

    assert result["status"] == "candidate_edges_only"
    assert result["edge_count"] == 1
    edge = result["edges"][0]
    assert edge["status"] == "candidate"
    assert edge["time_comparability"]["status"] == "NOT_COMPARABLE"
    assert "call-id-private-value" not in json.dumps(edge)
    assert "initiating-tag-private" not in json.dumps(edge)
    assert "responding-tag-private" not in json.dumps(edge)


def test_retransmitted_initial_invite_frames_deduplicate_to_one_root():
    messages = [
        _sip_message(10, "INVITE"),
        _sip_message(12, "INVITE"),
        _sip_message(11, "SIP/200 OK", to_tag="responding-tag-private", branch="z9hG4bK-response"),
    ]
    dialog = _dialog(timeline=[
        {"frame": 10, "message": "INVITE"},
        {"frame": 12, "message": "INVITE"},
        {"frame": 11, "message": "SIP/200 OK"},
    ])
    result = build_sip_dialog_correlations([
        _report(1, dialogs=[dialog], messages=messages),
        _report(2, dialogs=[dialog], messages=messages),
    ])

    assert result["edge_count"] == 1


def test_distinct_initial_invite_roots_are_ambiguous_and_rejected():
    messages = [
        _sip_message(10, "INVITE", branch="z9hG4bK-root-one"),
        _sip_message(12, "INVITE", branch="z9hG4bK-root-two"),
        _sip_message(11, "SIP/200 OK", to_tag="responding-tag-private", branch="z9hG4bK-response"),
    ]
    dialog = _dialog(timeline=[
        {"frame": 10, "message": "INVITE"},
        {"frame": 11, "message": "SIP/200 OK"},
    ])
    result = build_sip_dialog_correlations([
        _report(1, dialogs=[dialog], messages=messages),
        _report(2, dialogs=[dialog], messages=messages),
    ])

    assert result["edge_count"] == 0
    assert result["skipped_counts"]["initial_invite_root_ambiguous"] == 2


def test_missing_root_transaction_field_is_not_guessed():
    messages = [
        _sip_message(10, "INVITE", branch=""),
        _sip_message(11, "SIP/200 OK", to_tag="responding-tag-private", branch="z9hG4bK-response"),
    ]
    result = build_sip_dialog_correlations([_report(1, messages=messages), _report(2, messages=messages)])

    assert result["edge_count"] == 0
    assert result["skipped_counts"]["initial_invite_root_identity_incomplete"] == 2


def test_fork_responding_tags_remain_separate_edges():
    dialogs = [
        _dialog("fork-tag-a", timeline=[
            {"frame": 10, "message": "INVITE"},
            {"frame": 11, "message": "SIP/180 Ringing"},
        ]),
        _dialog("fork-tag-b", timeline=[
            {"frame": 10, "message": "INVITE"},
            {"frame": 12, "message": "SIP/200 OK"},
        ]),
    ]
    messages = [
        _sip_message(10, "INVITE"),
        _sip_message(11, "SIP/180 Ringing", to_tag="fork-tag-a", branch="z9hG4bK-response-a"),
        _sip_message(12, "SIP/200 OK", to_tag="fork-tag-b", branch="z9hG4bK-response-b"),
    ]
    result = build_sip_dialog_correlations([
        _report(1, dialogs=dialogs, messages=messages),
        _report(2, dialogs=dialogs, messages=messages),
    ])

    assert result["edge_count"] == 2
    assert len({edge["identity_basis"]["responding_tag_fingerprint"] for edge in result["edges"]}) == 2


def test_multiple_dialog_owners_in_one_observation_are_rejected():
    duplicate = _dialog()
    result = build_sip_dialog_correlations([
        _report(1, dialogs=[duplicate, duplicate]),
        _report(2),
    ])

    assert result["edge_count"] == 0
    assert result["ambiguous_dialog_identity_group_count"] == 1
    assert result["skipped_counts"]["ambiguous_dialog_owner_within_capture_observation"] == 1


def test_same_content_upload_requires_distinct_sensor_or_observation_identity():
    digest = "a" * 64
    result = build_sip_dialog_correlations([
        _report(1, input_hash=digest),
        _report(2, input_hash=digest),
    ])
    assert result["edge_count"] == 0
    assert result["skipped_counts"]["same_content_without_distinct_sensor_or_observation_id"] == 1

    distinct = build_sip_dialog_correlations([
        _report(1, input_hash=digest, sensor_id="sensor-a"),
        _report(2, input_hash=digest, sensor_id="sensor-b"),
    ])
    assert distinct["edge_count"] == 1


def test_sip_over_tcp_emits_every_contributing_segment_frame():
    messages = [
        _sip_message(20, "INVITE", transport="TCP", frames=[20, 21, 22]),
        _sip_message(24, "SIP/200 OK", to_tag="responding-tag-private", branch="z9hG4bK-response", transport="TCP", frames=[23, 24]),
    ]
    dialog = _dialog(timeline=[
        {"frame": 20, "message": "INVITE"},
        {"frame": 24, "message": "SIP/200 OK"},
    ], initial_frame=20)
    result = build_sip_dialog_correlations([
        _report(1, dialogs=[dialog], messages=messages),
        _report(2, dialogs=[dialog], messages=messages),
    ])

    assert result["edge_count"] == 1
    frames = {
        ref["frame"]
        for side in ("left", "right")
        for ref in result["edges"][0][side]["evidence_refs"]
    }
    assert {20, 21, 22, 23, 24}.issubset(frames)


def test_missing_message_locator_and_limited_role_are_not_emitted():
    messages = [
        _sip_message(10, "INVITE"),
        _sip_message(11, "SIP/200 OK", to_tag="responding-tag-private", branch="z9hG4bK-response"),
    ]
    messages[1]["evidence_locations"] = []
    result = build_sip_dialog_correlations([_report(1, messages=messages), _report(2, messages=messages)])
    assert result["edge_count"] == 0
    assert result["skipped_counts"]["dialog_message_original_frame_evidence_missing"] == 2

    limited = _dialog()
    limited["tag_role_confidence"] = "limited"
    result = build_sip_dialog_correlations([
        _report(1, dialogs=[limited]),
        _report(2, dialogs=[limited]),
    ])
    assert result["edge_count"] == 0
    assert result["skipped_counts"]["dialog_tag_role_not_high_confidence"] == 2
