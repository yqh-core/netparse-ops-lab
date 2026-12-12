from __future__ import annotations

import copy
import hashlib
import ipaddress
import struct
from pathlib import Path

from fastapi.testclient import TestClient

from netparse.api import app
from netparse.communication_correlations import build_sip_dialog_correlations
from netparse.service import analyze_capture_batch


ROOT = Path(__file__).resolve().parents[1]


def _sip_message(
    *,
    frame: int,
    label: str,
    call_id: str,
    from_tag: str,
    to_tag: str | None,
    branch: str,
    sent_by: str,
    cseq_number: int = 1,
    cseq_method: str = "INVITE",
    transport: str = "TCP",
    contributing_frames: tuple[int, ...] | None = None,
    section_index: int = 0,
    interface_id: int = 0,
) -> dict:
    frames = contributing_frames or (frame,)
    return {
        "frame": frame,
        "frame_indices": list(frames),
        "message": label,
        "call_id": call_id,
        "cseq": {"number": cseq_number, "method": cseq_method},
        "from_tag": from_tag,
        "to_tag": to_tag,
        "via_branch": branch,
        "via_sent_by": sent_by,
        "transport": transport,
        "evidence_locations": [
            {
                "message_frame": frame,
                "frame": source_frame,
                "section_index": section_index,
                "interface_id": interface_id,
                "transport": transport,
                "source_ip": "192.0.2.10",
                "destination_ip": "192.0.2.20",
                "source_port": 5060,
                "destination_port": 5060,
                "direction": "packet_source_to_destination",
            }
            for source_frame in frames
        ],
    }


def _timeline_event(message: dict) -> dict:
    return {
        "frame": message["frame"],
        "message": message["message"],
        "cseq": message["cseq"],
        "from_tag": message["from_tag"],
        "to_tag": message["to_tag"],
    }


def _capture_report(
    observation: str,
    *,
    call_id: str = "dispatch-call@example.invalid",
    initiating_tag: str = "initiator-tag",
    responding_tags: tuple[str, ...] = ("responder-tag",),
    sensor_id: str | None = None,
    input_sha256: str | None = None,
    transport: str = "TCP",
    root_retransmission: bool = False,
    extra_root: bool = False,
    root_branch: str = "z9hG4bK-initial-invite",
    root_sent_by: str | None = "dispatch-edge.example.invalid:5060",
    root_cseq_number: int = 17,
    root_contributing_frames: tuple[int, ...] | None = None,
    omit_evidence_frame: int | None = None,
) -> dict:
    root_frames = root_contributing_frames or ((10, 11) if transport == "TCP" else (10,))
    root = _sip_message(
        frame=10, label="INVITE", call_id=call_id,
        from_tag=initiating_tag, to_tag=None,
        branch=root_branch, sent_by=root_sent_by,
        cseq_number=root_cseq_number, transport=transport,
        contributing_frames=root_frames,
    )
    messages = [root]
    timeline = [_timeline_event(root)]
    if root_retransmission:
        retransmission = _sip_message(
            frame=12, label="INVITE", call_id=call_id,
            from_tag=initiating_tag, to_tag=None,
            branch=root_branch, sent_by=root_sent_by,
            cseq_number=root_cseq_number, transport=transport,
            contributing_frames=(12,),
        )
        messages.append(retransmission)
        timeline.append(_timeline_event(retransmission))
    if extra_root:
        second_root = _sip_message(
            frame=13, label="INVITE", call_id=call_id,
            from_tag=initiating_tag, to_tag=None,
            branch="z9hG4bK-conflicting-root",
            sent_by=root_sent_by, cseq_number=root_cseq_number + 1,
            transport=transport, contributing_frames=(13,),
        )
        messages.append(second_root)

    for index, responding_tag in enumerate(responding_tags):
        response_frame = 20 + index
        response = _sip_message(
            frame=response_frame, label="SIP/180 Ringing",
            call_id=call_id, from_tag=initiating_tag,
            to_tag=responding_tag, branch=root_branch,
            sent_by=root_sent_by, cseq_number=root_cseq_number,
            transport=transport,
            contributing_frames=(
                (response_frame, response_frame + 100)
                if transport == "TCP" else (response_frame,)
            ),
        )
        messages.append(response)
        timeline_for_dialog = list(timeline) + [_timeline_event(response)]
        dialog = {
            "initiating_tag": initiating_tag,
            "responding_tag": responding_tag,
            "tag_role_source": "initial_invite_from_to_tags",
            "tag_role_confidence": "high",
            "initial_invite_frame": 10,
            "message_count": len(timeline_for_dialog),
            "state": "ringing_observed",
            "timeline": timeline_for_dialog,
        }
        if index == 0:
            dialogs = [dialog]
        else:
            dialogs.append(dialog)

    if omit_evidence_frame is not None:
        for message in messages:
            message["evidence_locations"] = [
                item for item in message["evidence_locations"]
                if item["frame"] != omit_evidence_frame
            ]

    digest = input_sha256 or hashlib.sha256(observation.encode("utf-8")).hexdigest()
    return {
        "capture_point": f"{observation} TAP",
        "capture_role": "test-observation",
        "capture_sha256": digest,
        "capture_observation": {
            "capture_id": digest[:16],
            "input_sha256": digest,
            "observation_context": {
                "capture_context": {
                    "sensor_id": sensor_id or observation,
                    "observation_id": observation,
                },
            },
        },
        "communication_analysis": {
            "observation_scope": {"section_index": 0, "interface_id": 0},
            "sip": {"messages": messages},
            "calls": {
                "groups": [{
                    "call_id": call_id,
                    "dialogs": dialogs,
                }],
            },
        },
    }


def _build_pair(**kwargs):
    return build_sip_dialog_correlations([
        _capture_report("sensor-a", **kwargs),
        _capture_report("sensor-b", **kwargs),
    ])


def test_dialog_candidate_keeps_all_tcp_contributing_frames_and_redacts_identity():
    report = _build_pair()
    result = report["sip_dialog_correlations"] if "sip_dialog_correlations" in report else report
    assert result["status"] == "candidate_edges_only"
    assert result["edge_count"] == 1
    edge = result["edges"][0]
    assert edge["status"] == "candidate"
    assert edge["confidence"] == "medium"
    assert edge["identity_basis"]["match"] == "exact_call_id_and_dialog_tags"
    assert edge["left"]["initial_invite_frame"] == 10
    assert edge["left"]["local_dialog_state"] == "ringing_observed"
    for side in (edge["left"], edge["right"]):
        request_frames = {
            ref["frame"] for ref in side["evidence_refs"]
            if ref["message_type"] == "request"
        }
        response_frames = {
            ref["frame"] for ref in side["evidence_refs"]
            if ref["message_type"] == "response"
        }
        assert request_frames == {10, 11}
        assert response_frames == {20, 120}
        assert all(ref["transport"] == "TCP" for ref in side["evidence_refs"])
    assert edge["time_comparability"] == {
        "status": "NOT_COMPARABLE",
        "reason_codes": ["CLOCK_ALIGNMENT_NOT_PROVEN"],
        "normalized_time_order": None,
        "delay_seconds": None,
        "jitter_seconds": None,
    }
    rendered = repr(result)
    assert "dispatch-call@example.invalid" not in rendered
    assert "initiator-tag" not in rendered
    assert "responder-tag" not in rendered


def test_initial_invite_retransmissions_deduplicate_to_one_unique_root():
    result = build_sip_dialog_correlations([
        _capture_report("sensor-a", root_retransmission=True),
        _capture_report("sensor-b", root_retransmission=True),
    ])
    assert result["edge_count"] == 1
    assert result["edges"][0]["left"]["unique_initial_invite_root"] is True
    assert result["edges"][0]["left"]["message_frames"] == [10, 12, 20]


def test_multiple_distinct_initial_invite_roots_are_rejected():
    result = _build_pair(extra_root=True)
    assert result["edge_count"] == 0
    assert result["skipped_counts"]["initial_invite_root_ambiguous"] == 2


def test_missing_initial_invite_transaction_identity_is_rejected():
    result = _build_pair(root_sent_by=None)
    assert result["edge_count"] == 0
    assert result["skipped_counts"]["initial_invite_root_identity_incomplete"] == 2


def test_fork_responding_tags_remain_separate_candidate_branches():
    result = build_sip_dialog_correlations([
        _capture_report("sensor-a", responding_tags=("branch-b", "branch-c")),
        _capture_report("sensor-b", responding_tags=("branch-b", "branch-c")),
    ])
    assert result["edge_count"] == 2
    responding_fingerprints = {
        edge["identity_basis"]["responding_tag_fingerprint"]
        for edge in result["edges"]
    }
    assert len(responding_fingerprints) == 2
    assert all(edge["identity_basis"]["fork_branch_preserved"] for edge in result["edges"])


def test_limited_tag_role_and_b2bua_rewritten_identity_do_not_correlate():
    left = _capture_report("sensor-a")
    right = _capture_report("sensor-b", call_id="rewritten-call@example.invalid")
    right["communication_analysis"]["calls"]["groups"][0]["dialogs"][0]["tag_role_confidence"] = "limited"
    result = build_sip_dialog_correlations([left, right])
    assert result["edge_count"] == 0
    assert result["skipped_counts"]["dialog_tag_role_not_high_confidence"] == 1


def test_duplicate_dialog_owners_inside_one_observation_are_ambiguous():
    duplicate = _capture_report("sensor-a")
    dialog = duplicate["communication_analysis"]["calls"]["groups"][0]["dialogs"][0]
    duplicate["communication_analysis"]["calls"]["groups"][0]["dialogs"].append(dict(dialog))
    result = build_sip_dialog_correlations([duplicate, _capture_report("sensor-b")])
    assert result["edge_count"] == 0
    assert result["ambiguous_dialog_owner_count"] == 1
    assert result["skipped_counts"]["ambiguous_dialog_owner_within_observation"] == 1


def test_identical_uploads_need_distinct_sensor_or_observation_identity():
    digest = "a" * 64
    same_scope = build_sip_dialog_correlations([
        _capture_report("sensor-a", input_sha256=digest, sensor_id="same-sensor"),
        _capture_report("sensor-a", input_sha256=digest, sensor_id="same-sensor"),
    ])
    assert same_scope["edge_count"] == 0
    assert same_scope["skipped_counts"]["same_content_without_distinct_sensor_or_observation_id"] == 1

    independent = build_sip_dialog_correlations([
        _capture_report("sensor-a", input_sha256=digest, sensor_id="sensor-a"),
        _capture_report("sensor-b", input_sha256=digest, sensor_id="sensor-b"),
    ])
    assert independent["edge_count"] == 1


def test_missing_contributing_tcp_frame_evidence_rejects_candidate():
    result = build_sip_dialog_correlations([
        _capture_report("sensor-a", omit_evidence_frame=11),
        _capture_report("sensor-b", omit_evidence_frame=11),
    ])
    assert result["edge_count"] == 0
    assert result["skipped_counts"]["sip_message_contributing_frame_evidence_incomplete"] == 2


def test_batch_api_dialog_correlation_projection_is_opt_in_and_independent_of_b1_flag():
    sample = (ROOT / "samples" / "tcp_ops_lab.pcap").read_bytes()
    with TestClient(app) as client:
        legacy = client.post(
            "/api/analyze-batch",
            files=[
                ("files", ("left.pcap", sample, "application/octet-stream")),
                ("files", ("right.pcap", sample, "application/octet-stream")),
            ],
        )
        assert legacy.status_code == 200, legacy.text
        assert "sip_dialog_correlations" not in legacy.json()
        assert "sip_transaction_correlations" not in legacy.json()

        enabled = client.post(
            "/api/analyze-batch",
            data={"include_sip_dialog_correlations": "true"},
            files=[
                ("files", ("left.pcap", sample, "application/octet-stream")),
                ("files", ("right.pcap", sample, "application/octet-stream")),
            ],
        )
        assert enabled.status_code == 200, enabled.text
        assert enabled.json()["sip_dialog_correlations"]["status"] == "candidate_edges_only"
        assert "sip_transaction_correlations" not in enabled.json()


def test_udp_dialog_messages_keep_datagram_frame_evidence():
    result = build_sip_dialog_correlations([
        _capture_report("sensor-a", transport="UDP"),
        _capture_report("sensor-b", transport="UDP"),
    ])
    assert result["edge_count"] == 1
    for side in (result["edges"][0]["left"], result["edges"][0]["right"]):
        assert {ref["transport"] for ref in side["evidence_refs"]} == {"UDP"}
        assert {ref["frame"] for ref in side["evidence_refs"]} == {10, 20}


def test_call_id_and_tag_mismatches_do_not_join_rewritten_legs():
    pairs = [
        (
            _capture_report("sensor-a"),
            _capture_report("sensor-b", call_id="b2bua-rewritten@example.invalid"),
        ),
        (
            _capture_report("sensor-a"),
            _capture_report("sensor-b", responding_tags=("rewritten-to-tag",)),
        ),
    ]
    for left, right in pairs:
        result = build_sip_dialog_correlations([left, right])
        assert result["edge_count"] == 0


def test_pcapng_scope_mismatch_in_message_evidence_is_rejected():
    left = _capture_report("sensor-a")
    right = _capture_report("sensor-b")
    response = right["communication_analysis"]["sip"]["messages"][-1]
    response["evidence_locations"][0]["interface_id"] = 7
    result = build_sip_dialog_correlations([left, right])
    assert result["edge_count"] == 0
    assert result["skipped_counts"]["sip_message_evidence_interface_mismatch"] == 1


def test_scope_partition_duplicate_owners_in_one_upload_are_ambiguous():
    report = _capture_report("sensor-a")
    analysis = report["communication_analysis"]
    duplicated_analysis = copy.deepcopy(analysis)
    duplicated_analysis["observation_scope"] = {"section_index": 0, "interface_id": 1}
    for message in duplicated_analysis["sip"]["messages"]:
        for location in message.get("evidence_locations", []):
            location["interface_id"] = 1
    duplicated_scope = {
        "observation_scope": {"section_index": 0, "interface_id": 1},
        "analysis": duplicated_analysis,
    }
    original_scope = {
        "observation_scope": {"section_index": 0, "interface_id": 0},
        "analysis": analysis,
    }
    report["communication_analysis"] = {
        "status": "scope_partitioned",
        "observations": [original_scope, duplicated_scope],
    }
    result = build_sip_dialog_correlations([report, _capture_report("sensor-b")])
    assert result["edge_count"] == 0
    assert result["ambiguous_dialog_owner_count"] == 1


def _wire_sip_for_b2(start_line: str, headers: list[str]) -> bytes:
    body = b""
    values = list(headers)
    values.append(f"Content-Length: {len(body)}")
    return (start_line + "\r\n" + "\r\n".join(values) + "\r\n\r\n").encode("ascii") + body


def _udp_sll2_for_b2(source_ip: str, destination_ip: str, payload: bytes) -> bytes:
    source = ipaddress.ip_address(source_ip).packed
    destination = ipaddress.ip_address(destination_ip).packed
    udp_length = 8 + len(payload)
    udp = struct.pack("!HHHH", 5060, 5060, udp_length, 0) + payload
    ip_length = 20 + len(udp)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, ip_length, 1, 0x4000, 64, 17, 0,
        source, destination,
    )
    sll2 = struct.pack(
        "!HHIHBB8s", 0x0800, 0, 4, 1, 0, 6,
        bytes.fromhex("0011223344550000"),
    )
    return sll2 + ip_header + udp


def _pcap_for_b2(frames: list[bytes]) -> bytes:
    output = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 276))
    for index, frame in enumerate(frames):
        output.extend(struct.pack("<IIII", 1, index * 20000, len(frame), len(frame)))
        output.extend(frame)
    return bytes(output)


def _real_sip_dialog_capture_for_b2(source_ip: str, destination_ip: str) -> bytes:
    call_id = "b2-a-parser-integration@example.invalid"
    branch = "z9hG4bK-b2-a-parser-integration"
    sent_by = "dispatch-ua.example.invalid:5060"
    from_header = "From: <sip:operator@example.invalid>;tag=initiating-tag"
    to_header = "To: <sip:dispatch@example.invalid>"
    via = f"Via: SIP/2.0/UDP {sent_by};branch={branch}"
    invite = _wire_sip_for_b2(
        "INVITE sip:dispatch@example.invalid SIP/2.0",
        [
            via, from_header, to_header,
            f"Call-ID: {call_id}", "CSeq: 1 INVITE",
            "Max-Forwards: 70",
        ],
    )
    ringing = _wire_sip_for_b2(
        "SIP/2.0 180 Ringing",
        [
            via, from_header, to_header + ";tag=responding-tag",
            f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        ],
    )
    return _pcap_for_b2([
        _udp_sll2_for_b2(source_ip, destination_ip, invite),
        _udp_sll2_for_b2(destination_ip, source_ip, ringing),
    ])


def test_batch_parser_to_dialog_candidate_end_to_end_and_on_demand_parity():
    captures = [
        {
            "filename": "client-observation.pcap",
            "data": _real_sip_dialog_capture_for_b2("10.60.0.1", "10.60.0.2"),
            "capture_point": "Client TAP",
            "capture_role": "client",
            "capture_context": {"sensor_id": "dialog-sensor-a", "observation_id": "dialog-observation-a"},
        },
        {
            "filename": "sbc-observation.pcap",
            "data": _real_sip_dialog_capture_for_b2("10.60.1.1", "10.60.1.2"),
            "capture_point": "SBC TAP",
            "capture_role": "sbc",
            "capture_context": {"sensor_id": "dialog-sensor-b", "observation_id": "dialog-observation-b"},
        },
    ]
    inline = analyze_capture_batch(captures, include_sip_dialog_correlations=True)
    assert "sip_dialog_correlations" in inline
    assert "sip_transaction_correlations" not in inline
    for capture in inline["captures"]:
        dialogs = capture["communication_analysis"]["calls"]["groups"][0]["dialogs"]
        assert len(dialogs) == 1
        assert dialogs[0]["tag_role_source"] == "initial_invite_from_to_tags"
        assert dialogs[0]["tag_role_confidence"] == "high"
        assert [event["message"] for event in dialogs[0]["timeline"]] == ["INVITE", "SIP/180 Ringing"]
    correlations = inline["sip_dialog_correlations"]
    assert correlations["edge_count"] == 1
    edge = correlations["edges"][0]
    assert edge["left"]["capture_point"] == "Client TAP"
    assert edge["right"]["capture_point"] == "SBC TAP"
    for side in (edge["left"], edge["right"]):
        assert {item["message_type"] for item in side["evidence_refs"]} == {"request", "response"}
        assert {item["frame"] for item in side["evidence_refs"]} == {1, 2}
        assert {item["transport"] for item in side["evidence_refs"]} == {"UDP"}
        # Classic PCAP has no Interface ID; preserve it as unknown rather than inventing 0.
        assert {(item["section_index"], item["interface_id"]) for item in side["evidence_refs"]} == {(0, None)}

    on_demand = analyze_capture_batch(
        captures, packet_detail_mode="on_demand", include_sip_dialog_correlations=True,
    )
    assert on_demand["sip_dialog_correlations"] == correlations


def test_dialog_candidate_ui_is_opt_in_separate_and_evidence_bound():
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")

    # An explicit, separate checkbox controls the Dialog projection. It has no
    # checked attribute, so the initial browser state remains opt-out.
    checkbox = '<input id="includeSipDialogCorrelations" type="checkbox">'
    assert checkbox in html
    assert '<input id="includeSipDialogCorrelations" type="checkbox" checked' not in html
    assert '<input id="includeSipCorrelations" type="checkbox">' in html

    # The B2 candidate panel is separate from the B1 SIP transaction panel and
    # is hidden until the API returns the opt-in projection.
    assert 'id="sipDialogCorrelationPanel"' in html
    assert 'id="sipDialogCorrelationPanel"' in html.split('id="sipCorrelationPanel"', 1)[1]
    assert 'class="panel sessions hidden" id="sipDialogCorrelationPanel"' in html
    assert "renderSipDialogCorrelations();" in html
    assert "analysis&&analysis.sip_dialog_correlations" in html

    # B1 and B2 are sent as separate form parameters.
    assert "fd.append('include_sip_correlations',$('includeSipCorrelations').checked?'true':'false')" in html
    assert "if($('includeSipDialogCorrelations').checked)fd.append('include_sip_dialog_correlations','true')" in html

    renderer = html.split("function renderSipDialogCorrelations(){", 1)[1].split(
        "function renderCommunication(){", 1
    )[0]
    # Group each SIP message by its primary message frame, but drill down to
    # every original contributing frame (including SIP-over-TCP segments).
    assert "ref.message_frame" in renderer
    assert "ref.frame" in renderer
    assert "frames.push(frame)" in renderer
    assert "communicationFrameButtons(frames,side.observation_index)" in renderer
    assert "openToCommunicationFrame(" in renderer

    # Display fingerprints only, never raw SIP identity or authentication data.
    assert "basis.call_id_fingerprint" in renderer
    assert "basis.initiating_tag_fingerprint" in renderer
    assert "basis.responding_tag_fingerprint" in renderer
    assert "t('sipDialogCorrelationCandidate')" in renderer
    assert "TXT[lang].confidenceLevels[edge.confidence]" in renderer
    assert "side.message_frame_count" in renderer
    for raw_identity in (
        "edge.call_id",
        "edge.initiating_tag",
        "edge.responding_tag",
        "basis.call_id)",
        "basis.initiating_tag)",
        "basis.responding_tag)",
        "side.authorization",
        "side.proxy_authorization",
    ):
        assert raw_identity not in renderer

    # The UI is bounded and explicitly explains non-comparable time semantics.
    assert "edges.slice(0,40)" in renderer
    assert "side.timeline_truncated" in renderer
    assert "side.message_frames_truncated" in renderer
    assert "side.evidence_refs_truncated" in renderer
    assert "sipDialogCorrelationTime" in renderer
    assert "NOT_COMPARABLE" in html
    # Bilingual controls and candidate-view strings are present.
    assert "跨观察点 SIP Dialog / fork 候选关联" in html
    assert "Cross-observation SIP Dialog / fork candidates" in html
