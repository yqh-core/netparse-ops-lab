from __future__ import annotations

import hashlib
import json
from pathlib import Path

from netparse.service import analyze_capture
from tools.create_ims_d1b_corpus import build_corpus, write_corpus


def test_d1b_corpus_is_deterministic_and_has_hash_manifest(tmp_path: Path):
    first_captures, first_manifest = build_corpus()
    second_captures, second_manifest = build_corpus()

    assert first_manifest == second_manifest
    assert first_captures == second_captures
    assert len(first_manifest["scenarios"]) == 6
    assert first_manifest["classification"] == "synthetic_regression_only"
    assert first_manifest["sensitive_data"] is False
    assert first_manifest["link_type"] == "Ethernet"

    for item in first_manifest["scenarios"]:
        payload = first_captures[item["filename"]]
        assert hashlib.sha256(payload).hexdigest() == item["sha256"]
        assert item["frame_count"] > 0

    combined = first_captures[first_manifest["combined"]["filename"]]
    assert hashlib.sha256(combined).hexdigest() == first_manifest["combined"]["sha256"]
    assert first_manifest["combined"]["frame_count"] == sum(
        item["frame_count"] for item in first_manifest["scenarios"]
    )

    written = write_corpus(tmp_path)
    assert written == first_manifest
    assert json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8")) == first_manifest
    for filename, payload in first_captures.items():
        assert (tmp_path / filename).read_bytes() == payload


def test_register_challenge_retry_scenario_is_visible_without_authentication_value():
    captures, manifest = build_corpus()
    item = next(x for x in manifest["scenarios"] if x["scenario"] == "register-challenge-retry")
    report = analyze_capture(captures[item["filename"]], filename=item["filename"])
    communication = report["communication_analysis"]
    registration = communication["registration"]["groups"][0]

    assert registration["challenge_observed"] is True
    assert registration["authenticated_retry_observed"] is True
    assert registration["challenge_retry_pairs"][0]["matched"] is True
    assert registration["state"] == "success_observed"
    assert "00000000000000000000000000000000" not in repr(communication)


def test_reliable_provisional_scenario_keeps_100rel_prack_and_dialog_release_separate():
    captures, manifest = build_corpus()
    item = next(x for x in manifest["scenarios"] if x["scenario"] == "reliable-provisional-release")
    report = analyze_capture(captures[item["filename"]], filename=item["filename"])
    communication = report["communication_analysis"]
    call = communication["calls"]["groups"][0]

    assert [x["status_code"] for x in call["provisional_responses"]] == [100, 180, 183]
    assert call["provisional_responses"][-1]["reliable"] is True
    assert call["provisional_responses"][-1]["rseq"] == 3456
    dialog = call["dialogs"][0]
    assert dialog["reliable_provisional_responses"][0]["state"] == "prack_2xx_observed"
    assert dialog["state"] == "released_observed"
    assert call["state"] == "released_observed"


def test_cancel_200_does_not_become_invite_success_in_d1b_corpus():
    captures, manifest = build_corpus()
    item = next(x for x in manifest["scenarios"] if x["scenario"] == "cancel-invite-487")
    report = analyze_capture(captures[item["filename"]], filename=item["filename"])
    communication = report["communication_analysis"]
    call = communication["calls"]["groups"][0]
    transactions = {(x["method"], x["cseq_number"]): x for x in communication["sip"]["transactions"]}

    assert transactions[("CANCEL", 1)]["response_codes"] == [200]
    assert transactions[("INVITE", 1)]["response_codes"] == [487]
    assert call["state"] == "cancelled_observed"
    assert "IMS_CALL_ANSWERED" not in {x["code"] for x in communication["diagnostics"]}


def test_forked_d1b_scenario_keeps_two_to_tag_dialogs_independent():
    captures, manifest = build_corpus()
    item = next(x for x in manifest["scenarios"] if x["scenario"] == "forked-dialogs")
    report = analyze_capture(captures[item["filename"]], filename=item["filename"])
    call = report["communication_analysis"]["calls"]["groups"][0]

    assert call["dialog_count"] == 2
    assert call["state"] == "partially_released"
    assert sorted(x["state"] for x in call["dialogs"]) == [
        "established_observed", "released_observed",
    ]


def test_multi_media_d1b_scenario_correlates_rtp_directions_and_rtcp_reporter_target():
    captures, manifest = build_corpus()
    item = next(x for x in manifest["scenarios"] if x["scenario"] == "multi-media-rtp-rtcp")
    report = analyze_capture(captures[item["filename"]], filename=item["filename"])
    communication = report["communication_analysis"]
    media = communication["media"]
    assert communication["sdp"]["effective_media_contract_count"] == 2, {
        "negotiations": communication["sdp"]["negotiations"],
        "pending": communication["sdp"]["pending_negotiations"],
        "contracts": communication["sdp"]["effective_media_contracts"],
    }

    assert communication["sdp"]["media_section_count"] == 4  # two m-lines in each of two SDP revisions
    assert media["rtp_confirmed_by_sdp_packets"] == 4, {
        "effective_contracts": communication["sdp"]["effective_media_contracts"],
        "media_counters": {
            "rtp_candidates": media["rtp_candidate_packets"],
            "rtp_confirmed": media["rtp_confirmed_by_sdp_packets"],
            "rtp_flows": media["rtp_flow_count"],
            "rtcp_candidates": media["rtcp_candidate_datagrams"],
            "rtcp_confirmed": media["rtcp_confirmed_by_sdp_datagrams"],
        },
        "media_packets": [
            {
                "frame": packet.get("index"),
                "src": (packet.get("network") or {}).get("src"),
                "dst": (packet.get("network") or {}).get("dst"),
                "src_port": (packet.get("transport") or {}).get("src_port"),
                "dst_port": (packet.get("transport") or {}).get("dst_port"),
                "application": packet.get("application"),
            }
            for packet in report.get("packets", [])
            if (packet.get("application") or {}).get("rtp") or (packet.get("application") or {}).get("rtcp")
        ],
    }
    assert media["rtp_flow_count"] == 4
    assert media["rtcp_confirmed_by_sdp_datagrams"] == 2
    assert media["rtcp_packet_type_counts"] == {"SR": 1, "SDES": 1, "RR": 1}
    rr = media["confirmed_receiver_report_blocks"][0]
    assert rr["reporter_ssrc"] == 0x22222222
    assert rr["report_target_ssrc"] == 0x11111111
    assert rr["reported_stream_count"] == 1




def test_connected_audio_scenario_proves_answered_dialog_and_sustained_bidirectional_media():
    captures, manifest = build_corpus()
    item = next(x for x in manifest["scenarios"] if x["scenario"] == "connected-audio-media")
    assert item["frame_count"] >= 200
    report = analyze_capture(captures[item["filename"]], filename=item["filename"])
    communication = report["communication_analysis"]
    call = communication["calls"]["groups"][0]
    media = communication["media"]

    invite = next(
        transaction for transaction in communication["sip"]["transactions"]
        if transaction["method"] == "INVITE"
    )
    assert invite["response_codes"] == [100, 180, 200]
    assert call["state"] == "released_observed"
    assert call["dialog_count"] == 1
    assert call["dialogs"][0]["state"] == "released_observed"
    assert communication["sdp"]["effective_media_contract_count"] == 1
    assert media["rtp_confirmed_by_sdp_packets"] == 200
    assert media["rtcp_confirmed_by_sdp_datagrams"] == 4
    assert {
        (flow["src_ip"], flow["dst_ip"]) for flow in media["rtp_flows"]
    } == {
        ("192.0.2.10", "192.0.2.20"),
        ("192.0.2.20", "192.0.2.10"),
    }


def test_combined_d1b_corpus_can_be_analyzed_as_one_timeline():
    captures, manifest = build_corpus()
    combined = captures[manifest["combined"]["filename"]]
    report = analyze_capture(combined, filename=manifest["combined"]["filename"])
    communication = report["communication_analysis"]

    assert report["packet_count"] == manifest["combined"]["frame_count"]
    assert report["protocol_counts"]["SIP"] >= 30
    assert communication["registration"]["successful_groups"] >= 1
    assert len(communication["calls"]["groups"]) >= 5

    # The first call releases its early-media contracts at BYE/200 (frame 14).
    # The later call deliberately reuses the same RTP/RTCP tuples. A released
    # contract must no longer make those later media packets ambiguous.
    old_contracts = [
        item for item in communication["sdp"]["effective_media_contracts"]
        if item["call_id"] == "d1b-early-media@example.invalid"
    ]
    new_contracts = [
        item for item in communication["sdp"]["effective_media_contracts"]
        if item["call_id"] == "d1b-media@example.invalid"
    ]
    assert len(old_contracts) == 2
    assert all(item["release_frame"] == 14 for item in old_contracts)
    assert all(item["release_response_code"] == 200 for item in old_contracts)
    assert all(item["effective_until"] == report["packets"][13]["timestamp"] for item in old_contracts)
    assert len(new_contracts) == 2
    assert all(item["release_frame"] == 37 for item in new_contracts)

    for frame in (30, 31, 32, 33):
        packet = report["packets"][frame - 1]
        app = packet["application"]
        assert app["rtp_confirmed_by_sdp"] is True
        assert app["media_match"]["call_id"] == "d1b-media@example.invalid"
    for frame in (34, 35):
        packet = report["packets"][frame - 1]
        app = packet["application"]
        assert app["rtcp_confirmed_by_sdp"] is True
        assert app["media_match"]["call_id"] == "d1b-media@example.invalid"

    # Frame 34 is SR + SDES in one compound datagram. Both RTCP packet-type
    # fields need their own absolute offsets; the second is the SDES PT byte.
    compound_fields = [
        item for item in report["packets"][33]["fields"]
        if item["name"] == "RTCP Packet Type Candidate"
    ]
    assert [item["byte_offset"] for item in compound_fields] == [43, 71]
