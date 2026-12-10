from __future__ import annotations

from tools.ims_sngrep_compare import EXPECTED_SCENARIOS, summarize_sngrep_export


def _complete_export() -> str:
    messages = [
        "REGISTER sip:ims.example.invalid SIP/2.0\r\nCall-ID: d1b-register@example.invalid\r\n\r\n",
        "SIP/2.0 401 Unauthorized\r\nCall-ID: d1b-register@example.invalid\r\n\r\n",
        "INVITE sip:1002@example.invalid SIP/2.0\r\nCall-ID: d1b-early-media@example.invalid\r\n\r\n",
        "SIP/2.0 180 Ringing\r\nCall-ID: d1b-early-media@example.invalid\r\n\r\n",
        "SIP/2.0 183 Session Progress\r\nCall-ID: d1b-early-media@example.invalid\r\n\r\n",
        "PRACK sip:1002@example.invalid SIP/2.0\r\nRAck: 3456 1 INVITE\r\nCall-ID: d1b-early-media@example.invalid\r\n\r\n",
        "CANCEL sip:1002@example.invalid SIP/2.0\r\nCall-ID: d1b-cancel@example.invalid\r\n\r\n",
        "SIP/2.0 487 Request Terminated\r\nCall-ID: d1b-cancel@example.invalid\r\n\r\n",
        "INVITE sip:1002@example.invalid SIP/2.0\r\nTo: <sip:1002@example.invalid>;tag=callee-a\r\nCall-ID: d1b-fork@example.invalid\r\n\r\n",
        "INVITE sip:1002@example.invalid SIP/2.0\r\nTo: <sip:1002@example.invalid>;tag=callee-b\r\nCall-ID: d1b-fork@example.invalid\r\n\r\n",
        "INVITE sip:1002@example.invalid SIP/2.0\r\nCall-ID: d1b-media@example.invalid\r\n\r\n",
        "INVITE sip:1002@example.invalid SIP/2.0\r\nCall-ID: d1b-connected-audio@example.invalid\r\n\r\n",
        "SIP/2.0 180 Ringing\r\nCall-ID: d1b-connected-audio@example.invalid\r\n\r\n",
        "ACK sip:1002@example.invalid SIP/2.0\r\nCall-ID: d1b-connected-audio@example.invalid\r\n\r\n",
        "BYE sip:1002@example.invalid SIP/2.0\r\nCall-ID: d1b-connected-audio@example.invalid\r\n\r\n",
    ]
    return "\n".join(messages)


def test_sngrep_export_matches_all_six_d1b_call_scenarios():
    result = summarize_sngrep_export(_complete_export())

    assert result["status"] == "PASS"
    assert set(result["scenario_results"]) == set(EXPECTED_SCENARIOS)
    assert all(item["matched"] for item in result["scenario_results"].values())
    assert result["observed_status_codes"] == [180, 183, 401, 487]


def test_sngrep_export_reports_missing_fork_leg_instead_of_silently_passing():
    export = _complete_export().replace(";tag=callee-b", ";tag=callee-a")
    result = summarize_sngrep_export(export)

    fork = result["scenario_results"]["forked-dialogs"]
    assert result["status"] == "DIFFERENCE_FOUND"
    assert fork["matched"] is False
    assert "callee-b" in fork["missing_markers"]


def test_sngrep_export_does_not_require_every_possible_protocol_field():
    # sngrep is a SIP workflow tool, not a generic field/offset or RTP/RTCP oracle.
    export = _complete_export()
    result = summarize_sngrep_export(export)

    assert result["scenario_results"]["multi-media-rtp-rtcp"]["matched"] is True
    assert result["scenario_results"]["connected-audio-media"]["matched"] is True
    assert "RTP" not in result["observed_request_methods"]
