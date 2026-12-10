from __future__ import annotations

import pytest

from tools.ims_voipmonitor_compare import parse_single_count, summarize_database


def test_voipmonitor_cdr_and_rtp_evidence_passes_for_expected_output():
    evidence = summarize_database(
        aggregate_output="4\t2\t1\n",
        rtp_count_output="4\n",
        cdr_rows_output=(
            "1\td1b-early-media_example_invalid\t1001\t1002\t2\t1\t3\t0\t0\n"
            "2\td1b-cancel_example_invalid\t1001\t1002\t1\t0\t0\t0\t0\n"
            "3\td1b-fork_example_invalid\t1001\t1002\t2\t1\t3\t0\t0\n"
            "4\td1b-media_example_invalid\t1001\t1002\t2\t1\t3\t5\t0\n"
        ),
    )
    assert evidence["status"] == "PASS"
    assert evidence["cdr_count"] == 4
    assert evidence["connected_calls"] == 2
    assert evidence["rtcp_nonzero_rows"] == 1
    assert evidence["rtp_stream_rows"] == 4
    assert evidence["cdr_rows"][0]["call_id_basename"] == "d1b-early-media_example_invalid"


def test_voipmonitor_evidence_flags_missing_cdr_or_media_output():
    evidence = summarize_database(
        aggregate_output="1\t0\t0\n",
        rtp_count_output="0\n",
        cdr_rows_output="1\tcall\t1001\t1002\t1\t0\t0\t0\t0\n",
    )
    assert evidence["status"] == "DIFFERENCE_FOUND"
    assert evidence["acceptance"]["cdr_count_met"] is False
    assert evidence["acceptance"]["rtp_stream_count_met"] is False


def test_parse_single_count_rejects_non_integer_output():
    with pytest.raises(ValueError):
        parse_single_count("count\n")
