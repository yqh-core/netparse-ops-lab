from __future__ import annotations

from pathlib import Path

import pytest

from tools.ims_voipmonitor_compare import (
    build_offline_command,
    build_schema_command,
    parse_single_count,
    summarize_database,
)


def test_voipmonitor_cdr_and_rtp_evidence_passes_for_expected_output():
    evidence = summarize_database(
        aggregate_output="4\t0\t1\n",
        rtp_count_output="1\n",
        cdr_rows_output=(
            "1\td1b-cancel_example_invalid\t1001\t1002\t0\t0\t0\t0\t0\n"
            "2\td1b-early-media_example_invalid\t1001\t1002\t0\t0\t3\t0\t0\n"
            "3\td1b-fork_example_invalid\t1001\t1002\t0\t0\t3\t0\t0\n"
            "4\td1b-media_example_invalid\t1001\t1002\t0\t0\t3\t2\t0\n"
        ),
    )
    assert evidence["status"] == "PASS"
    assert evidence["cdr_count"] == 4
    assert evidence["connected_calls"] == 0
    assert evidence["rtcp_nonzero_rows"] == 1
    assert evidence["rtp_stream_rows"] == 1
    assert evidence["cdr_rows"][0]["call_id_basename"] == "d1b-cancel_example_invalid"


def test_voipmonitor_evidence_flags_missing_cdr_or_media_output():
    evidence = summarize_database(
        aggregate_output="1\t0\t0\n",
        rtp_count_output="0\n",
        cdr_rows_output="1\tcall\t1001\t1002\t1\t0\t0\t0\t0\n",
    )
    assert evidence["status"] == "DIFFERENCE_FOUND"
    assert evidence["acceptance"]["cdr_count_met"] is False
    assert evidence["acceptance"]["rtp_stream_count_met"] is False




def test_voipmonitor_acceptance_requires_connected_call_when_requested():
    evidence = summarize_database(
        aggregate_output="5\t1\t1\n",
        rtp_count_output="2\n",
        cdr_rows_output=(
            "5\td1b-connected-audio_example_invalid\t1001\t1002\t4.0\t3.0\t200\t0\t0\n"
        ),
        min_connected_calls=1,
    )
    assert evidence["status"] == "PASS"
    assert evidence["connected_calls"] == 1
    assert evidence["acceptance"]["connected_call_count_met"] is True

    no_connected_call = summarize_database(
        aggregate_output="5\t0\t1\n",
        rtp_count_output="2\n",
        cdr_rows_output=(
            "5\td1b-connected-audio_example_invalid\t1001\t1002\t4.0\t0.0\t200\t0\t0\n"
        ),
        min_connected_calls=1,
    )
    assert no_connected_call["status"] == "DIFFERENCE_FOUND"
    assert no_connected_call["acceptance"]["connected_call_count_met"] is False


def test_parse_single_count_rejects_non_integer_output():
    with pytest.raises(ValueError):
        parse_single_count("count\n")


def test_voipmonitor_schema_is_initialized_before_read_pcap_mode():
    command = build_schema_command(
        Path("/opt/voipmonitor"),
        Path("/tmp/voipmonitor-ci.conf"),
    )
    assert command == [
        "/opt/voipmonitor",
        "--config-file", "/tmp/voipmonitor-ci.conf",
        "--update-schema",
    ]


def test_voipmonitor_offline_reprocess_uses_foreground_single_file_mode():
    command = build_offline_command(
        Path("/opt/voipmonitor"),
        Path("/tmp/voipmonitor-ci.conf"),
        Path("/tmp/d1b-corpus.pcap"),
    )
    assert command == [
        "/opt/voipmonitor",
        "--config-file", "/tmp/voipmonitor-ci.conf",
        "-k",
        "-r", "/tmp/d1b-corpus.pcap",
    ]
