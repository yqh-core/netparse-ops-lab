from __future__ import annotations

from pathlib import Path

import pytest

from tools.ims_homer_hep_compare import (
    build_heplify_replay_command,
    parse_numeric_query_row,
    summarize_homer_counts,
)


def test_homer_sql_cli_numeric_row_is_parsed_from_table_output():
    output = """Homer DuckLake SQL CLI (read-only)
Schema: homer_lake
| sip_call_rows | invite_200_rows | bye_rows | registration_rows | rtcp_rows |
+---------------+-----------------+----------+-------------------+-----------+
| 12            | 1               | 1        | 4                 | 6         |

(1 rows)
"""
    assert parse_numeric_query_row(output, expected_columns=5) == [12, 1, 1, 4, 6]


def test_homer_sql_cli_parser_rejects_wrong_column_count_and_missing_numeric_row():
    with pytest.raises(ValueError):
        parse_numeric_query_row("| 1 | 2 |\n", expected_columns=5)
    with pytest.raises(ValueError):
        parse_numeric_query_row("| one | two | three | four | five |", expected_columns=5)


def test_homer_hep_acceptance_requires_sip_invite_answer_release_registration_and_rtcp():
    evidence = summarize_homer_counts([12, 1, 1, 4, 6])
    assert evidence["status"] == "PASS"
    assert all(evidence["acceptance"][key] for key in (
        "sip_call_rows_met",
        "invite_200_rows_met",
        "bye_rows_met",
        "registration_rows_met",
        "rtcp_rows_met",
    ))


def test_homer_hep_acceptance_reports_missing_protocol_evidence():
    evidence = summarize_homer_counts([4, 0, 0, 1, 0])
    assert evidence["status"] == "DIFFERENCE_FOUND"
    assert evidence["acceptance"]["sip_call_rows_met"] is False
    assert evidence["acceptance"]["invite_200_rows_met"] is False
    assert evidence["acceptance"]["registration_rows_met"] is False
    assert evidence["acceptance"]["rtcp_rows_met"] is False


def test_heplify_replay_command_uses_pcap_to_hep_without_packet_artifact_upload():
    command = build_heplify_replay_command(
        Path("/opt/heplify"),
        Path("/tmp/d1b/all-scenarios.pcap"),
    )
    assert command == [
        "/opt/heplify",
        "-no-config",
        "-rf", "/tmp/d1b/all-scenarios.pcap",
        "-hs", "127.0.0.1:9060",
        "-rs",
        "-eof-exit",
        "-m", "SIPRTCP",
        "-l", "info",
        "-S",
    ]
