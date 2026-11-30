#!/usr/bin/env python3
"""Regression tests for the TCP finding parity tool.

The comparison logic is tested without any capture, so the rules stay pinned;
the integration test runs the real comparison on the shipped sample capture.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import tcp_finding_parity as parity  # noqa: E402


def _np(**kwargs):
    base = {
        "flow": "10.0.0.1:1000|10.0.0.2:2000",
        "isn": "100",
        "packets": 10,
        "payload_bytes": 500,
        "rst_events": 0,
        "fin_events": 1,
        "zero_window_events": 0,
        "retransmissions": 0,
        "fast_retransmissions": 0,
        "duplicate_acks": 0,
        "out_of_order": 0,
        "gap_evidence": 0,
        "keepalives": 0,
        "gap_regions": 0,
        "gap_bytes": 0,
        "stream_base_known": True,
        "session_id": "s1",
    }
    base.update(kwargs)
    return base


def _ts(**kwargs):
    base = {
        "flow": "10.0.0.1:1000|10.0.0.2:2000",
        "isn": "100",
        "packets": 10,
        "payload_bytes": 500,
        "rst_events": 0,
        "fin_events": 1,
        "zero_window_events": 0,
        "retransmissions": 0,
        "fast_retransmissions": 0,
        "duplicate_acks": 0,
        "out_of_order": 0,
        "gap_evidence": 0,
        "keepalives": 0,
        "stream_index": 0,
    }
    base.update(kwargs)
    return base


def test_identical_facts_produce_no_difference():
    report = parity.compare({"sessions": [_np()]}, {"streams": [_ts()]})
    assert report["hard_mismatch_count"] == 0
    assert report["soft_delta_count"] == 0
    assert report["blind_count"] == 0
    assert report["connections_compared"] == 1


def test_packet_count_mismatch_is_hard():
    report = parity.compare({"sessions": [_np(packets=10)]}, {"streams": [_ts(packets=9)]})
    assert report["hard_mismatch_count"] == 1
    assert report["hard_mismatches"][0]["class"] == "packets"
    assert report["hard_mismatches"][0]["netparse"] == 10
    assert report["hard_mismatches"][0]["tshark"] == 9


def test_zero_window_and_fin_are_hard_classes():
    report = parity.compare({"sessions": [_np(zero_window_events=2)]},
                            {"streams": [_ts(zero_window_events=1)]})
    classes = {m["class"] for m in report["hard_mismatches"]}
    assert "zero_window_events" in classes


def test_connection_only_on_one_side_is_hard():
    report = parity.compare({"sessions": [_np()]}, {"streams": []})
    assert report["hard_mismatch_count"] == 1
    assert report["hard_mismatches"][0]["class"] == "connection_present"


def test_duplicate_ack_delta_is_soft_and_carries_the_rule():
    report = parity.compare({"sessions": [_np(duplicate_acks=0)]},
                            {"streams": [_ts(duplicate_acks=3)]})
    assert report["hard_mismatch_count"] == 0
    assert report["soft_delta_count"] == 1
    delta = report["soft_deltas"][0]
    assert delta["class"] == "duplicate_acks"
    assert "window" in delta["reason"].lower()
    assert "identical (seq, ack, window)" in delta["reason"]


def test_gap_delta_on_unknown_base_is_a_blind_spot_not_a_disagreement():
    report = parity.compare(
        {"sessions": [_np(gap_evidence=0, stream_base_known=False)]},
        {"streams": [_ts(gap_evidence=2)]},
    )
    assert report["hard_mismatch_count"] == 0
    assert report["soft_delta_count"] == 0
    assert report["blind_count"] == 1
    assert "initial sequence number" in report["blind_spots"][0]["detail"]


def test_gap_delta_on_known_base_is_a_soft_delta():
    report = parity.compare(
        {"sessions": [_np(gap_evidence=0, stream_base_known=True)]},
        {"streams": [_ts(gap_evidence=1)]},
    )
    assert report["soft_delta_count"] == 1
    assert report["blind_count"] == 0


def test_netparse_only_metrics_are_reported():
    report = parity.compare({"sessions": [_np(gap_bytes=120)]}, {"streams": [_ts()]})
    row = report["rows"][0]
    assert row["netparse_only"]["gap_bytes"]["value"] == 120
    assert "gap_bytes" in parity.NETPARSE_ONLY


def test_connections_are_matched_by_flow_and_initial_sequence_number():
    report = parity.compare(
        {"sessions": [_np(isn="100"), _np(isn="900", session_id="s2")]},
        {"streams": [_ts(isn="100"), _ts(isn="900", stream_index=1)]},
    )
    assert report["connections_compared"] == 2
    assert report["hard_mismatch_count"] == 0


def _tshark_available() -> bool:
    try:
        parity._find_tshark()
        return True
    except Exception:
        return False


@pytest.mark.skipif(not (ROOT / "samples" / "tcp_ops_lab.pcap").is_file(),
                    reason="sample capture not present")
@pytest.mark.skipif(not _tshark_available(), reason="TShark is not installed")
def test_sample_capture_has_no_hard_mismatch():
    facts_np = parity.netparse_facts(ROOT / "samples" / "tcp_ops_lab.pcap")
    facts_ts = parity.tshark_facts(ROOT / "samples" / "tcp_ops_lab.pcap")
    report = parity.compare(facts_np, facts_ts)
    assert report["hard_mismatch_count"] == 0
    assert report["connections_compared"] >= 1
