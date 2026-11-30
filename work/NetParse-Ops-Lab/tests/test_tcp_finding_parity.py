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
        "duplicate_ack_observations": [],
        "duplicate_ack_decisions": [],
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
    assert "RFC 5681" in delta["reason"]
    assert "SACK" in delta["reason"]


def test_duplicate_ack_attribution_uses_exact_netparse_rejection_reason():
    tshark = [
        {"frame": "77", "ack_raw": "900"},
        {"frame": "78", "ack_raw": "900"},
        {"frame": "99", "ack_raw": "900"},
    ]
    decisions = [
        {"packet": 77, "duplicate_ack": False, "reason": "no_new_sack_information"},
        {"packet": 78, "duplicate_ack": True, "reason": "new_sack_information"},
    ]
    result = parity.attribute_duplicate_ack_frames(decisions, tshark)

    assert result["attributed_tshark_only_count"] == 1
    assert result["tshark_only_netparse_rejected"][0]["frame"] == 77
    assert result["tshark_only_netparse_rejected"][0]["reason"] == "no_new_sack_information"
    assert result["both_classified_duplicate_ack"][0]["frame"] == 78
    assert result["unattributed_count"] == 1
    assert result["unattributed"][0]["frame"] == 99


def test_duplicate_ack_attribution_reports_netparse_only_frames():
    result = parity.attribute_duplicate_ack_frames(
        [],
        [],
        [{"frame": 81, "duplicate_reason": "unchanged_ack_window", "duplicate_count": 1}],
    )
    assert result["netparse_only_duplicate_ack"][0]["frame"] == 81
    assert result["netparse_only_duplicate_ack"][0]["classification"] == "NETPARSE_ONLY_DUPLICATE_ACK"


def test_duplicate_ack_soft_delta_embeds_per_frame_attribution():
    report = parity.compare(
        {"sessions": [_np(
            duplicate_acks=0,
            duplicate_ack_decisions=[
                {"packet": 77, "duplicate_ack": False, "reason": "window_changed_without_new_sack"}
            ],
        )]},
        {"streams": [_ts(
            duplicate_acks=1,
            duplicate_ack_observations=[{"frame": "77", "ack_raw": "900"}],
        )]},
    )
    delta = next(item for item in report["soft_deltas"] if item["class"] == "duplicate_acks")
    assert delta["frame_attribution"]["attributed_tshark_only_count"] == 1
    assert delta["frame_attribution"]["tshark_only_netparse_rejected"][0]["reason"] == "window_changed_without_new_sack"


def test_duplicate_ack_delta_preserves_frame_level_evidence():
    ts_observation = {
        "frame": "77",
        "timestamp": "123.456",
        "seq_raw": "400",
        "ack_raw": "900",
        "window_raw": "4096",
        "sack_count": "1",
        "sack_left_edges": "1000",
        "sack_right_edges": "1200",
        "window_update": False,
        "payload_length": 0,
        "tcp_flags": "0x0010",
    }
    report = parity.compare(
        {"sessions": [_np(duplicate_acks=0, duplicate_ack_observations=[])]},
        {"streams": [_ts(duplicate_acks=1,
                         duplicate_ack_observations=[ts_observation])]},
    )
    evidence = report["rows"][0]["duplicate_ack_evidence"]
    assert evidence["netparse"] == []
    assert evidence["tshark"][0]["frame"] == "77"
    assert evidence["tshark"][0]["sack_left_edges"] == "1000"


def test_tshark_facts_spools_output_and_collects_ack_context(monkeypatch, tmp_path):
    import subprocess

    values = {field: "" for field in parity.TSHARK_FIELDS}
    values.update({
        "frame.number": "77",
        "frame.time_epoch": "123.456",
        "tcp.stream": "0",
        "ip.src": "10.0.0.1",
        "tcp.srcport": "1000",
        "ip.dst": "10.0.0.2",
        "tcp.dstport": "2000",
        "tcp.len": "0",
        "tcp.flags": "0x0010",
        "tcp.seq_raw": "400",
        "tcp.ack_raw": "900",
        "tcp.window_size_value": "4096",
        "tcp.options.sack.count": "1",
        "tcp.options.sack_le": "1000",
        "tcp.options.sack_re": "1200",
        "tcp.analysis.duplicate_ack": "1",
    })
    captured = {}

    def fake_run(cmd, stdout, stderr, timeout, check):
        captured["cmd"] = cmd
        captured["timeout"] = timeout
        stdout.write(("\t".join(values[field] for field in parity.TSHARK_FIELDS) + "\n").encode())
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(parity, "_find_tshark", lambda: "tshark-test")
    monkeypatch.setattr(parity, "_version", lambda _exe: "TShark test build")
    monkeypatch.setattr(parity.subprocess, "run", fake_run)

    facts = parity.tshark_facts(tmp_path / "sample.pcap", timeout=23)
    assert captured["timeout"] == 23
    assert "-E" in captured["cmd"] and "occurrence=a" in captured["cmd"]
    assert "aggregator=," in captured["cmd"]
    observation = facts["streams"][0]["duplicate_ack_observations"][0]
    assert observation["frame"] == "77"
    assert observation["ack_raw"] == "900"
    assert observation["sack_count"] == "1"
    assert observation["window_raw"] == "4096"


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
    facts_ts = parity.tshark_facts(ROOT / "samples" / "tcp_ops_lab.pcap")
    ack_frames = {
        int(observation["frame"])
        for stream in facts_ts["streams"]
        for observation in stream.get("duplicate_ack_observations", [])
        if str(observation.get("frame", "")).isdigit()
    }
    facts_np = parity.netparse_facts(
        ROOT / "samples" / "tcp_ops_lab.pcap", ack_decision_frames=ack_frames
    )
    report = parity.compare(facts_np, facts_ts)
    assert report["hard_mismatch_count"] == 0
    assert report["connections_compared"] >= 1



def test_tshark_frame_matches_netparse_positive_event_without_verbose_decision():
    result = parity.attribute_duplicate_ack_frames(
        [],
        [{"frame": "81", "ack_raw": "900"}],
        [{"frame": 81, "duplicate_reason": "new_sack_information"}],
    )
    assert result["unattributed_count"] == 0
    assert result["both_classified_duplicate_ack"][0]["reason"] == "new_sack_information"



def test_explicit_negative_netparse_decision_wins_over_conflicting_positive_event():
    result = parity.attribute_duplicate_ack_frames(
        [{"packet": 82, "duplicate_ack": False, "reason": "window_changed_without_new_sack"}],
        [{"frame": "82", "ack_raw": "900"}],
        [{"frame": 82, "duplicate_reason": "unchanged_ack_window"}],
    )
    assert result["attributed_tshark_only_count"] == 1
    assert result["tshark_only_netparse_rejected"][0]["reason"] == "window_changed_without_new_sack"
    assert result["both_classified_duplicate_ack"] == []
