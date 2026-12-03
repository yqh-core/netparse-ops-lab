from pathlib import Path

import pytest

from netparse.service import analyze_capture_batch
from netparse.stream import analyze_streams
from netparse.tcp_resource import TCPResourceBudget, TCPResourceLimits
from netparse.triage import decorate_finding


ROOT = Path(__file__).resolve().parents[1]


class FakePacket:
    def __init__(self, index: int, payload: bytes, timestamp: float) -> None:
        self.index = index
        self.payload_bytes = payload
        self.payload_hex = payload.hex()
        self.timestamp = timestamp


SRC = ("10.10.0.1", 40000)
DST = ("10.10.0.2", 443)


def items(payloads: list[bytes], *, diagnostics_only: bool = False):
    result = []
    for index, payload in enumerate(payloads, start=1):
        result.append((
            FakePacket(index, b"" if diagnostics_only else payload, float(index)),
            SRC,
            DST,
            {
                "seq": 1000 + sum(len(x) for x in payloads[:index - 1]) + 1,
                "flags": ["ACK"],
                "payload_length": len(payload),
            },
        ))
    return result


def permissive_limits(**overrides):
    values = dict(
        max_stream_generations_per_analysis=100,
        max_stream_generations_per_batch=100,
        max_segments_per_flow=100,
        max_segments_per_analysis=1000,
        max_segments_per_batch=1000,
        max_payload_bytes_per_flow=1024 * 1024,
        max_payload_bytes_per_analysis=4 * 1024 * 1024,
        max_payload_bytes_per_batch=8 * 1024 * 1024,
        max_out_of_order_candidate_bytes_per_flow=1024 * 1024,
        max_out_of_order_candidate_bytes_per_analysis=2 * 1024 * 1024,
        max_out_of_order_candidate_bytes_per_batch=4 * 1024 * 1024,
        max_intervals_per_flow=100,
        max_intervals_per_analysis=1000,
        max_intervals_per_batch=1000,
    )
    values.update(overrides)
    return TCPResourceLimits(**values)


def test_payload_budget_marks_stream_incomplete_without_claiming_a_gap_or_hash():
    budget = TCPResourceBudget(permissive_limits(max_payload_bytes_per_flow=4))
    budget.set_capture_point(0, "Client-side capture")

    result = analyze_streams(
        items([b"AAAA", b"BBBB"]),
        resource_budget=budget,
        capture_index=0,
        flow_id="10.10.0.1:40000|10.10.0.2:443|generation=1",
        connection_generation=1,
    )

    direction = result["directions"]["10.10.0.1:40000"]
    assert result["status"] == "incomplete_resource_limit"
    assert direction["reassembly_status"] == "incomplete_resource_limit"
    assert direction["coverage_ratio"] is None
    assert direction["unique_bytes"] is None
    assert direction["gap_regions_total"] is None
    assert direction["gaps"] == []
    assert direction["stream_sha256"] is None
    assert direction["segments_observed_total"] == 2
    assert direction["segments_admitted"] == 1
    assert direction["segments_omitted"] == 1
    assert direction["payload_bytes_observed_total"] == 8
    assert direction["payload_bytes_admitted"] == 4
    assert direction["payload_bytes_omitted"] == 4
    assert any(f["code"] == "TCP_STREAM_RESOURCE_LIMIT" for f in result["findings"])
    assert not any(f["code"] == "TCP_STREAM_GAP" for f in result["findings"])
    event = result["resource_limit_events"][0]
    assert event["scope"] == "per_flow"
    assert event["dimension"] == "payload_bytes"
    assert event["capture_point"] == "Client-side capture"
    assert event["first_affected_packet"] == 2


def test_interval_budget_does_not_turn_tool_truncation_into_sequence_gap():
    budget = TCPResourceBudget(permissive_limits(max_intervals_per_flow=1))
    result = analyze_streams(
        items([b"AAAA", b"BBBB"]),
        resource_budget=budget,
        capture_index=0,
        flow_id="flow-interval-cap",
        connection_generation=1,
    )

    direction = result["directions"]["10.10.0.1:40000"]
    assert direction["reassembly_status"] == "incomplete_resource_limit"
    assert direction["unique_bytes"] is None
    assert direction["gap_regions_total"] is None
    assert direction["stream_sha256"] is None
    event = next(x for x in result["resource_limit_events"] if x["dimension"] == "intervals")
    assert event["scope"] == "per_flow"
    assert event["omitted_intervals"] >= 1
    assert not any(f["code"] == "TCP_STREAM_GAP" for f in result["findings"])


def test_diagnostics_only_uses_metadata_budgets_without_charging_payload_retention():
    budget = TCPResourceBudget(permissive_limits(max_segments_per_flow=1))
    result = analyze_streams(
        items([b"AAAA", b"BBBB"], diagnostics_only=True),
        mode="diagnostics_only",
        resource_budget=budget,
        capture_index=0,
        flow_id="flow-diagnostics-cap",
        connection_generation=1,
    )

    direction = result["directions"]["10.10.0.1:40000"]
    assert direction["reassembly_status"] == "incomplete_resource_limit"
    assert direction["payload_bytes_admitted"] == 0
    assert direction["payload_bytes_omitted"] == 0
    assert direction["segments_admitted"] == 1
    assert direction["segments_omitted"] == 1
    event = result["resource_limit_events"][0]
    assert event["dimension"] == "segments"
    assert event["scope"] == "per_flow"


def test_budget_owners_enforce_per_analysis_and_batch_scopes():
    limits = permissive_limits(
        max_payload_bytes_per_flow=100,
        max_payload_bytes_per_analysis=4,
        max_payload_bytes_per_batch=8,
    )
    budget = TCPResourceBudget(limits)

    assert budget.start_flow(0, "flow-a", 1)
    assert budget.admit_segment(
        capture_index=0, flow_id="flow-a", generation=1, direction="client",
        packet_index=1, sequence=100, payload_bytes=4,
    )
    assert budget.start_flow(0, "flow-b", 1)
    assert not budget.admit_segment(
        capture_index=0, flow_id="flow-b", generation=1, direction="client",
        packet_index=2, sequence=100, payload_bytes=1,
    )
    event = budget.events_for_flow(0, "flow-b")[0]
    assert event["scope"] == "per_analysis"
    assert event["dimension"] == "payload_bytes"

    batch = TCPResourceBudget(permissive_limits(
        max_payload_bytes_per_flow=100,
        max_payload_bytes_per_analysis=100,
        max_payload_bytes_per_batch=4,
    ))
    assert batch.admit_segment(
        capture_index=0, flow_id="first-capture-flow", generation=1,
        direction="client", packet_index=1, sequence=100,
        payload_bytes=4,
    )
    assert not batch.admit_segment(
        capture_index=1, flow_id="second-capture-flow", generation=1,
        direction="client", packet_index=1, sequence=100,
        payload_bytes=1,
    )
    assert batch.events_for_flow(1, "second-capture-flow")[0]["scope"] == "per_batch"


def test_multi_capture_service_shares_one_batch_generation_budget():
    sample = (ROOT / "samples" / "tcp_ops_lab.pcap").read_bytes()
    budget = TCPResourceBudget(permissive_limits(max_stream_generations_per_batch=1))
    report = analyze_capture_batch(
        [
            {"data": sample, "filename": "client.pcap", "capture_point": "Client", "capture_role": "client"},
            {"data": sample, "filename": "server.pcap", "capture_point": "Server", "capture_role": "server"},
        ],
        tcp_mode="full",
        packet_detail_mode="on_demand",
        tcp_resource_budget=budget,
    )

    assert report["file_count"] == 2
    assert report["tcp_resource_summary"]["status"] == "incomplete_resource_limit"
    assert any(event["scope"] == "per_batch" for event in report["tcp_resource_summary"]["limit_events"])
    assert any(event["capture_index"] == 1 for event in report["tcp_resource_summary"]["limit_events"])
    assert report["captures"][1]["tcp_resource_summary"]["status"] == "incomplete_resource_limit"


def test_resource_limit_finding_is_visible_in_all_scenario_filters():
    finding = decorate_finding({
        "severity": "warning",
        "code": "TCP_STREAM_RESOURCE_LIMIT",
        "title": "TCP stream resource limit reached",
        "detail": "Partial stream evidence.",
        "recommendation": "Narrow the capture.",
        "packet_indices": [12],
    })
    assert finding["category"] == "all"
    assert finding["severity"] == "warning"
    assert finding["confidence"] == "high"
    assert finding["title_zh"]
    assert finding["recommendation_zh"]


def test_resource_limits_reject_negative_values():
    with pytest.raises(ValueError, match="non-negative"):
        TCPResourceLimits(max_segments_per_flow=-1)



def test_out_of_order_budget_counts_only_new_bytes_below_observed_high_water():
    budget = TCPResourceBudget(permissive_limits(max_out_of_order_candidate_bytes_per_flow=2))
    packets = [
        (FakePacket(1, b"BBBB", 1.0), SRC, DST, {"seq": 2005, "flags": ["ACK"], "payload_length": 4}),
        (FakePacket(2, b"AAAA", 2.0), SRC, DST, {"seq": 2001, "flags": ["ACK"], "payload_length": 4}),
    ]
    result = analyze_streams(
        packets, resource_budget=budget, capture_index=0,
        flow_id="flow-ooo-cap", connection_generation=1,
    )
    event = next(x for x in result["resource_limit_events"] if x["dimension"] == "out_of_order_candidate_bytes")
    assert event["scope"] == "per_flow"
    assert event["first_affected_packet"] == 2
    assert event["omitted_out_of_order_candidate_bytes"] == 4
    direction = result["directions"]["10.10.0.1:40000"]
    assert direction["reassembly_status"] == "incomplete_resource_limit"
    assert direction["unique_bytes"] is None
    assert direction["stream_sha256"] is None


def test_fully_overlapping_retransmission_does_not_consume_out_of_order_budget():
    budget = TCPResourceBudget(permissive_limits(max_out_of_order_candidate_bytes_per_flow=1))
    packets = [
        (FakePacket(1, b"AAAA", 1.0), SRC, DST, {"seq": 3001, "flags": ["ACK"], "payload_length": 4}),
        (FakePacket(2, b"AAAA", 2.0), SRC, DST, {"seq": 3001, "flags": ["ACK"], "payload_length": 4}),
    ]
    result = analyze_streams(
        packets, resource_budget=budget, capture_index=0,
        flow_id="flow-retransmission", connection_generation=1,
    )
    assert result.get("status") != "incomplete_resource_limit"
    assert not any(x["dimension"] == "out_of_order_candidate_bytes" for x in budget.events_for_flow(0, "flow-retransmission"))


def test_bidirectional_limit_events_keep_each_direction_first_affected_packet():
    limits = permissive_limits(max_payload_bytes_per_flow=8)
    budget = TCPResourceBudget(limits)
    reverse = ("10.10.0.2", 443)
    bidirectional = [
        (FakePacket(1, b"AAAA", 1.0), SRC, DST, {"seq": 1001, "flags": ["ACK"], "payload_length": 4}),
        (FakePacket(2, b"BBBB", 2.0), reverse, SRC, {"seq": 5001, "flags": ["ACK"], "payload_length": 4}),
        (FakePacket(3, b"CCCC", 3.0), SRC, DST, {"seq": 1005, "flags": ["ACK"], "payload_length": 4}),
        (FakePacket(4, b"DDDD", 4.0), reverse, SRC, {"seq": 5005, "flags": ["ACK"], "payload_length": 4}),
    ]
    result = analyze_streams(
        bidirectional, resource_budget=budget, capture_index=0,
        flow_id="bidirectional-flow", connection_generation=1,
    )

    client_events = budget.events_for_flow(0, "bidirectional-flow", "10.10.0.1:40000")
    server_events = budget.events_for_flow(0, "bidirectional-flow", "10.10.0.2:443")
    assert client_events[0]["first_affected_packet"] == 3
    assert server_events[0]["first_affected_packet"] == 4
    assert len(result["resource_limit_events"]) == 2


def test_no_limit_batch_report_keeps_existing_response_contract():
    sample = (ROOT / "samples" / "tcp_ops_lab.pcap").read_bytes()
    report = analyze_capture_batch(
        [{"data": sample, "filename": "ordinary.pcap", "capture_point": "Client", "capture_role": "client"}],
        tcp_mode="full",
        packet_detail_mode="inline",
    )
    assert "tcp_resource_summary" not in report
    capture = report["captures"][0]
    assert "tcp_resource_summary" not in capture
    assert all(
        "status" not in session["stream_analysis"]
        and "resource_limit_events" not in session["stream_analysis"]
        for session in capture["sessions"]
    )
    assert all(
        "segments_admitted" not in direction
        and "segments_omitted" not in direction
        for session in capture["sessions"]
        for direction in session["stream_analysis"]["directions"].values()
    )
