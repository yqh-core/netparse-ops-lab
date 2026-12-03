from netparse.resource_budget import ReassemblyBudgetLedger, ReassemblyBudgetSet
from netparse.stream import analyze_streams


class FakePacket:
    def __init__(self, index, payload, timestamp=None):
        self.index = index
        self.payload_bytes = payload
        self.payload_hex = payload.hex()
        self.timestamp = float(index if timestamp is None else timestamp)


def _items(count=3, payload=b"DATA", reverse=False):
    packets = []
    src = ("10.0.0.1", 12345)
    dst = ("10.0.0.2", 443)
    order = list(range(count))
    if reverse:
        order.reverse()
    for index, rank in enumerate(order, start=1):
        packets.append((
            FakePacket(index, payload),
            src,
            dst,
            {
                "seq": 1001 + rank * len(payload),
                "flags": [],
                "payload_length": len(payload),
            },
        ))
    return packets


def _per_flow_limits(**overrides):
    result = {
        "payload_bytes": 1024 * 1024,
        "out_of_order_bytes": 1024 * 1024,
        "segments": 100,
        "intervals": 100,
    }
    result.update(overrides)
    return result


def _analysis_limits(**overrides):
    result = {
        "payload_bytes": 4 * 1024 * 1024,
        "out_of_order_bytes": 4 * 1024 * 1024,
        "segments": 1000,
        "intervals": 1000,
        "active_flows": 100,
    }
    result.update(overrides)
    return result


def test_per_flow_segment_limit_marks_full_stream_incomplete_but_preserves_header_counts():
    budget = ReassemblyBudgetSet(
        per_flow_limits=_per_flow_limits(segments=2),
        analysis_limits=_analysis_limits(),
        capture_point="Client LAN",
    )
    result = analyze_streams(
        _items(), resource_budget=budget, flow_key="client-flow#1",
        flow_generation=1,
    )

    direction = result["directions"]["10.0.0.1:12345"]
    assert result["summary"]["status"] == "incomplete_resource_limit"
    assert direction["reassembly_status"] == "incomplete_resource_limit"
    assert direction["reconstruction_complete"] is False
    assert direction["coverage_is_complete"] is False
    assert direction["segments_observed"] == 3
    assert direction["segments_retained"] == 2
    assert direction["payload_bytes_received"] == 12
    assert direction["payload_bytes_retained"] == 8
    assert direction["coverage_ratio"] is None
    event = result["resource_limit_events"][0]
    assert event["scope"] == "per_flow"
    assert event["dimension"] == "segments"
    assert event["limit"] == 2
    assert event["first_affected_packet"] == 3
    assert event["capture_point"] == "Client LAN"
    assert event["direction"] == "both"
    assert direction["hash_scope"] == "contiguous_prefix_before_resource_limit"


def test_diagnostics_only_has_metadata_caps_without_charging_payload_retention():
    items = _items(count=2)
    for packet, _src, _dst, _meta in items:
        packet.payload_bytes = b""
        packet.payload_hex = ""

    budget = ReassemblyBudgetSet(
        per_flow_limits=_per_flow_limits(segments=1, payload_bytes=1),
        analysis_limits=_analysis_limits(),
    )
    result = analyze_streams(
        items, mode="diagnostics_only", resource_budget=budget,
        flow_key="diag-flow#1", flow_generation=1,
    )

    direction = result["directions"]["10.0.0.1:12345"]
    event = result["resource_limit_events"][0]
    assert event["dimension"] == "segments"
    assert direction["status"] == "incomplete_resource_limit"
    assert direction["payload_retained"] is False
    assert direction["payload_content_status"] == "not_requested"
    assert direction["segments_observed"] == 2
    assert direction["segments_retained"] == 1
    assert direction["payload_bytes_received"] == 8
    assert direction["payload_bytes_retained"] == 0


def test_interval_limit_stops_before_committing_the_over_limit_segment():
    budget = ReassemblyBudgetSet(
        per_flow_limits=_per_flow_limits(intervals=1),
        analysis_limits=_analysis_limits(),
    )
    result = analyze_streams(
        _items(count=2), resource_budget=budget,
        flow_key="sparse-flow#1", flow_generation=1,
    )

    direction = result["directions"]["10.0.0.1:12345"]
    event = result["resource_limit_events"][0]
    assert event["dimension"] == "intervals"
    assert event["first_affected_packet"] == 2
    assert event["affected_sequence_range"] == {"start": 4, "end": 8}
    assert direction["segments_observed"] == 2
    assert direction["segments_retained"] == 1
    assert direction["unique_bytes"] == 4
    assert direction["coverage_is_complete"] is False


def test_analysis_budget_is_shared_across_multiple_flows():
    budget = ReassemblyBudgetSet(
        per_flow_limits=_per_flow_limits(segments=10),
        analysis_limits=_analysis_limits(segments=1),
    )
    first = analyze_streams(
        _items(count=1), resource_budget=budget,
        flow_key="first-flow#1", flow_generation=1,
    )
    second = analyze_streams(
        _items(count=1), resource_budget=budget,
        flow_key="second-flow#1", flow_generation=1,
    )
    assert "status" not in first["summary"]
    assert second["summary"]["status"] == "incomplete_resource_limit"
    assert second["resource_limit_events"][0]["scope"] == "analysis"
    assert second["resource_limit_events"][0]["dimension"] == "segments"


def test_batch_budget_is_shared_across_capture_points():
    batch = ReassemblyBudgetLedger("batch", {"segments": 1, "active_flows": 10})
    first = ReassemblyBudgetSet(
        capture_index=0, per_flow_limits=_per_flow_limits(),
        analysis_limits=_analysis_limits(), batch_ledger=batch,
    )
    second = ReassemblyBudgetSet(
        capture_index=1, capture_point="Server LAN",
        per_flow_limits=_per_flow_limits(),
        analysis_limits=_analysis_limits(), batch_ledger=batch,
    )
    accepted = analyze_streams(
        _items(count=1), resource_budget=first,
        flow_key="same-flow#1", flow_generation=1,
    )
    limited = analyze_streams(
        _items(count=1), resource_budget=second,
        flow_key="same-flow#1", flow_generation=1,
    )
    assert "status" not in accepted["summary"]
    event = limited["resource_limit_events"][0]
    assert event["scope"] == "batch"
    assert event["capture_index"] == 1
    assert event["capture_point"] == "Server LAN"
    assert batch.summary()["status"] == "incomplete_resource_limit"


def test_active_flow_limit_is_batch_or_analysis_admission_not_silent_eviction():
    budget = ReassemblyBudgetSet(
        per_flow_limits=_per_flow_limits(),
        analysis_limits=_analysis_limits(active_flows=1),
    )
    first = analyze_streams(
        _items(count=1), resource_budget=budget,
        flow_key="one#1", flow_generation=1,
    )
    second = analyze_streams(
        _items(count=1), resource_budget=budget,
        flow_key="two#1", flow_generation=1,
    )
    assert "status" not in first["summary"]
    assert second["summary"]["status"] == "incomplete_resource_limit"
    event = second["resource_limit_events"][0]
    assert event["dimension"] == "active_flows"
    assert event["scope"] == "analysis"
    assert event["direction"] == "both"
    assert second["directions"]["10.0.0.1:12345"]["segments_retained"] == 0



def test_out_of_order_byte_limit_reports_the_exact_first_rejected_range():
    budget = ReassemblyBudgetSet(
        per_flow_limits=_per_flow_limits(out_of_order_bytes=3),
        analysis_limits=_analysis_limits(),
    )
    result = analyze_streams(
        _items(reverse=True), resource_budget=budget,
        flow_key="reordered-flow#1", flow_generation=1,
    )
    direction = result["directions"]["10.0.0.1:12345"]
    event = next(
        item for item in result["resource_limit_events"]
        if item["dimension"] == "out_of_order_bytes"
    )
    assert direction["reassembly_status"] == "incomplete_resource_limit"
    assert event["scope"] == "per_flow"
    assert event["first_affected_packet"] == 2
    assert event["affected_sequence_range"] == {"start": -4, "end": 0}
    assert direction["segments_observed"] == 3
    assert direction["segments_retained"] == 1



def test_payload_byte_limit_is_per_flow_and_exact_limit_is_accepted():
    budget = ReassemblyBudgetSet(
        per_flow_limits=_per_flow_limits(payload_bytes=8),
        analysis_limits=_analysis_limits(payload_bytes=100),
    )
    result = analyze_streams(
        _items(count=3), resource_budget=budget,
        flow_key="payload-flow#1", flow_generation=1,
    )
    direction = result["directions"]["10.0.0.1:12345"]
    event = next(
        item for item in result["resource_limit_events"]
        if item["dimension"] == "payload_bytes"
    )
    assert event["scope"] == "per_flow"
    assert event["limit"] == 8
    assert event["observed"] == 12
    assert event["first_affected_packet"] == 3
    assert direction["payload_bytes_retained"] == 8
    assert direction["payload_bytes_received"] == 12



def test_full_mode_does_not_create_a_stream_direction_from_uncaptured_payload():
    items = _items(count=1)
    packet, _src, _dst, _meta = items[0]
    packet.payload_bytes = b""
    packet.payload_hex = ""
    result = analyze_streams(items, mode="full")

    # The legacy Full-mode contract only reconstructs captured bytes. A wire
    # payload length alone must not create a stream direction when snaplen or
    # capture truncation left no payload bytes to analyze.
    assert result["directions"] == {}
    assert result["summary"]["directions_analyzed"] == 0
    assert "status" not in result["summary"]
