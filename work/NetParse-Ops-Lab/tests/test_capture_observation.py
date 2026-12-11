from __future__ import annotations

from io import BytesIO
import hashlib
import struct
from pathlib import Path

from netparse.capture_observation import CaptureObservationBuilder
from netparse.decoder import decode_packet
from netparse.service import _build_scoped_communication_analysis
from netparse.models import CapturePacket, ParsedPacket, PacketSessionFact
from netparse.pcap import iter_capture, read_capture
from netparse.sessions import analyze_sessions
from netparse.service import _packet_summary_dict, analyze_capture
from netparse.stream import analyze_direction
from netparse.ip_fragments import analyze_ip_fragments
from netparse.communications import _sequence_stats, _suppress_untrusted_wallclock_outputs


def _block(block_type: int, body: bytes) -> bytes:
    length = 12 + len(body)
    return struct.pack("<II", block_type, length) + body + struct.pack("<I", length)


def _option(code: int, value: bytes) -> bytes:
    padded_length = (len(value) + 3) & ~3
    return (
        struct.pack("<HH", code, len(value))
        + value
        + (b"\x00" * (padded_length - len(value)))
    )


def _option_end() -> bytes:
    return struct.pack("<HH", 0, 0)


def _pcapng_with_observation_metadata(
    direction_flags: int = 1,
    include_spb: bool = True,
    include_filter: bool = True,
) -> bytes:
    # Section Header Block.
    shb = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)

    # Interface Description Block: Ethernet, snaplen 64, nanosecond clock,
    # +2-second timestamp offset, interface name and optional capture filter.
    idb_options = [
        _option(2, b"eth-mirror0"),
        _option(9, b"\x09"),
        _option(14, struct.pack("<q", 2)),
    ]
    if include_filter:
        idb_options.append(_option(11, b"\x00udp port 5060"))
    idb_options.append(_option_end())
    idb = struct.pack("<HHI", 1, 0, 64) + b"".join(idb_options)

    frame = b"0123456789AB"
    padded_frame = frame + (b"\x00" * ((-len(frame)) % 4))
    epb_options = b"".join([
        _option(2, struct.pack("<I", direction_flags)),
        _option(4, struct.pack("<Q", 3)),
        _option_end(),
    ])
    epb = (
        struct.pack("<IIIII", 0, 0, 3_000_000_000, len(frame), 20)
        + padded_frame
        + epb_options
    )

    # SPB has no timestamp. Its original length and IDB snaplen determine
    # the captured packet length; it must not be counted as timestamp zero.
    spb_frame = b"abcdefghijkl"
    spb = struct.pack("<I", len(spb_frame)) + spb_frame

    # Interface Statistics Block: IFDROP=2, OSDROP=1, IFRECV=10.
    isb_options = b"".join([
        _option(4, struct.pack("<Q", 10)),
        _option(5, struct.pack("<Q", 2)),
        _option(6, struct.pack("<Q", 9)),
        _option(7, struct.pack("<Q", 1)),
        _option(8, struct.pack("<Q", 9)),
        _option_end(),
    ])
    isb = struct.pack("<III", 0, 0, 4_000_000_000) + isb_options

    blocks = [
        _block(0x0A0D0D0A, shb),
        _block(1, idb),
        _block(6, epb),
    ]
    if include_spb:
        blocks.append(_block(3, spb))
    blocks.append(_block(5, isb))
    return b"".join(blocks)

def _builder(filename: str, data: bytes, point: str = "SIPAG", role: str = "mirror"):
    return CaptureObservationBuilder(
        filename=filename,
        file_size_bytes=len(data),
        capture_point=point,
        capture_role=role,
    )


def test_pcapng_observation_preserves_sections_interface_packet_and_drop_facts():
    data = _pcapng_with_observation_metadata()
    builder = _builder(r"C:\\sensitive\\private\\capture.pcapng", data)
    packets = list(iter_capture(data, observation=builder))
    observation = builder.build(hashlib.sha256(data).hexdigest())

    assert len(packets) == 2
    assert packets[0].timestamp == 5.0  # 3 seconds at 1 ns + 2 seconds offset
    assert packets[0].captured_len == 12
    assert packets[0].original_len == 20
    assert packets[0].interface_id == 0
    assert packets[0].section_index == 0
    assert packets[0].packet_direction == "inbound"
    assert packets[0].packet_dropcount == 3
    assert packets[1].timestamp_available is False
    assert packets[1].interface_id == 0

    assert observation["schema_version"] == "capture-observation-1"
    assert observation["capture_format"] == "pcapng"
    assert observation["source_filename"] == "capture.pcapng"
    assert observation["input_sha256"] == hashlib.sha256(data).hexdigest()
    assert observation["capture_id"] == hashlib.sha256(data).hexdigest()[:16]
    assert observation["observation_context"]["capture_point_source"] == "user_input"
    assert observation["observation_context"]["capture_role_source"] == "user_input"

    assert len(observation["sections"]) == 1
    assert observation["sections"][0]["version_major"] == 1
    assert len(observation["interfaces"]) == 1
    interface = observation["interfaces"][0]
    assert interface["interface_id"] == 0
    assert interface["interface_name"] == "eth-mirror0"
    assert interface["link_type"] == 1
    assert interface["snaplen"] == 64
    assert interface["timestamp_resolution_seconds"] == 1e-9
    assert interface["timestamp_offset_seconds"] == 2
    assert interface["capture_filter"]["present"] is True
    assert interface["capture_filter"]["expression_redacted"] is True
    assert "udp port 5060" not in str(observation)

    stats = observation["packet_statistics"]
    assert stats["packet_count"] == 2
    assert stats["truncated_packet_count"] == 1
    assert stats["timestamp_missing_count"] == 1
    assert stats["epb_dropcount_total"] == 3
    assert stats["direction_counts"] == {"inbound": 1, "outbound": 0, "unknown": 1}
    assert stats["direction_metadata_coverage"] == "partial"
    assert observation["metadata_availability"]["interface_drop_counters"] == "observed"
    assert observation["metadata_availability"]["packet_dropcount"] == "observed"
    assert observation["metadata_availability"]["packet_direction"] == "observed"

    codes = {finding["code"] for finding in observation["quality_findings"]}
    assert "CAPTURE_TRUNCATED" in codes
    assert "CAPTURE_DROP_COUNTERS_NONZERO" in codes
    assert "CAPTURE_TIMESTAMP_MISSING" in codes
    # One known inbound packet plus an SPB packet with no direction metadata is
    # partial coverage, not enough evidence for a one-direction conclusion.
    assert "CAPTURE_ONE_DIRECTION_OBSERVED" not in codes


def test_pcapng_bytes_and_file_stream_observation_paths_are_equivalent():
    data = _pcapng_with_observation_metadata()
    bytes_builder = _builder("same.pcapng", data)
    stream_builder = _builder("same.pcapng", data)

    bytes_packets = list(iter_capture(data, observation=bytes_builder))
    stream = BytesIO(data)
    stream.seek(7)
    stream_packets = list(iter_capture(stream, observation=stream_builder))

    assert [(p.timestamp, p.captured_len, p.original_len, p.interface_id, p.timestamp_available)
            for p in bytes_packets] == [
                (p.timestamp, p.captured_len, p.original_len, p.interface_id, p.timestamp_available)
                for p in stream_packets
            ]
    assert stream.tell() == 7  # reader restores the caller's original file cursor
    assert bytes_builder.build("a" * 64) == stream_builder.build("a" * 64)


def test_classic_pcap_observation_keeps_global_header_and_unknown_direction_unknown():
    frame = bytes.fromhex("00112233445566778899aabb0800")
    global_header = (
        bytes.fromhex("d4c3b2a1")
        + struct.pack("<HHiiII", 2, 4, 3600, 0, 96, 1)
    )
    packet_header = struct.pack("<IIII", 10, 250_000, len(frame), len(frame))
    data = global_header + packet_header + frame
    builder = _builder("classic.pcap", data, point="host-NIC", role="host")

    packets = list(iter_capture(data, observation=builder))
    observation = builder.build(hashlib.sha256(data).hexdigest())

    assert len(packets) == 1
    assert packets[0].timestamp == 10.25
    assert observation["capture_header"]["global_snaplen"] == 96
    assert observation["capture_header"]["link_type"] == 1
    assert observation["capture_header"]["timestamp_resolution_seconds"] == 1e-6
    assert observation["capture_header"]["timezone_correction_raw_seconds"] == 3600
    assert observation["interfaces"][0]["snaplen"] == 96
    assert observation["interfaces"][0]["direction_counts"] == {
        "inbound": 0, "outbound": 0, "unknown": 1,
    }
    assert observation["packet_statistics"]["direction_metadata_coverage"] == "not_encoded_or_unavailable"
    assert observation["metadata_availability"]["packet_direction"] == "not_recorded"
    assert observation["metadata_availability"]["interface_drop_counters"] == "not_recorded"
    assert observation["metadata_availability"]["packet_dropcount"] == "not_recorded"
    assert observation["metadata_availability"]["capture_filter"] == "not_recorded"
    assert observation["interfaces"][0]["capture_filter"]["present"] is None
    assert "unknown, not zero" in observation["quality_scope_note"]
    assert observation["quality_status"] == "no_issue_observed_in_available_metadata"
    assert not observation["quality_findings"]


def test_capture_service_report_exposes_observation_for_file_backed_input():
    from netparse.service import analyze_capture

    sample = Path(__file__).resolve().parents[1] / "samples" / "tcp_ops_lab.pcap"
    data = sample.read_bytes()
    report = analyze_capture(
        BytesIO(data),
        filename=r"C:\\private\\uploads\\sample.pcap",
        capture_point="authorized-TAP-A",
        capture_role="tap",
    )

    observation = report["capture_observation"]
    assert observation["capture_format"] == "pcap"
    assert observation["input_sha256"] == hashlib.sha256(data).hexdigest()
    assert observation["file_size_bytes"] == len(data)
    assert observation["source_filename"] == "sample.pcap"
    assert observation["observation_context"] == {
        "capture_point": "authorized-TAP-A",
        "capture_point_source": "user_input",
        "capture_role": "tap",
        "capture_role_source": "user_input",
    }
    assert observation["packet_statistics"]["packet_count"] == report["packet_count"]


def test_direction_flags_present_but_unknown_are_not_treated_as_one_direction():
    data = _pcapng_with_observation_metadata(
        direction_flags=0, include_spb=False, include_filter=False
    )
    builder = _builder("direction-unknown.pcapng", data)
    list(iter_capture(data, observation=builder))
    observation = builder.build(hashlib.sha256(data).hexdigest())

    assert observation["packet_statistics"]["direction_metadata_observations"] == 1
    assert observation["packet_statistics"]["direction_metadata_coverage"] == "partial"
    assert observation["metadata_availability"]["packet_direction"] == "observed"
    assert observation["metadata_availability"]["capture_filter"] == "not_recorded"
    assert observation["interfaces"][0]["capture_filter"]["present"] is None
    assert "CAPTURE_ONE_DIRECTION_OBSERVED" not in {
        item["code"] for item in observation["quality_findings"]
    }


def test_complete_one_direction_metadata_creates_caveated_capture_finding():
    data = _pcapng_with_observation_metadata(direction_flags=1, include_spb=False)
    builder = _builder("one-direction.pcapng", data)
    list(iter_capture(data, observation=builder))
    observation = builder.build(hashlib.sha256(data).hexdigest())

    assert observation["packet_statistics"]["direction_metadata_coverage"] == "complete"
    finding = next(
        item for item in observation["quality_findings"]
        if item["code"] == "CAPTURE_ONE_DIRECTION_OBSERVED"
    )
    assert finding["observed"]["observed_direction"] == "inbound"
    assert "does not prove" in finding["caveat"]


def test_timestamp_validity_propagates_through_decode_and_on_demand_fact():
    capture_packet = CapturePacket(
        index=7, timestamp=0.0, captured_len=0, original_len=0,
        link_type=1, data=b"", timestamp_available=False,
    )
    parsed = decode_packet(capture_packet)
    assert parsed.timestamp_available is False
    assert parsed.to_dict()["timestamp"] is None
    assert parsed.to_dict()["timestamp_available"] is False

    fact = PacketSessionFact.from_parsed(parsed)
    assert fact.timestamp_available is False
    assert not hasattr(fact, "__dict__")
    assert fact.section_index is None
    assert fact.interface_id is None
    fact_summary = _packet_summary_dict(fact)
    assert fact_summary["timestamp"] is None
    assert fact_summary["timestamp_available"] is False


def test_tcp_stream_uses_capture_frame_order_when_any_segment_has_no_timestamp():
    result = analyze_direction(
        "192.0.2.10:40000",
        [
            {"seq": 101, "index": 2, "timestamp": 0.0, "timestamp_available": False, "data": b"b"},
            {"seq": 100, "index": 1, "timestamp": 9.0, "timestamp_available": True, "data": b"a"},
        ],
        99,
    )
    assert result["chronology_source"] == "capture_frame_order_fallback"
    assert result["timestamp_completeness"] == "partial"
    assert result["segments"] == [
        {"packet_index": 1, "offset": 0, "length": 1, "flags": [], "timestamp": 9.0,
         "sha256": hashlib.sha256(b"a").hexdigest()},
        {"packet_index": 2, "offset": 1, "length": 1, "flags": [], "timestamp": None,
         "timestamp_available": False, "sha256": hashlib.sha256(b"b").hexdigest()},
    ]


def _tcp_fact_packet(
    index: int, timestamp: float, timestamp_available: bool,
    src: str, dst: str, src_port: int, dst_port: int,
    seq: int, ack: int, flags: list[str], *,
    section_index: int | None = None, interface_id: int | None = None,
) -> ParsedPacket:
    flags_raw = sum({"FIN": 0x01, "SYN": 0x02, "RST": 0x04, "PSH": 0x08, "ACK": 0x10}.get(x, 0) for x in flags)
    tcp = {
        "src_port": src_port, "dst_port": dst_port, "seq": seq, "ack": ack,
        "flags": flags, "flags_raw": flags_raw, "window_raw": 4096,
        "payload_length": 0, "payload_hex": "", "payload_sha256": hashlib.sha256(b"").hexdigest(),
        "options": [], "checksum_status": "not_checked", "header_length": 20,
    }
    ip = {
        "src": src, "dst": dst, "version": 4, "total_length": 40,
        "fragmented": False, "mf": False, "fragment_offset": 0, "protocol": 6,
    }
    return ParsedPacket(
        index=index, timestamp=timestamp, captured_len=54, original_len=54,
        link_type=1, protocol_stack=["Ethernet", "IPv4", "TCP"],
        tcp=tcp, ip=ip, transport=tcp, timestamp_available=timestamp_available,
        section_index=section_index, interface_id=interface_id,
    )


def test_packet_serialization_omits_only_default_timestamp_and_section_metadata():
    complete = _tcp_fact_packet(
        1, 10.0, True, "192.0.2.10", "192.0.2.20", 40000, 5060, 100, 0, ["SYN"],
        section_index=0,
    )
    summary = _packet_summary_dict(complete)
    assert summary["timestamp"] == 10.0
    assert "timestamp_available" not in summary
    assert "section_index" not in summary

    packet_dict = complete.to_dict()
    assert packet_dict["timestamp"] == 10.0
    assert "timestamp_available" not in packet_dict
    assert "section_index" not in packet_dict

    exceptional = _tcp_fact_packet(
        2, 0.0, False, "192.0.2.10", "192.0.2.20", 40000, 5060, 200, 0, ["SYN"],
        section_index=1,
    )
    exceptional_summary = _packet_summary_dict(exceptional)
    assert exceptional_summary["timestamp"] is None
    assert exceptional_summary["timestamp_available"] is False
    assert exceptional_summary["section_index"] == 1

    exceptional_dict = exceptional.to_dict()
    assert exceptional_dict["timestamp"] is None
    assert exceptional_dict["timestamp_available"] is False
    assert exceptional_dict["section_index"] == 1


def test_tcp_session_preserves_handshake_but_suppresses_rtt_and_duration_without_full_timestamps():
    packets = [
        _tcp_fact_packet(1, 10.0, True, "192.0.2.10", "192.0.2.20", 40000, 5060, 100, 0, ["SYN"]),
        _tcp_fact_packet(2, 0.0, False, "192.0.2.20", "192.0.2.10", 5060, 40000, 200, 101, ["SYN", "ACK"]),
        _tcp_fact_packet(3, 12.0, True, "192.0.2.10", "192.0.2.20", 40000, 5060, 101, 201, ["ACK"]),
    ]
    sessions = analyze_sessions(packets)
    assert len(sessions) == 1
    session = sessions[0]
    assert session["handshake"] == "complete"
    assert session["duration_seconds"] is None
    assert session["handshake_rtt_ms"] is None
    assert session["timestamp_completeness"] == "partial"
    assert session["chronology_source"] == "capture_frame_order_fallback"
    codes = {finding["code"] for finding in session["findings"]}
    assert "TCP_HANDSHAKE_TIMING_UNAVAILABLE" in codes
    assert "TCP_HANDSHAKE_RTT_OBSERVED" not in codes

    facts = [PacketSessionFact.from_parsed(packet) for packet in packets]
    fact_sessions = analyze_sessions(facts)
    assert fact_sessions[0]["duration_seconds"] is None
    assert fact_sessions[0]["handshake_rtt_ms"] is None


def test_rtp_interarrival_is_unavailable_when_any_flow_packet_lacks_capture_timestamp():
    items = [
        {"rtp": {"sequence_number": 100}, "timestamp": 1.0, "wall_timestamp": 1.0, "timestamp_available": True},
        {"rtp": {"sequence_number": 101}, "timestamp": 2.0, "wall_timestamp": None, "timestamp_available": False},
        {"rtp": {"sequence_number": 102}, "timestamp": 3.0, "wall_timestamp": 3.0, "timestamp_available": True},
    ]
    stats = _sequence_stats(items)
    assert stats["timestamp_completeness"] == "partial"
    assert stats["timing_metrics_status"] == "unavailable_timestamp_missing"
    assert stats["median_interarrival_ms"] is None
    assert stats["first_timestamp"] is None
    assert stats["last_timestamp"] is None


def test_service_report_and_on_demand_summary_keep_spb_timestamp_unavailable():
    data = _pcapng_with_observation_metadata()
    inline = analyze_capture(
        data, filename="mixed-timestamps.pcapng", packet_detail_mode="inline"
    )
    assert inline["timing_evidence"]["timestamp_completeness"] == "partial"
    assert inline["timing_evidence"]["chronology_source"] == "capture_frame_order_fallback"
    assert inline["timing_evidence"]["timing_metrics_status"] == "unavailable_or_partial"
    assert inline["timing_evidence"]["missing_timestamp_count"] == 1
    missing_frame = inline["timing_evidence"]["missing_timestamp_frames"][0]
    missing_inline = next(packet for packet in inline["packets"] if packet["index"] == missing_frame)
    assert missing_inline["timestamp"] is None
    assert missing_inline["timestamp_available"] is False

    on_demand = analyze_capture(
        data, filename="mixed-timestamps.pcapng", packet_detail_mode="on_demand"
    )
    missing_summary = next(
        packet for packet in on_demand["packets"] if packet["index"] == missing_frame
    )
    assert missing_summary["timestamp"] is None
    assert missing_summary["timestamp_available"] is False


def test_selected_frame_detail_can_preserve_missing_timestamp_semantics():
    from netparse.service import analyze_packet_frame

    detail = analyze_packet_frame(
        b"", packet_index=3, timestamp=None, original_len=0, link_type=1,
        timestamp_available=False,
    )
    assert detail["timestamp"] is None
    assert detail["timestamp_available"] is False


def test_communication_timeline_uses_wall_timestamps_only_when_valid():
    report = {
        "sip": {
            "messages": [
                {"frame": 1, "timestamp": 1.0, "wall_timestamp": 1700000000.5, "timestamp_available": True},
                {"frame": 2, "timestamp": 2.0, "wall_timestamp": None, "timestamp_available": False},
            ],
        },
        "calls": {"groups": [{"started_at": 1.0, "last_observed_at": 2.0}]},
        "sdp": {"revisions": [{"frame": 2, "timestamp": 2.0, "timestamp_available": False}]},
    }
    _suppress_untrusted_wallclock_outputs(report)
    assert report["sip"]["messages"][0]["timestamp"] == 1700000000.5
    assert report["sip"]["messages"][1]["timestamp"] is None
    assert "wall_timestamp" not in report["sip"]["messages"][0]
    assert report["sdp"]["revisions"][0]["timestamp"] is None
    assert report["calls"]["groups"][0]["started_at"] is None
    assert report["calls"]["groups"][0]["last_observed_at"] is None



def test_communication_protocol_builder_is_partitioned_by_section_and_interface(monkeypatch):
    from types import SimpleNamespace
    import netparse.service as service

    seen = []

    def fake_builder(packets, *, sessions, tcp_mode):
        packet_indexes = [packet.index for packet in packets]
        seen.append(packet_indexes)
        return {"packet_indexes": packet_indexes}

    monkeypatch.setattr(service, "build_communication_report", fake_builder)
    packets = [
        SimpleNamespace(index=1, section_index=0, interface_id=0, timestamp=1.0, timestamp_available=True),
        SimpleNamespace(index=2, section_index=1, interface_id=0, timestamp=1.0, timestamp_available=True),
    ]
    result = _build_scoped_communication_analysis(
        packets, [], capture_id="capture-x", tcp_mode="diagnostics_only",
    )
    assert result["status"] == "scope_partitioned"
    assert result["observation_count"] == 2
    assert seen == [[1], [2]]
    assert result["cross_scope_correlation"]["status"] == "not_performed"


def test_tcp_same_four_tuple_isolated_by_pcapng_section_and_keeps_generation_suffix():
    packets = []
    for (section, interface), base in (((0, 0), 100), ((1, 0), 500), ((1, 1), 900)):
        packets.extend([
            _tcp_fact_packet(
                base // 100, 1.0, True, "192.0.2.10", "192.0.2.20",
                40000, 5060, base, 0, ["SYN"],
                section_index=section, interface_id=interface,
            ),
            _tcp_fact_packet(
                base // 100 + 1, 1.01, True, "192.0.2.20", "192.0.2.10",
                5060, 40000, base + 100, base + 1, ["SYN", "ACK"],
                section_index=section, interface_id=interface,
            ),
            _tcp_fact_packet(
                base // 100 + 2, 1.02, True, "192.0.2.10", "192.0.2.20",
                40000, 5060, base + 1, base + 101, ["ACK"],
                section_index=section, interface_id=interface,
            ),
        ])
    sessions = analyze_sessions(packets, capture_id="multi-section-capture")
    assert len(sessions) == 3
    assert {
        (item["observation_scope"]["section_index"], item["observation_scope"]["interface_id"])
        for item in sessions
    } == {(0, 0), (1, 0), (1, 1)}
    assert len({item["flow_key"] for item in sessions}) == 3
    assert len({item["id"] for item in sessions}) == 3
    assert all(item["id"].endswith("#1") for item in sessions)


def _ip_fragment_packet(index, section, offset, more, timestamp_available=True, interface_id=0):
    fragment = {
        "fragmented": True, "family": 4, "identification": 77,
        "protocol": 17, "offset_bytes": offset, "more_fragments": more,
        "declared_payload_length": 8, "captured_payload_length": 8,
        "payload_sha256": hashlib.sha256(bytes([index])).hexdigest(),
        "truncated": False,
    }
    return ParsedPacket(
        index=index, timestamp=float(index), timestamp_available=timestamp_available,
        captured_len=42, original_len=42, link_type=1,
        protocol_stack=["Ethernet", "IPv4"], section_index=section, interface_id=interface_id,
        ip={"src": "192.0.2.1", "dst": "192.0.2.2", "version": 4, "fragment": fragment},
    )


def test_ip_fragment_facts_do_not_correlate_across_pcapng_sections():
    packets = [
        _ip_fragment_packet(1, 0, 0, True),
        _ip_fragment_packet(2, 0, 8, False),
        _ip_fragment_packet(3, 1, 0, True),
        _ip_fragment_packet(4, 1, 8, False),
        _ip_fragment_packet(5, 1, 0, True, interface_id=1),
        _ip_fragment_packet(6, 1, 8, False, interface_id=1),
    ]
    result = analyze_ip_fragments(packets)
    assert result["summary"]["fragment_groups"] == 3
    assert {
        (group["section_index"], group["interface_id"]) for group in result["groups"]
    } == {(0, 0), (1, 0), (1, 1)}
    assert all(group["fragment_count"] == 2 for group in result["groups"])


def test_ip_fragment_facts_do_not_use_time_window_when_timestamp_missing():
    packets = [
        _ip_fragment_packet(1, 0, 0, True, timestamp_available=False),
        _ip_fragment_packet(2, 0, 8, False, timestamp_available=True),
    ]
    result = analyze_ip_fragments(packets)
    assert result["summary"]["fragment_groups"] == 2
    assert all(group["timing_metrics_status"] == "unavailable_timestamp_missing"
               for group in result["groups"])
    assert all(group["fragment_count"] == 1 for group in result["groups"])

def test_capture_quality_preserves_vlan_and_direction_evidence_per_interface_scope():
    data = b""
    builder = CaptureObservationBuilder(
        filename="scoped-vlan.pcapng",
        file_size_bytes=0,
        capture_point="authorized-TAP",
        capture_role="tap",
    )

    def packet(index, interface_id, frame, direction, flags, *, original_len=None):
        capture_packet = CapturePacket(
            index=index,
            timestamp=float(index),
            captured_len=len(frame),
            original_len=len(frame) if original_len is None else original_len,
            link_type=1,
            data=frame,
            interface_id=interface_id,
            section_index=0,
            packet_direction=direction,
            packet_flags={"direction": flags},
        )
        builder.observe_packet(capture_packet)
        builder.observe_decoded_packet(decode_packet(capture_packet))

    def ethernet_frame(vlan_id=None):
        macs = bytes.fromhex("00112233445566778899aabb")
        if vlan_id is None:
            return macs + struct.pack("!H", 0x88B5) + b"untagged"
        tci = vlan_id & 0x0FFF
        return (
            macs
            + struct.pack("!H", 0x8100)
            + struct.pack("!HH", tci, 0x88B5)
            + b"tagged"
        )

    packet(1, 0, ethernet_frame(100), "inbound", 1)
    packet(2, 0, ethernet_frame(), "outbound", 2)
    packet(3, 1, ethernet_frame(200), "inbound", 1, original_len=1)

    observation = builder.build("a" * 64)
    interfaces = {
        row["interface_id"]: row
        for row in observation["interfaces"]
    }

    assert interfaces[0]["scope_key"].endswith("section:0:interface:0")
    assert interfaces[1]["scope_key"].endswith("section:0:interface:1")
    assert interfaces[0]["vlan_visibility_status"] == "observed"
    assert interfaces[0]["vlan_tagged_packet_count"] == 1
    assert interfaces[0]["vlan_ids"] == [100]
    assert interfaces[1]["vlan_visibility_status"] == "observed"
    assert interfaces[1]["vlan_tagged_packet_count"] == 1
    assert interfaces[1]["vlan_ids"] == [200]

    assert interfaces[0]["direction_counts"] == {
        "inbound": 1, "outbound": 1, "unknown": 0,
    }
    assert interfaces[1]["direction_counts"] == {
        "inbound": 1, "outbound": 0, "unknown": 0,
    }
    assert interfaces[1]["direction_frame_samples"]["inbound"][0]["frame"] == 3

    one_direction = [
        finding for finding in observation["quality_findings"]
        if finding["code"] == "CAPTURE_ONE_DIRECTION_OBSERVED"
    ]
    assert len(one_direction) == 1
    assert one_direction[0]["observed"]["section_index"] == 0
    assert one_direction[0]["observed"]["interface_id"] == 1
    assert one_direction[0]["observed"]["frame_samples"][0]["frame"] == 3

    length_finding = next(
        finding for finding in observation["quality_findings"]
        if finding["code"] == "CAPTURE_LENGTH_METADATA_INCONSISTENT"
    )
    assert length_finding["observed"]["frame_samples"][0]["frame"] == 3

def test_capture_quality_does_not_infer_vlan_visibility_for_non_ethernet_linktype():
    builder = CaptureObservationBuilder(
        filename="linux-cooked.pcap",
        file_size_bytes=16,
        capture_point="host-NIC",
        capture_role="host",
    )
    packet = CapturePacket(
        index=1,
        timestamp=1.0,
        captured_len=16,
        original_len=16,
        link_type=113,
        data=bytes(16),
        interface_id=None,
        section_index=0,
    )
    builder.observe_packet(packet)
    builder.observe_decoded_packet(ParsedPacket(
        index=1,
        timestamp=1.0,
        captured_len=16,
        original_len=16,
        link_type=113,
        protocol_stack=["Linux cooked capture v1"],
        section_index=0,
        interface_id=None,
    ))
    observation = builder.build("b" * 64)
    interface = observation["interfaces"][0]

    assert interface["vlan_visibility_status"] == "not_visible_for_linktype"
    assert interface["vlan_observation_packet_count"] == 0
    assert interface["vlan_tagged_packet_count"] == 0
    assert observation["metadata_availability"]["vlan_tags"] == "not_visible_for_linktype"

