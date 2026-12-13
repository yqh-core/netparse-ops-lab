from __future__ import annotations

import ipaddress
import struct

from netparse.service import analyze_capture
from netparse.transport_findings import (
    MAX_TRANSPORT_EVIDENCE_FRAMES,
    project_tcp_session_findings,
    project_udp_datagram_findings,
    transport_capture_completeness,
)


def _tcp_frame(
    src_ip: str, dst_ip: str, src_port: int, dst_port: int,
    seq: int, ack: int, flags: int,
) -> bytes:
    src = ipaddress.ip_address(src_ip).packed
    dst = ipaddress.ip_address(dst_ip).packed
    offset_flags = (5 << 12) | flags
    tcp = struct.pack("!HHIIHHHH", src_port, dst_port, seq, ack, offset_flags, 65535, 0, 0)
    total_length = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_length, 7, 0x4000, 64, 6, 0, src, dst) + tcp
    # Linux cooked capture v2.
    sll2 = struct.pack("!HHIHBB8s", 0x0800, 0, 4, 1, 0, 6, bytes.fromhex("0011223344550000"))
    return sll2 + ip


def _pcap(frames: list[bytes], link_type: int = 276) -> bytes:
    output = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link_type))
    for index, frame in enumerate(frames):
        output.extend(struct.pack("<IIII", 1, index * 20000, len(frame), len(frame)))
        output.extend(frame)
    return bytes(output)


def test_transport_capture_completeness_never_promotes_unknown_to_full():
    assert transport_capture_completeness(None) == "UNKNOWN"
    assert transport_capture_completeness({
        "status": "not_proven_complete",
        "degradation_signals": [],
        "direction_metadata_coverage": "unknown",
    }) == "UNKNOWN"
    assert transport_capture_completeness({
        "status": "degraded_observed",
        "degradation_signals": ["truncated_packet_records"],
    }) == "PARTIAL"


def test_transport_capture_completeness_distinguishes_one_sided_direction():
    assert transport_capture_completeness({
        "status": "not_proven_complete",
        "degradation_signals": [],
        "direction_metadata_coverage": "complete",
        "direction_counts": {"inbound": 12, "outbound": 0},
    }) == "ONE_SIDE"


def test_tcp_finding_projection_is_compact_bounded_and_preserves_legacy_reference():
    frames = list(range(1, 30))
    legacy_findings = [
        {
            "code": "TCP_DUPACK_CANDIDATE",
            "category": "loss",
            "severity": "info",
            "confidence": "medium",
            "title": "Duplicate ACK candidate",
            "detail": "Repeated acknowledgement numbers were observed.",
            "recommendation": "Check SACK and reverse direction.",
            "packet_indices": frames,
        },
        {
            "code": "TCP_RST_SEEN",
            "category": "reset",
            "severity": "warning",
            "confidence": "high",
            "title": "Connection reset observed",
            "detail": "An RST flag was seen.",
            "recommendation": "Identify its sender.",
            "packet_indices": [30],
        },
    ]
    session = {
        "id": "10.0.0.1:5000-10.0.0.2:5060#1",
        "connection_fingerprint": "synthetic-flow-fingerprint",
        "connection_generation": 1,
        "observation_scope": {
            "capture_id": "a" * 64,
            "section_index": 2,
            "interface_id": 4,
        },
        "findings": legacy_findings,
    }

    projection = project_tcp_session_findings(session, "ONE_SIDE")
    assert len(projection) == 2

    duplicate_ack = projection[0]
    assert duplicate_ack["schema_version"] == "transport-finding.v1"
    assert duplicate_ack["protocol"] == "TCP"
    assert duplicate_ack["rule_id"] == "TCP_DUPACK_CANDIDATE"
    assert duplicate_ack["technical_alert"] == "info"
    assert duplicate_ack["business_severity"] == "UNKNOWN"
    assert duplicate_ack["confidence"] == "MEDIUM"
    assert duplicate_ack["capture_completeness"] == "ONE_SIDE"
    assert duplicate_ack["evidence_kind"] == "DERIVED"
    assert duplicate_ack["relation_status"] == "candidate"
    assert duplicate_ack["legacy_finding_index"] == 0
    assert duplicate_ack["evidence_total_count"] == len(frames)
    assert duplicate_ack["evidence_truncated"] is True
    assert len(duplicate_ack["evidence_refs"]) == MAX_TRANSPORT_EVIDENCE_FRAMES
    assert duplicate_ack["evidence_refs"][0] == {"type": "frame", "frame": 1}

    reset = projection[1]
    assert reset["evidence_kind"] == "OBSERVED"
    assert reset["relation_status"] == "not_applicable"
    assert reset["business_severity"] == "UNKNOWN"

    # The compatibility source remains byte-for-byte equivalent at the object
    # level; the projection only refers back to it by index.
    assert session["findings"] == legacy_findings
    rendered = repr(projection)
    assert "10.0.0.1" not in rendered
    assert "10.0.0.2" not in rendered
    assert "synthetic-flow-fingerprint" not in rendered
    assert "Repeated acknowledgement numbers" not in rendered


def test_tcp_finding_ids_are_stable_for_same_capture_flow_and_rule():
    session = {
        "connection_fingerprint": "opaque-flow",
        "connection_generation": 3,
        "observation_scope": {
            "capture_id": "capture-hash",
            "section_index": 0,
            "interface_id": 1,
        },
        "findings": [{
            "code": "TCP_SEQUENCE_GAP_CANDIDATE",
            "category": "loss",
            "severity": "warning",
            "confidence": "high",
            "packet_indices": [8, 9],
        }],
    }
    first = project_tcp_session_findings(session, "UNKNOWN")
    second = project_tcp_session_findings(session, "UNKNOWN")
    assert first[0]["finding_id"] == second[0]["finding_id"]
    assert len(first[0]["finding_id"]) == 24


def test_analyze_capture_adds_tcp_transport_findings_without_removing_legacy_findings():
    frames = [
        _tcp_frame("10.0.0.1", "10.0.0.2", 5000, 5060, 100, 0, 0x02),   # SYN
        _tcp_frame("10.0.0.2", "10.0.0.1", 5060, 5000, 900, 101, 0x12), # SYN/ACK
        _tcp_frame("10.0.0.1", "10.0.0.2", 5000, 5060, 101, 901, 0x10),  # ACK
        _tcp_frame("10.0.0.2", "10.0.0.1", 5060, 5000, 901, 101, 0x14), # RST/ACK
    ]
    report = analyze_capture(_pcap(frames), filename="tcp-finding-projection.pcap")
    assert report["sessions"]

    session = report["sessions"][0]
    assert session["capture_completeness"] in {"PARTIAL", "ONE_SIDE", "UNKNOWN"}
    assert session["transport_findings"]
    assert any(item["code"] == "TCP_RST_SEEN" for item in session["findings"])

    normalized_rst = next(
        item for item in session["transport_findings"]
        if item["rule_id"] == "TCP_RST_SEEN"
    )
    legacy_rst = session["findings"][normalized_rst["legacy_finding_index"]]
    assert legacy_rst["code"] == "TCP_RST_SEEN"
    assert normalized_rst["evidence_kind"] == "OBSERVED"
    assert normalized_rst["technical_alert"] == legacy_rst["severity"]
    assert normalized_rst["capture_completeness"] == session["capture_completeness"]
    assert normalized_rst["business_severity"] == "UNKNOWN"
    assert normalized_rst["scope"]["capture_id"] == session["observation_scope"]["capture_id"]
    assert normalized_rst["scope"]["section_index"] == session["observation_scope"]["section_index"]
    assert normalized_rst["scope"]["interface_id"] == session["observation_scope"]["interface_id"]


def _ethernet_udp_frame(
    raw_udp: bytes,
    *,
    fragment_field: int = 0x4000,
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
) -> bytes:
    src = ipaddress.ip_address(src_ip).packed
    dst = ipaddress.ip_address(dst_ip).packed
    total_length = 20 + len(raw_udp)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, 7, fragment_field, 64, 17, 0, src, dst,
    ) + raw_udp
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    return ethernet + ip


def _udp_header(
    src_port: int,
    dst_port: int,
    declared_length: int,
    payload: bytes = b"",
    checksum: int = 0,
) -> bytes:
    return struct.pack(
        "!HHHH", src_port, dst_port, declared_length, checksum,
    ) + payload


def test_udp_datagram_findings_project_only_observed_decoder_diagnostics():
    frames = [
        # Header has fewer than the required eight bytes.
        _ethernet_udp_frame(b"\x13\x88\x13\x89\x00\x10\x00"),
        # The UDP Length field is below the protocol minimum.
        _ethernet_udp_frame(_udp_header(5060, 5060, 7, checksum=0xA55A)),
        # Declared datagram length exceeds captured transport payload.
        _ethernet_udp_frame(_udp_header(5060, 5060, 13, b"ab")),
        # First IP fragment contains the UDP header but not the full datagram.
        _ethernet_udp_frame(
            _udp_header(40000, 50000, 24, b"12345678"),
            fragment_field=0x2000,
        ),
        # A valid ordinary UDP datagram has no transport Finding.
        _ethernet_udp_frame(_udp_header(53000, 53001, 11, b"abc")),
    ]

    report = analyze_capture(_pcap(frames, link_type=1), filename="udp-findings.pcap")
    packets = {packet["index"]: packet for packet in report["packets"]}

    expected = {
        1: "UDP_HEADER_TRUNCATED",
        2: "UDP_LENGTH_LT8",
        3: "UDP_TRUNCATED",
        4: "IP_FRAGMENT_UPPER_LAYER_NOT_DECODED",
    }
    for frame, rule_id in expected.items():
        packet = packets[frame]
        findings = packet["transport_findings"]
        assert len(findings) == 1
        finding = findings[0]
        assert finding["schema_version"] == "transport-finding.v1"
        assert finding["protocol"] == "UDP"
        assert finding["rule_id"] == rule_id
        assert finding["evidence_kind"] == "OBSERVED"
        assert finding["business_severity"] == "UNKNOWN"
        assert finding["capture_completeness"] != "FULL"
        assert finding["evidence_refs"] == [{"type": "frame", "frame": frame}]
        legacy_index = finding["legacy_diagnostic_index"]
        assert 0 <= legacy_index < len(packet["diagnostics"])
        assert packet["diagnostics"][legacy_index]["code"] == rule_id
        assert finding["scope"]["capture_id"] == report["capture_sha256"] + ":0"
        assert finding["scope"]["section_index"] == 0
        assert finding["scope"]["interface_id"] is None  # classic PCAP has no interface ID metadata
        assert finding["facts"]["checksum_validation"] in {"NOT_VERIFIED", "UNKNOWN"}
        direction = finding["facts"]["capture_direction"]
        assert direction["metadata_coverage"] == "not_encoded_or_unavailable"
        assert direction["counts"] == {"inbound": 0, "outbound": 0, "unknown": 5}
        assert "10.0.0.1" not in repr(finding)
        assert "10.0.0.2" not in repr(finding)

    length_finding = packets[2]["transport_findings"][0]
    assert length_finding["facts"]["udp_checksum_raw"] == 0xA55A
    assert length_finding["facts"]["checksum_validation"] == "NOT_VERIFIED"

    fragment_finding = packets[4]["transport_findings"][0]
    assert fragment_finding["facts"]["ip_fragmented"] is True
    assert fragment_finding["facts"]["payload_complete"] is False

    # Do not manufacture a Finding for a valid datagram or invent UDP
    # connection, acknowledgement, retransmission, or transaction semantics.
    assert "transport_findings" not in packets[5]
    assert all(
        finding["rule_id"] not in {
            "UDP_ACK", "UDP_RETRANSMISSION", "UDP_CONNECTION",
            "UDP_REQUEST_RESPONSE_TIMEOUT",
        }
        for packet in packets.values()
        for finding in packet.get("transport_findings", [])
    )


def test_udp_findings_are_available_in_on_demand_packet_summary_and_sink():
    frame = _ethernet_udp_frame(_udp_header(5060, 5060, 12, b"xy"))
    capture = _pcap([frame], link_type=1)

    report = analyze_capture(
        capture,
        filename="udp-on-demand.pcap",
        packet_detail_mode="on_demand",
    )
    finding = report["packets"][0]["transport_findings"][0]
    assert finding["rule_id"] == "UDP_TRUNCATED"

    streamed_summaries = []
    sink_report = analyze_capture(
        capture,
        filename="udp-summary-sink.pcap",
        packet_detail_mode="on_demand",
        packet_summary_sink=streamed_summaries.append,
    )
    assert sink_report["packets"] == []
    assert streamed_summaries[0]["transport_findings"][0]["rule_id"] == "UDP_TRUNCATED"


def test_udp_finding_projection_is_deterministic_and_rejects_non_udp_packets():
    frame = _ethernet_udp_frame(_udp_header(5060, 5060, 7))
    report = analyze_capture(_pcap([frame], link_type=1), filename="udp-stable.pcap")
    packet = report["packets"][0]

    first = project_udp_datagram_findings(
        type("Packet", (), {
            "index": packet["index"],
            "section_index": packet.get("section_index", 0),
            "interface_id": packet["interface_id"],
            "protocol_stack": packet["protocol_stack"],
            "ip": packet["ip"],
            "transport": packet["transport"],
            "diagnostics": packet["diagnostics"],
        })(),
        report["capture_sha256"] + ":0",
    )
    second = project_udp_datagram_findings(
        type("Packet", (), {
            "index": packet["index"],
            "section_index": packet.get("section_index", 0),
            "interface_id": packet["interface_id"],
            "protocol_stack": packet["protocol_stack"],
            "ip": packet["ip"],
            "transport": packet["transport"],
            "diagnostics": packet["diagnostics"],
        })(),
        report["capture_sha256"] + ":0",
    )
    assert first[0]["finding_id"] == second[0]["finding_id"]

    non_udp = type("Packet", (), {
        "index": 1, "section_index": 0, "interface_id": 0,
        "protocol_stack": ["Ethernet II", "IPv4", "TCP"],
        "ip": {"protocol": 6}, "transport": {}, "diagnostics": [],
    })()
    assert project_udp_datagram_findings(non_udp, "capture") == []

def _pcapng_block(block_type: int, body: bytes) -> bytes:
    length = 12 + len(body)
    return struct.pack("<II", block_type, length) + body + struct.pack("<I", length)


def _pcapng_with_udp_scopes(
    sections: list[list[tuple[int, bytes, int | None]]],
) -> bytes:
    output = bytearray()
    packet_index = 0
    for section_packets in sections:
        section_header = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        output.extend(_pcapng_block(0x0A0D0D0A, section_header))
        interface_count = max((item[0] for item in section_packets), default=0) + 1
        for _ in range(interface_count):
            output.extend(_pcapng_block(1, struct.pack("<HHI", 1, 0, 262144)))
        for interface_id, frame, direction_flags in section_packets:
            packet_index += 1
            padded_frame = frame + (b"\x00" * ((-len(frame)) % 4))
            options = b""
            if direction_flags is not None:
                options = (
                    struct.pack("<HHI", 2, 4, direction_flags)
                    + struct.pack("<HH", 0, 0)
                )
            epb = (
                struct.pack(
                    "<IIIII", interface_id, 0,
                    packet_index * 1_000_000, len(frame), len(frame),
                )
                + padded_frame
                + options
            )
            output.extend(_pcapng_block(6, epb))
    return bytes(output)


def test_udp_finding_uses_one_side_metadata_and_keeps_section_interface_scopes():
    truncated = _ethernet_udp_frame(_udp_header(5060, 5060, 13, b"ab"))
    one_side_report = analyze_capture(
        _pcapng_with_udp_scopes([[(0, truncated, 1)]]),
        filename="udp-one-side.pcapng",
    )
    one_side_finding = one_side_report["packets"][0]["transport_findings"][0]
    assert one_side_finding["capture_completeness"] == "ONE_SIDE"
    assert one_side_finding["scope"]["section_index"] == 0
    assert one_side_finding["scope"]["interface_id"] == 0
    assert one_side_finding["facts"]["capture_direction"] == {
        "metadata_coverage": "complete",
        "counts": {"inbound": 1, "outbound": 0, "unknown": 0},
    }

    multi_scope_report = analyze_capture(
        _pcapng_with_udp_scopes([
            [(0, truncated, None), (1, truncated, None)],
            [(0, truncated, None)],
        ]),
        filename="udp-multi-scope.pcapng",
    )
    findings = [
        packet["transport_findings"][0]
        for packet in multi_scope_report["packets"]
    ]
    scopes = [
        (finding["scope"]["section_index"], finding["scope"]["interface_id"])
        for finding in findings
    ]
    assert scopes == [(0, 0), (0, 1), (1, 0)]
    assert len({finding["scope"]["capture_id"] for finding in findings}) == 1
    assert all(finding["capture_completeness"] == "UNKNOWN" for finding in findings)
    assert all(
        finding["facts"]["capture_direction"] == {
            "metadata_coverage": "not_encoded_or_unavailable",
            "counts": {"inbound": 0, "outbound": 0, "unknown": 1},
        }
        for finding in findings
    )
    assert [
        finding["evidence_refs"][0]["frame"] for finding in findings
    ] == [1, 2, 3]

