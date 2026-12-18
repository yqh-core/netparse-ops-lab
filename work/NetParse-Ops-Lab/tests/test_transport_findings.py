from __future__ import annotations

import ipaddress
import struct
from types import SimpleNamespace

from netparse.service import analyze_capture
from netparse.transport_findings import (
    MAX_TRANSPORT_EVIDENCE_FRAMES,
    MAX_RTP_STOP_FINDINGS,
    MAX_TRANSPORT_FINDINGS_PER_CAPTURE,
    MAX_TRANSPORT_EVIDENCE_REFS_PER_CAPTURE,
    apply_transport_finding_budget,
    aggregate_transport_finding_budgets,
    project_tcp_session_findings,
    project_udp_datagram_findings,
    project_sctp_packet_findings,
    project_sctp_reassembly_findings,
    project_rtp_stop_findings,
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
    assert normalized_rst["layer"] == "L2"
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
        assert finding["layer"] == "L2"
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

def _sctp_frame(
    src_ip: str, dst_ip: str, chunks: list[bytes], *,
    src_port: int = 3868, dst_port: int = 3868,
    verification_tag: int = 0x11223344,
) -> bytes:
    sctp = (
        src_port.to_bytes(2, "big")
        + dst_port.to_bytes(2, "big")
        + verification_tag.to_bytes(4, "big")
        + bytes(4)
        + b"".join(chunks)
    )
    src = ipaddress.ip_address(src_ip).packed
    dst = ipaddress.ip_address(dst_ip).packed
    total_length = 20 + len(sctp)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, 9, 0x4000, 64, 132, 0, src, dst,
    ) + sctp
    sll2 = struct.pack(
        "!HHIHBB8s", 0x0800, 0, 4, 1, 0, 6,
        bytes.fromhex("0011223344550000"),
    )
    return sll2 + ip


def _sctp_data_chunk(
    payload: bytes = b"synthetic-data", *, tsn: int = 100,
    stream_id: int = 1, stream_sequence: int = 1,
    ppid: int = 46, flags: int = 0x03,
) -> bytes:
    length = 16 + len(payload)
    chunk = (
        bytes([0, flags]) + length.to_bytes(2, "big")
        + tsn.to_bytes(4, "big") + stream_id.to_bytes(2, "big")
        + stream_sequence.to_bytes(2, "big") + ppid.to_bytes(4, "big")
        + payload
    )
    return chunk + bytes((-len(chunk)) % 4)


def _sctp_idata_chunk(
    payload: bytes = b"synthetic", *, tsn: int = 101,
    stream_id: int = 1, message_id: int = 7,
    ppid_or_fsn: int = 46, flags: int = 0x03,
) -> bytes:
    length = 20 + len(payload)
    chunk = (
        bytes([64, flags]) + length.to_bytes(2, "big")
        + tsn.to_bytes(4, "big") + stream_id.to_bytes(2, "big")
        + bytes(2) + message_id.to_bytes(4, "big")
        + ppid_or_fsn.to_bytes(4, "big") + payload
    )
    return chunk + bytes((-len(chunk)) % 4)


def _sctp_sack_chunk(
    gap_blocks: list[tuple[int, int]], *, cumulative_tsn_ack: int = 99,
) -> bytes:
    length = 16 + len(gap_blocks) * 4
    chunk = (
        bytes([3, 0]) + length.to_bytes(2, "big")
        + cumulative_tsn_ack.to_bytes(4, "big")
        + (65535).to_bytes(4, "big")
        + len(gap_blocks).to_bytes(2, "big") + bytes(2)
        + b"".join(start.to_bytes(2, "big") + end.to_bytes(2, "big")
                   for start, end in gap_blocks)
    )
    return chunk + bytes((-len(chunk)) % 4)


def _sctp_control_chunk(chunk_type: int) -> bytes:
    return bytes([chunk_type, 0, 0, 4])


def _ethernet_sctp_frame(src_ip: str, dst_ip: str, chunks: list[bytes]) -> bytes:
    sll2_frame = _sctp_frame(src_ip, dst_ip, chunks)
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    return ethernet + sll2_frame[20:]


def test_sctp_packet_findings_are_observed_scoped_and_payload_free():
    data = _sctp_data_chunk(b"private synthetic payload", flags=0x02)
    idata = _sctp_idata_chunk(b"private I-DATA payload")
    frame = _sctp_frame(
        "192.0.2.10", "192.0.2.20", [data, idata],
    )
    report = analyze_capture(_pcap([frame]), filename="sctp-findings.pcap")

    packet = report["packets"][0]
    findings = packet["transport_findings"]
    by_rule = {item["rule_id"]: item for item in findings}
    assert "SCTP_DATA_FRAGMENT_OBSERVED" in by_rule
    assert "SCTP_IDATA_UNSUPPORTED" in by_rule
    fragment = by_rule["SCTP_DATA_FRAGMENT_OBSERVED"]
    assert fragment["schema_version"] == "transport-finding.v1"
    assert fragment["layer"] == "L2"
    assert fragment["protocol"] == "SCTP"
    assert fragment["evidence_kind"] == "OBSERVED"
    assert fragment["evidence_refs"] == [{"type": "frame", "frame": 1}]
    assert fragment["capture_completeness"] == "UNKNOWN"
    assert fragment["scope"]["section_index"] == 0
    # Classic PCAP has no per-interface ID metadata; preserve that as unknown.
    assert fragment["scope"]["interface_id"] is None
    assert fragment["facts"]["tsn"] == 100
    assert fragment["facts"]["checksum_validation"] == "NOT_VERIFIED"
    assert by_rule["SCTP_IDATA_UNSUPPORTED"]["facts"]["support_status"] == "UNSUPPORTED_INTERLEAVING"
    assert "private synthetic payload" not in repr(report)
    assert "private I-DATA payload" not in repr(report)
    for chunk in packet["application"]["sctp"]["chunks"]:
        assert "user_data" not in chunk
        assert "payload_bytes" not in chunk


def test_sctp_control_findings_cover_sack_gap_and_abort_without_loss_claim():
    frame = _sctp_frame(
        "192.0.2.10", "192.0.2.20",
        [_sctp_sack_chunk([(2, 4), (8, 8)]), _sctp_control_chunk(6)],
    )
    report = analyze_capture(_pcap([frame]), filename="sctp-control.pcap")
    findings = {item["rule_id"]: item for item in report["packets"][0]["transport_findings"]}
    assert findings["SCTP_SACK_GAP_BLOCKS_OBSERVED"]["facts"]["gap_block_count"] == 2
    assert findings["SCTP_SACK_GAP_BLOCKS_OBSERVED"]["relation_status"] == "candidate"
    assert findings["SCTP_ABORT_OBSERVED"]["technical_alert"] == "warning"
    assert all("packet_loss" not in item for item in findings.values())


def test_sctp_reassembly_findings_are_derived_and_scoped_to_their_frames():
    # An E(ending) DATA chunk without a captured B(beginning) chunk is an
    # observed orphan fragment; the association analyzer reports it as a
    # derived reassembly outcome without fabricating a complete user message.
    frame = _sctp_frame(
        "192.0.2.10", "192.0.2.20",
        [_sctp_data_chunk(b"tail", tsn=102, flags=0x01)],
    )
    report = analyze_capture(_pcap([frame]), filename="sctp-orphan.pcap")
    sctp = report["communication_analysis"]["sctp"]
    findings = {
        item["rule_id"]: item
        for item in sctp["transport_findings"]
    }
    orphan = findings["SCTP_DATA_ORPHAN_FRAGMENT"]
    assert orphan["layer"] == "L2"
    assert orphan["facts"]["association_id"] == sctp["incomplete_messages"][0]["association_id"]
    assert orphan["facts"]["association_id"].startswith("sctp-association-")
    assert orphan["evidence_kind"] == "DERIVED"
    assert orphan["relation_status"] == "candidate"
    assert orphan["evidence_refs"] == [{"type": "frame", "frame": 1}]
    assert orphan["scope"]["section_index"] == 0
    # Classic PCAP has no per-interface ID metadata; preserve that as unknown.
    assert orphan["scope"]["interface_id"] is None
    assert orphan["capture_completeness"] == "UNKNOWN"
    assert sctp["complete_user_message_count"] == 0


def test_sctp_reassembly_findings_keep_distinct_association_identity():
    frames = [
        _sctp_frame(
            "192.0.2.10", "192.0.2.20",
            [_sctp_data_chunk(b"tail-a", tsn=102, flags=0x01)],
        ),
        _sctp_frame(
            "192.0.2.30", "192.0.2.40",
            [_sctp_data_chunk(b"tail-b", tsn=202, flags=0x01)],
        ),
    ]
    report = analyze_capture(_pcap(frames), filename="sctp-two-associations.pcap")
    sctp = report["communication_analysis"]["sctp"]
    incomplete = [
        item for item in sctp["incomplete_messages"]
        if item["status"] == "orphan_fragment"
    ]
    findings = [
        item for item in sctp["transport_findings"]
        if item["rule_id"] == "SCTP_DATA_ORPHAN_FRAGMENT"
    ]

    assert len(sctp["associations"]) == 2
    assert len(incomplete) == 2
    assert len(findings) == 2
    association_ids = {item["association_id"] for item in incomplete}
    finding_association_ids = {
        item["facts"]["association_id"] for item in findings
    }
    assert len(association_ids) == 2
    assert finding_association_ids == association_ids
    assert [item["evidence_refs"][0]["frame"] for item in findings] == [1, 2]

def test_sctp_findings_survive_on_demand_packet_summary_and_sink():
    frame = _sctp_frame(
        "192.0.2.10", "192.0.2.20",
        [_sctp_idata_chunk()],
    )
    report = analyze_capture(
        _pcap([frame]), filename="sctp-on-demand.pcap",
        packet_detail_mode="on_demand",
    )
    assert any(
        item["rule_id"] == "SCTP_IDATA_UNSUPPORTED"
        for item in report["packets"][0]["transport_findings"]
    )
    summaries = []
    sink_report = analyze_capture(
        _pcap([frame]), filename="sctp-on-demand-sink.pcap",
        packet_detail_mode="on_demand",
        packet_summary_sink=summaries.append,
    )
    assert sink_report["packets"] == []
    assert any(
        item["rule_id"] == "SCTP_IDATA_UNSUPPORTED"
        for item in summaries[0]["transport_findings"]
    )


def test_sctp_findings_keep_section_and_interface_scopes_separate():
    frame = _ethernet_sctp_frame(
        "192.0.2.10", "192.0.2.20",
        [_sctp_data_chunk(b"tail", tsn=102, flags=0x01)],
    )
    report = analyze_capture(
        _pcapng_with_udp_scopes([
            [(0, frame, None), (1, frame, None)],
            [(0, frame, None)],
        ]),
        filename="sctp-multiple-observation-scopes.pcapng",
    )
    packet_findings = [
        packet["transport_findings"][0]
        for packet in report["packets"]
    ]
    scopes = [
        (item["scope"]["section_index"], item["scope"]["interface_id"])
        for item in packet_findings
    ]
    assert scopes == [(0, 0), (0, 1), (1, 0)]
    communication = report["communication_analysis"]
    assert communication["status"] == "scope_partitioned"
    scoped_findings = [
        observation["analysis"]["sctp"]["transport_findings"]
        for observation in communication["observations"]
    ]
    assert all(items for items in scoped_findings)
    assert [
        items[0]["scope"]["section_index"] for items in scoped_findings
    ] == [0, 0, 1]


def test_sctp_reassembly_projection_bounds_and_stably_identifies_evidence():
    incomplete = [{
        "status": "conflicting_tsn",
        "frame_indices": list(range(1, 30)),
        "stream_id": 4,
        "stream_sequence": 9,
        "ppid": 46,
    }]
    sctp = {"incomplete_messages": incomplete}
    first = project_sctp_reassembly_findings(
        sctp, "capture-digest", 2, 3, "PARTIAL",
    )
    second = project_sctp_reassembly_findings(
        sctp, "capture-digest", 2, 3, "PARTIAL",
    )
    assert len(first) == 1
    assert first[0]["finding_id"] == second[0]["finding_id"]
    assert len(first[0]["evidence_refs"]) == MAX_TRANSPORT_EVIDENCE_FRAMES
    assert first[0]["evidence_total_count"] == 29
    assert first[0]["evidence_truncated"] is True
    assert first[0]["capture_completeness"] == "PARTIAL"
    assert first[0]["facts"] == {
        "status": "conflicting_tsn",
        "stream_id": 4,
        "stream_sequence": 9,
        "ppid": 46,
    }

def test_sctp_packet_projection_uses_unknown_scope_completeness_and_stable_ids():
    packet = SimpleNamespace(
        index=7,
        section_index=2,
        interface_id=3,
        protocol_stack=["IPv4", "SCTP"],
        ip={"protocol": 132},
        application={
            "protocol": "SCTP",
            "sctp": {
                "verification_tag": 0x12345678,
                "checksum": 0,
                "chunks": [{
                    "type": 64, "name": "I-DATA", "length": 20,
                    "status": "unsupported_interleaving", "tsn": 55,
                    "stream_id": 4, "message_id": 9, "ppid_or_fsn": 46,
                    "beginning": True, "ending": False,
                    "unordered": False, "data_length": 0,
                }],
            },
        },
        diagnostics=[],
    )
    first = project_sctp_packet_findings(packet, "capture-digest", "UNKNOWN")
    second = project_sctp_packet_findings(packet, "capture-digest", "UNKNOWN")
    assert len(first) == 1
    assert first[0]["finding_id"] == second[0]["finding_id"]
    assert first[0]["capture_completeness"] == "UNKNOWN"
    assert first[0]["scope"] == {
        "capture_id": "capture-digest",
        "section_index": 2,
        "interface_id": 3,
    }
    assert first[0]["facts"]["verification_tag"] == 0x12345678
    assert first[0]["facts"]["support_status"] == "UNSUPPORTED_INTERLEAVING"



def _rtp_stop_media_lifecycle(status="candidate", candidate=True):
    return {
        "schema_version": "per_dialog_media_lifecycle.v1",
        "status": "analyzed",
        "observation_scope": {
            "capture_id": "capture-hash",
            "section_index": 0,
            "interface_id": 1,
        },
        "dialogs": [{
            "dialog_ref": "dialog-" + "1" * 24,
            "association_status": "DERIVED",
            "rtp_stop_assessments": [{
                "status": status,
                "candidate": candidate,
                "evidence_kind": "DERIVED",
                "contract_ref": "media-contract-" + "2" * 24,
                "media_section_ref": "media-section-" + "3" * 24,
                "media_index": 0,
                "last_rtp_frame": 50,
                "last_rtp_timestamp": 100.0,
                "quiet_interval_ms": 3000.0,
                "max_silence_ms": 2000,
            }],
        }],
    }


def test_rtp_stop_finding_projects_only_candidate_with_low_confidence_and_opaque_refs():
    lifecycle = _rtp_stop_media_lifecycle()
    first = project_rtp_stop_findings(lifecycle, "UNKNOWN")
    second = project_rtp_stop_findings(lifecycle, "UNKNOWN")

    assert len(first) == 1
    finding = first[0]
    assert finding["schema_version"] == "transport-finding.v1"
    assert finding["layer"] == "L5"
    assert finding["protocol"] == "RTP"
    assert finding["rule_id"] == "RTP_STOP_CANDIDATE"
    assert finding["category"] == "media_activity"
    assert finding["technical_alert"] == "warning"
    assert finding["business_severity"] == "UNKNOWN"
    assert finding["confidence"] == "LOW"
    assert finding["capture_completeness"] == "UNKNOWN"
    assert finding["evidence_kind"] == "DERIVED"
    assert finding["relation_status"] == "candidate"
    assert finding["evidence_refs"] == [{
        "type": "frame",
        "frame": 50,
        "capture_id": "capture-hash",
        "section_index": 0,
        "interface_id": 1,
    }]
    assert finding["facts"]["quiet_interval_ms"] == 3000.0
    assert finding["facts"]["max_silence_ms"] == 2000
    assert finding["finding_id"] == second[0]["finding_id"]
    assert len(finding["finding_id"]) == 24
    rendered = repr(finding)
    assert "Call-ID" not in rendered
    assert "from-tag" not in rendered
    assert "192.0.2." not in rendered



def test_rtp_stop_finding_cap_reports_exact_counts_and_per_dialog_truncation():
    lifecycle = _rtp_stop_media_lifecycle()
    dialogs = []
    for dialog_index in range(2000):
        dialog = {
            "dialog_ref": "dialog-" + f"{dialog_index:024x}",
            "association_status": "DERIVED",
            "rtp_stop_assessments": [],
        }
        for assessment_index in range(3):
            assessment = dict(lifecycle["dialogs"][0]["rtp_stop_assessments"][0])
            unique_index = dialog_index * 3 + assessment_index + 1
            assessment["media_section_ref"] = "media-section-" + f"{unique_index:024x}"
            assessment["contract_ref"] = "media-contract-" + f"{unique_index:024x}"
            assessment["media_index"] = assessment_index
            dialog["rtp_stop_assessments"].append(assessment)
        dialogs.append(dialog)
    lifecycle["dialogs"] = dialogs

    findings = project_rtp_stop_findings(lifecycle, "UNKNOWN")

    assert len(findings) == MAX_RTP_STOP_FINDINGS
    assert lifecycle["transport_finding_projection"] == {
        "status": "truncated",
        "eligible_count": 6000,
        "eligible_count_is_lower_bound": False,
        "assessment_input_truncated": False,
        "inspected_dialog_count": 2000,
        "input_dialog_count": 2000,
        "returned_count": MAX_RTP_STOP_FINDINGS,
        "finding_limit": MAX_RTP_STOP_FINDINGS,
        "dialog_limit": 2000,
        "assessment_limit_per_dialog": 64,
    }
    assert dialogs[0]["transport_finding_projection"] == {
        "status": "complete",
        "eligible_count": 3,
        "eligible_count_is_lower_bound": False,
        "input_assessment_count": 3,
        "inspected_assessment_count": 3,
        "returned_count": 3,
        "global_limit": MAX_RTP_STOP_FINDINGS,
        "assessment_limit": 64,
    }
    assert dialogs[-1]["transport_finding_projection"] == {
        "status": "truncated",
        "eligible_count": 3,
        "eligible_count_is_lower_bound": False,
        "input_assessment_count": 3,
        "inspected_assessment_count": 3,
        "returned_count": 0,
        "global_limit": MAX_RTP_STOP_FINDINGS,
        "assessment_limit": 64,
    }


def test_rtp_stop_finding_dialog_input_limit_is_reported_as_lower_bound():
    lifecycle = _rtp_stop_media_lifecycle()
    lifecycle["dialogs"] = [
        {
            "dialog_ref": "dialog-" + f"{index:024x}",
            "association_status": "DERIVED",
            "rtp_stop_assessments": [],
        }
        for index in range(2001)
    ]

    assert project_rtp_stop_findings(lifecycle) == []
    assert lifecycle["transport_finding_projection"] == {
        "status": "truncated",
        "eligible_count": 0,
        "eligible_count_is_lower_bound": True,
        "assessment_input_truncated": False,
        "inspected_dialog_count": 2000,
        "input_dialog_count": 2001,
        "returned_count": 0,
        "finding_limit": MAX_RTP_STOP_FINDINGS,
        "dialog_limit": 2000,
        "assessment_limit_per_dialog": 64,
    }


def test_rtp_stop_unknown_not_assessed_not_triggered_and_non_candidate_never_project():
    for status, candidate in (
        ("unknown", False),
        ("not_assessed", False),
        ("not_triggered", False),
        ("candidate", False),
    ):
        assert project_rtp_stop_findings(
            _rtp_stop_media_lifecycle(status, candidate),
        ) == []


def test_rtp_stop_projection_rejects_ambiguous_dialog_missing_opaque_refs_or_frame():
    lifecycle = _rtp_stop_media_lifecycle()
    lifecycle["dialogs"][0]["association_status"] = "CANDIDATE"
    assert project_rtp_stop_findings(lifecycle) == []

    lifecycle = _rtp_stop_media_lifecycle()
    lifecycle["dialogs"][0]["rtp_stop_assessments"][0]["contract_ref"] = "raw-call-id"
    assert project_rtp_stop_findings(lifecycle) == []

    lifecycle = _rtp_stop_media_lifecycle()
    lifecycle["dialogs"][0]["rtp_stop_assessments"][0]["last_rtp_frame"] = None
    assert project_rtp_stop_findings(lifecycle) == []

    lifecycle = _rtp_stop_media_lifecycle()
    lifecycle["observation_scope"].pop("interface_id")
    assert project_rtp_stop_findings(lifecycle) == []



def test_sctp_reassembly_finding_input_limit_is_explicit_and_lower_bound():
    sctp_analysis = {
        "incomplete_messages": [
            {
                "status": "orphan_fragment",
                "association_id": f"sctp-association-{index}",
                "frame_indices": [index + 1],
            }
            for index in range(201)
        ],
    }

    findings = project_sctp_reassembly_findings(
        sctp_analysis, "capture-scope", 0, 0,
    )

    assert len(findings) == 200
    assert sctp_analysis["transport_finding_projection"] == {
        "status": "truncated",
        "input_count": 201,
        "inspected_input_count": 200,
        "eligible_count": 200,
        "eligible_count_is_lower_bound": True,
        "returned_count": 200,
        "input_limit": 200,
    }


def test_rtp_stop_assessment_input_limit_is_explicit_and_lower_bound():
    lifecycle = _rtp_stop_media_lifecycle()
    source = lifecycle["dialogs"][0]["rtp_stop_assessments"][0]
    assessments = []
    for index in range(65):
        assessment = dict(source)
        assessment["media_section_ref"] = "media-section-" + f"{index + 1:024x}"
        assessment["contract_ref"] = "media-contract-" + f"{index + 1:024x}"
        assessment["media_index"] = index
        assessments.append(assessment)
    lifecycle["dialogs"][0]["rtp_stop_assessments"] = assessments

    findings = project_rtp_stop_findings(lifecycle)

    assert len(findings) == 64
    assert lifecycle["transport_finding_projection"]["status"] == "truncated"
    assert lifecycle["transport_finding_projection"]["assessment_input_truncated"] is True
    assert lifecycle["transport_finding_projection"]["eligible_count"] == 64
    assert lifecycle["transport_finding_projection"]["eligible_count_is_lower_bound"] is True
    dialog_projection = lifecycle["dialogs"][0]["transport_finding_projection"]
    assert dialog_projection["input_assessment_count"] == 65
    assert dialog_projection["inspected_assessment_count"] == 64
    assert dialog_projection["eligible_count_is_lower_bound"] is True


def _budget_finding(finding_id: str, frames: list[int]) -> dict:
    return {
        "schema_version": "transport-finding.v1",
        "finding_id": finding_id,
        "evidence_refs": [{"type": "frame", "frame": frame} for frame in frames],
        "evidence_total_count": len(frames),
        "evidence_truncated": False,
    }


def test_unified_finding_budget_accepts_exact_boundary_and_reports_complete():
    first = _budget_finding("finding-a", [1, 2])
    second = _budget_finding("finding-b", [3])
    report = {
        "sessions": [{"transport_findings": [first]}],
        "communication_analysis": {"sctp": {"transport_findings": [second]}},
    }

    summary = apply_transport_finding_budget(
        report, finding_limit=2, evidence_ref_limit=3,
    )

    assert summary["status"] == "complete"
    assert summary["measurement_scope"] == "materialized_normalized_transport_findings_only"
    assert summary["enforcement_stage"] == "post_protocol_projection_pre_report_serialization"
    assert summary["counts_are_lower_bounds_when_upstream_projection_truncated"] is True
    assert summary["findings"] == {"discovered": 2, "emitted": 2, "omitted": 0}
    assert summary["evidence_refs"] == {"discovered": 3, "emitted": 3, "omitted": 0}
    assert len(report["sessions"][0]["transport_findings"]) == 1
    assert report["sessions"][0]["transport_findings"][0]["evidence_omitted_count"] == 0


def test_unified_finding_budget_preserves_untruncated_evidence_list_identity():
    finding = _budget_finding("finding-a", [1, 2])
    refs = finding["evidence_refs"]
    records = [finding]
    report = {"sessions": [{"transport_findings": records}]}

    summary = apply_transport_finding_budget(
        report, finding_limit=10, evidence_ref_limit=10,
    )

    assert summary["status"] == "complete"
    assert report["sessions"][0]["transport_findings"] is records
    assert report["sessions"][0]["transport_findings"][0]["evidence_refs"] is refs
    assert report["sessions"][0]["transport_findings"][0]["evidence_truncated"] is False


def test_unified_finding_budget_truncates_deterministically_without_dangling_refs():
    def make_report():
        return {
            "sessions": [{
                "transport_findings": [
                    _budget_finding("finding-a", [1, 2]),
                    _budget_finding("finding-b", [3, 4]),
                ],
            }],
            "communication_analysis": {
                "sctp": {"transport_findings": [_budget_finding("finding-c", [5])]},
            },
        }

    first = make_report()
    second = make_report()
    first_summary = apply_transport_finding_budget(
        first, finding_limit=2, evidence_ref_limit=3,
    )
    second_summary = apply_transport_finding_budget(
        second, finding_limit=2, evidence_ref_limit=3,
    )

    assert first_summary == second_summary
    assert first_summary["status"] == "truncated"
    assert first_summary["findings"] == {"discovered": 3, "emitted": 2, "omitted": 1}
    assert first_summary["evidence_refs"] == {"discovered": 5, "emitted": 3, "omitted": 2}
    assert [item["finding_id"] for item in first["sessions"][0]["transport_findings"]] == [
        "finding-a", "finding-b",
    ]
    assert first["sessions"][0]["transport_findings"][1]["evidence_refs"] == [
        {"type": "frame", "frame": 3},
    ]
    assert first["sessions"][0]["transport_findings"][1]["evidence_truncated"] is True
    assert first["sessions"][0]["transport_findings"][1]["evidence_omitted_count"] == 1
    assert first["communication_analysis"]["sctp"]["transport_findings"] == []
    assert all(
        ref["frame"] >= 1
        for session in first["sessions"]
        for finding in session["transport_findings"]
        for ref in finding["evidence_refs"]
    )
    assert first_summary["omission_reasons"]["finding_limit"]["findings"] == 1
    assert first_summary["omission_reasons"]["capture_evidence_limit"]["evidence_refs"] == 1


def test_unified_finding_budget_counts_prior_per_finding_truncation_and_upstream_limits():
    finding = _budget_finding("finding-a", [1, 2])
    finding["evidence_total_count"] = 5
    finding["evidence_truncated"] = True
    report = {
        "sessions": [{"transport_findings": [finding]}],
        "communication_analysis": {
            "communication_lifecycle": {
                "media_lifecycle": {
                    "transport_finding_projection": {
                        "status": "truncated",
                        "eligible_count": 9,
                        "eligible_count_is_lower_bound": True,
                    },
                },
            },
        },
    }

    summary = apply_transport_finding_budget(
        report, finding_limit=10, evidence_ref_limit=10,
    )

    assert summary["status"] == "truncated"
    assert summary["evidence_refs"] == {"discovered": 5, "emitted": 2, "omitted": 3}
    assert summary["omission_reasons"]["prior_per_finding_evidence_limit"]["evidence_refs"] == 3
    assert summary["omission_reasons"]["upstream_projection_limit"]["projections"] == 1


def test_unified_finding_budget_uses_exact_same_packet_lists_for_on_demand_sink():
    packet_findings = {
        10: [
            _budget_finding("packet-a", [10]),
            _budget_finding("packet-b", [10]),
        ],
        11: [_budget_finding("packet-c", [11])],
    }
    report = {"sessions": [{"transport_findings": [_budget_finding("session", [9])]}]}

    summary = apply_transport_finding_budget(
        report, packet_findings, finding_limit=2, evidence_ref_limit=2,
    )

    assert summary["findings"] == {"discovered": 4, "emitted": 2, "omitted": 2}
    assert summary["evidence_refs"] == {"discovered": 4, "emitted": 2, "omitted": 2}
    assert len(packet_findings[10]) == 1
    assert packet_findings[10][0]["finding_id"] == "packet-a"
    assert packet_findings[11] == []



def test_inline_and_on_demand_finding_budget_projection_is_identical():
    def make_findings():
        return {
            1: [_budget_finding("packet-1a", [1]), _budget_finding("packet-1b", [1])],
            2: [_budget_finding("packet-2a", [2])],
        }

    inline_packet_lists = make_findings()
    inline_report = {
        "sessions": [{"transport_findings": [_budget_finding("session", [3])]}],
        "communication_analysis": {
            "sctp": {"transport_findings": [_budget_finding("association", [4])]},
        },
        "packets": [
            {"index": frame, "transport_findings": records}
            for frame, records in inline_packet_lists.items()
        ],
    }
    on_demand_packet_lists = make_findings()
    on_demand_report = {
        "sessions": [{"transport_findings": [_budget_finding("session", [3])]}],
        "communication_analysis": {
            "sctp": {"transport_findings": [_budget_finding("association", [4])]},
        },
        "packets": [],
    }

    inline_summary = apply_transport_finding_budget(
        inline_report, inline_packet_lists, finding_limit=3, evidence_ref_limit=3,
    )
    on_demand_summary = apply_transport_finding_budget(
        on_demand_report, on_demand_packet_lists, finding_limit=3, evidence_ref_limit=3,
    )

    assert inline_summary == on_demand_summary
    assert [
        item["finding_id"]
        for packet in inline_report["packets"]
        for item in packet["transport_findings"]
    ] == [
        item["finding_id"]
        for frame in sorted(on_demand_packet_lists)
        for item in on_demand_packet_lists[frame]
    ]
    assert inline_summary["findings"] == {"discovered": 5, "emitted": 3, "omitted": 2}
    assert inline_summary["evidence_refs"] == {"discovered": 5, "emitted": 3, "omitted": 2}


def test_unified_finding_budget_rejects_invalid_limits():
    report = {"sessions": []}
    for kwargs in (
        {"finding_limit": -1},
        {"finding_limit": True},
        {"evidence_ref_limit": -1},
        {"evidence_ref_limit": False},
    ):
        try:
            apply_transport_finding_budget(report, **kwargs)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid Finding/Evidence budget was accepted")


def test_batch_finding_budget_aggregates_independent_per_capture_allowances():
    first = {"sessions": [{"transport_findings": [
        _budget_finding("capture-a-1", [1, 2]),
        _budget_finding("capture-a-2", [3]),
    ]}]}
    second = {"sessions": [{"transport_findings": [
        _budget_finding("capture-b-1", [4, 5]),
        _budget_finding("capture-b-2", [6]),
    ]}]}
    apply_transport_finding_budget(first, finding_limit=1, evidence_ref_limit=1)
    apply_transport_finding_budget(second, finding_limit=1, evidence_ref_limit=1)

    aggregate = aggregate_transport_finding_budgets([first, second])

    assert aggregate["status"] == "truncated"
    assert aggregate["measurement_scope"] == "materialized_normalized_transport_findings_only"
    assert aggregate["enforcement_stage"] == "post_protocol_projection_pre_report_serialization"
    assert aggregate["budget_model"] == "independent_per_capture_no_shared_finding_allowance"
    assert aggregate["findings"] == {"discovered": 4, "emitted": 2, "omitted": 2}
    assert aggregate["evidence_refs"] == {"discovered": 6, "emitted": 2, "omitted": 4}
    assert [item["findings"]["emitted"] for item in aggregate["per_capture"]] == [1, 1]



def test_capture_budget_updates_nested_projection_returned_count():
    findings = [
        _budget_finding("finding-a", [1]),
        _budget_finding("finding-b", [2]),
    ]
    projection = {
        "status": "complete",
        "eligible_count": 2,
        "returned_count": 2,
    }
    report = {
        "communication_analysis": {
            "sctp": {
                "transport_finding_projection": projection,
                "transport_findings": findings,
            },
        },
    }

    summary = apply_transport_finding_budget(
        report, finding_limit=1, evidence_ref_limit=10,
    )

    assert summary["status"] == "truncated"
    assert report["communication_analysis"]["sctp"]["transport_findings"] == [findings[0]]
    assert projection == {
        "status": "truncated",
        "eligible_count": 2,
        "returned_count": 1,
        "pre_capture_budget_returned_count": 2,
        "capture_budget_omitted_count": 1,
        "capture_budget_truncated": True,
    }



def test_capture_budget_synchronizes_rtp_per_dialog_returned_counts():
    lifecycle = {
        "dialogs": [
            {
                "dialog_ref": "dialog-a",
                "transport_finding_projection": {
                    "status": "complete",
                    "eligible_count": 1,
                    "returned_count": 1,
                },
            },
            {
                "dialog_ref": "dialog-b",
                "transport_finding_projection": {
                    "status": "complete",
                    "eligible_count": 1,
                    "returned_count": 1,
                },
            },
        ],
        "transport_findings": [
            {
                **_budget_finding("rtp-a", [10]),
                "facts": {"dialog_ref": "dialog-a"},
            },
            {
                **_budget_finding("rtp-b", [20]),
                "facts": {"dialog_ref": "dialog-b"},
            },
        ],
        "transport_finding_projection": {
            "status": "complete",
            "eligible_count": 2,
            "returned_count": 2,
        },
    }
    report = {
        "communication_analysis": {
            "communication_lifecycle": {"media_lifecycle": lifecycle},
        },
    }

    summary = apply_transport_finding_budget(
        report, finding_limit=1, evidence_ref_limit=10,
    )

    assert summary["findings"] == {"discovered": 2, "emitted": 1, "omitted": 1}
    assert lifecycle["transport_finding_projection"]["returned_count"] == 1
    assert lifecycle["dialogs"][0]["transport_finding_projection"]["returned_count"] == 1
    assert lifecycle["dialogs"][1]["transport_finding_projection"] == {
        "status": "truncated",
        "eligible_count": 1,
        "returned_count": 0,
        "pre_capture_budget_returned_count": 1,
        "capture_budget_omitted_count": 1,
        "capture_budget_truncated": True,
    }


def test_unified_finding_budget_default_limits_are_documented_and_bounded():
    assert MAX_TRANSPORT_FINDINGS_PER_CAPTURE == 20_000
    assert MAX_TRANSPORT_EVIDENCE_REFS_PER_CAPTURE == 100_000
