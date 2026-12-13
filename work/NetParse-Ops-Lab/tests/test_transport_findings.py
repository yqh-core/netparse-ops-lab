from __future__ import annotations

import ipaddress
import struct

from netparse.service import analyze_capture
from netparse.transport_findings import (
    MAX_TRANSPORT_EVIDENCE_FRAMES,
    project_tcp_session_findings,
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


def _pcap(frames: list[bytes]) -> bytes:
    output = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 276))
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
