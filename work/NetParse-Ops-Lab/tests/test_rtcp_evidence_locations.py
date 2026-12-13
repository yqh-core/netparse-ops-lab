from __future__ import annotations

import ipaddress
import struct

from netparse.decoder import decode_packet
from netparse.models import CapturePacket, PacketSessionFact
from netparse.service import _build_scoped_communication_analysis


def _rr_report_block(target_ssrc: int = 0x10203040) -> bytes:
    return (
        struct.pack("!I", target_ssrc)
        + bytes([64])
        + bytes([0, 0, 5])
        + struct.pack("!IIII", 1234, 80, 10, 20)
    )


def _udp_rtcp_frame(
    *,
    frame: int = 7,
    section_index: int = 2,
    interface_id: int = 1,
    data_offset: int | None = 4096,
    timestamp_available: bool = False,
) -> PacketSessionFact:
    reporter_ssrc = 0x55667788
    rr = (
        bytes([0x81, 201])
        + struct.pack("!H", 7)
        + struct.pack("!I", reporter_ssrc)
        + _rr_report_block()
    )
    src_ip = ipaddress.ip_address("192.0.2.10").packed
    dst_ip = ipaddress.ip_address("198.51.100.20").packed
    udp = struct.pack("!HHHH", 50000, 50001, 8 + len(rr), 0)
    ip_total_length = 20 + len(udp) + len(rr)
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, ip_total_length, 0x1234, 0x4000, 64, 17, 0, src_ip, dst_ip,
    )
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    frame_bytes = ethernet + ipv4 + udp + rr
    capture_packet = CapturePacket(
        index=frame,
        timestamp=1710000000.125 if timestamp_available else 0.0,
        captured_len=len(frame_bytes),
        original_len=len(frame_bytes),
        link_type=1,
        data=frame_bytes,
        interface_id=interface_id,
        data_offset=data_offset,
        section_index=section_index,
        timestamp_available=timestamp_available,
    )
    parsed = decode_packet(capture_packet)
    return PacketSessionFact.from_parsed(parsed)


def _analyze(packet: PacketSessionFact, capture_id: str) -> dict:
    result = _build_scoped_communication_analysis(
        [packet],
        [],
        capture_id=capture_id,
        tcp_mode="full",
    )
    assert isinstance(result, dict)
    return result


def test_decoder_records_rtcp_udp_payload_origin_and_report_block_location_is_capture_scoped():
    packet = _udp_rtcp_frame()
    assert packet.application["rtcp"]["udp_payload_frame_offset"] == 42

    analysis = _analyze(packet, "capture-a1b2c3d4e5f60708")
    media = analysis["media"]
    assert len(media["rtcp_report_blocks"]) == 1
    assert len(media["receiver_report_blocks"]) == 1
    report = media["rtcp_report_blocks"][0]
    receiver_report = media["receiver_report_blocks"][0]
    locations = media["rtcp_evidence_locations"]

    assert report["evidence_location_status"] == "available"
    assert report["evidence_location_id"] == receiver_report["evidence_location_id"]
    assert media["rtcp_evidence_location_count"] == 1
    assert media["rtcp_evidence_location_unavailable_count"] == 0
    assert len(locations) == 1

    location = locations[0]
    assert location["id"] == report["evidence_location_id"]
    assert location["capture"] == {
        "capture_id": "capture-a1b2c3d4e5f60708",
        "section_index": 2,
        "interface_id": 1,
    }
    assert location["frame"]["index"] == 7
    assert location["transport"]["protocol"] == "UDP"
    assert location["transport"]["source_endpoint"] == {
        "ip": "192.0.2.10", "port": 50000,
    }
    assert location["transport"]["destination_endpoint"] == {
        "ip": "198.51.100.20", "port": 50001,
    }
    assert location["rtcp_subpacket"] == {
        "offset_from_udp_payload": 0, "length": 32,
    }
    assert location["report_block"] == {
        "index": 0, "offset_from_udp_payload": 8, "length": 24,
    }
    assert location["frame_byte_span"] == {"start": 50, "end_exclusive": 74}
    assert location["capture_file_byte_span"] == {
        "start": 4146, "end_exclusive": 4170,
    }
    assert location["capture_timestamp"] == {
        "available": False,
        "value": None,
        "semantics": "raw_capture_timestamp",
    }
    assert location["capture_completeness_ref"] == "analysis.capture_completeness"
    assert "timestamp" not in location["capture_timestamp"]


def test_report_block_location_ids_separate_repeated_frame_numbers_across_capture_and_section_scopes():
    packet = _udp_rtcp_frame(frame=1, section_index=0, interface_id=1, data_offset=1000)
    first_capture = _analyze(packet, "capture-first-0001")
    second_capture = _analyze(packet, "capture-second-0002")

    first_location = first_capture["media"]["rtcp_evidence_locations"][0]
    second_location = second_capture["media"]["rtcp_evidence_locations"][0]
    assert first_location["frame"]["index"] == second_location["frame"]["index"] == 1
    assert first_location["id"] != second_location["id"]
    assert first_location["capture"]["capture_id"] != second_location["capture"]["capture_id"]

    multi_section = _build_scoped_communication_analysis(
        [
            _udp_rtcp_frame(frame=1, section_index=0, interface_id=1, data_offset=1000),
            _udp_rtcp_frame(frame=1, section_index=1, interface_id=1, data_offset=2000),
        ],
        [],
        capture_id="capture-pcapng-multisection",
        tcp_mode="full",
    )
    assert multi_section["status"] == "scope_partitioned"
    observations = multi_section["observations"]
    assert len(observations) == 2
    locations = [
        observation["analysis"]["media"]["rtcp_evidence_locations"][0]
        for observation in observations
    ]
    assert {item["capture"]["section_index"] for item in locations} == {0, 1}
    assert {item["capture"]["interface_id"] for item in locations} == {1}
    assert locations[0]["id"] != locations[1]["id"]


def test_missing_capture_file_offset_keeps_frame_span_without_inventing_file_offset():
    packet = _udp_rtcp_frame(data_offset=None, timestamp_available=True)
    analysis = _analyze(packet, "capture-no-file-offset")
    location = analysis["media"]["rtcp_evidence_locations"][0]

    assert location["frame_byte_span"] == {"start": 50, "end_exclusive": 74}
    assert "capture_file_byte_span" not in location
    assert location["capture_timestamp"] == {
        "available": True,
        "value": 1710000000.125,
        "semantics": "raw_capture_timestamp",
    }


def test_invalid_rtcp_frame_span_is_not_promoted_to_an_evidence_location():
    packet = _udp_rtcp_frame()
    packet.application["rtcp"]["udp_payload_frame_offset"] = 10_000
    analysis = _analyze(packet, "capture-invalid-span")
    media = analysis["media"]

    assert media["rtcp_evidence_locations"] == []
    assert media["rtcp_evidence_location_count"] == 0
    assert media["rtcp_evidence_location_unavailable_count"] == 1
    assert media["rtcp_report_blocks"][0]["evidence_location_id"] is None
    assert media["rtcp_report_blocks"][0]["evidence_location_status"] == "invalid_or_unscoped_byte_span"



def test_duplicate_frame_identity_within_one_capture_scope_is_not_guessed():
    first = _udp_rtcp_frame(frame=9, section_index=0, interface_id=0, data_offset=1000)
    second = _udp_rtcp_frame(frame=9, section_index=0, interface_id=0, data_offset=2000)
    analysis = _build_scoped_communication_analysis(
        [first, second],
        [],
        capture_id="capture-duplicate-frame",
        tcp_mode="full",
    )
    assert isinstance(analysis, dict)
    media = analysis["media"]
    assert media["rtcp_evidence_locations"] == []
    assert media["rtcp_evidence_location_count"] == 0
    assert media["rtcp_evidence_location_unavailable_count"] == 2
    assert all(row["evidence_location_id"] is None for row in media["rtcp_report_blocks"])
    assert all(
        row["evidence_location_status"] == "ambiguous_frame_identity"
        for row in media["rtcp_report_blocks"]
    )
