from __future__ import annotations

import struct

from netparse.protocols.rtcp import parse_rtcp_compound


def _rr(ssrc: int = 0x01020304) -> bytes:
    return bytes([0x80, 201, 0, 1]) + struct.pack("!I", ssrc)


def _opaque_rtcp(packet_type: int, marker: int) -> bytes:
    # Common 8-byte RTCP header + opaque four-byte body. The parser must use
    # the common length field and must not guess packet-specific body fields.
    return bytes([0x80, packet_type, 0, 1]) + struct.pack("!I", marker)


def _report_block(ssrc: int) -> bytes:
    return (
        struct.pack("!I", ssrc)
        + bytes([64])
        + bytes([0, 0, 5])
        + struct.pack("!IIII", 1234, 80, 10, 20)
    )


def test_registered_unparsed_and_unknown_rtcp_types_do_not_break_following_packets():
    payload = (
        _rr()
        + _opaque_rtcp(194, 0x11223344)  # IANA assigned SMPTE time-code mapping
        + _opaque_rtcp(214, 0x55667788)  # unassigned inside RTCP-mux-safe range
        + _rr(0xAABBCCDD)
    )
    parsed = parse_rtcp_compound(payload)
    assert parsed is not None
    assert parsed["status"] == "candidate"
    assert parsed["packet_count"] == 4
    assert [packet["packet_offset"] for packet in parsed["packets"]] == [0, 8, 16, 24]
    assert [packet["type"] for packet in parsed["packets"]] == [201, 194, 214, 201]
    assert [packet["name"] for packet in parsed["packets"]] == [
        "RR", "SMPTE_TC", "UNKNOWN_214", "RR"
    ]
    assert parsed["packets"][1]["decode_status"] == "registered_unparsed"
    assert parsed["packets"][2]["decode_status"] == "unknown_type_ignored"
    assert "ssrc" not in parsed["packets"][1]
    assert "ssrc" not in parsed["packets"][2]
    assert parsed["packets"][3]["ssrc"] == 0xAABBCCDD
    assert parsed["type_counts"] == {
        "RR": 2, "SMPTE_TC": 1, "UNKNOWN_214": 1
    }


def test_receiver_report_with_maximum_31_report_blocks_keeps_each_absolute_offset():
    reporter_ssrc = 0x99887766
    blocks = [_report_block(0x10000000 + index) for index in range(31)]
    rr_length = 8 + sum(len(block) for block in blocks)
    assert rr_length == 752
    rr31 = (
        bytes([0x9F, 201])
        + struct.pack("!H", rr_length // 4 - 1)
        + struct.pack("!I", reporter_ssrc)
        + b"".join(blocks)
    )
    payload = _rr() + rr31
    parsed = parse_rtcp_compound(payload)
    assert parsed is not None
    assert parsed["status"] == "candidate"
    assert parsed["packet_count"] == 2
    packet = parsed["packets"][1]
    assert packet["packet_offset"] == 8
    assert packet["count"] == 31
    report_blocks = packet["report_blocks"]
    assert len(report_blocks) == 31
    assert [block["report_block_index"] for block in report_blocks] == list(range(31))
    assert [block["report_block_offset"] for block in report_blocks] == [
        16 + index * 24 for index in range(31)
    ]
    assert report_blocks[0]["report_block_end_offset"] == 40
    assert report_blocks[-1]["report_block_end_offset"] == 760
    assert report_blocks[-1]["ssrc"] == 0x1000001E
