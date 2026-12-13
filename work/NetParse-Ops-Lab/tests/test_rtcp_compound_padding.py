from __future__ import annotations

import struct

from netparse.protocols.rtcp import parse_rtcp_compound


def _rr(ssrc: int = 0x01020304) -> bytes:
    return bytes([0x80, 201, 0, 1]) + struct.pack("!I", ssrc)


def _padded_app(*, padding_count: int = 4, first_byte: int = 0xA0) -> bytes:
    # One 16-byte RTCP APP subpacket: header + SSRC + 4-byte name + padding.
    return (
        bytes([first_byte, 204, 0, 3])
        + struct.pack("!I", 0x11223344)
        + b"TEST"
        + bytes([0, 0, 0, padding_count])
    )


def test_compound_rtcp_rejects_padding_on_non_final_individual_packet():
    payload = _padded_app() + _rr()
    result = parse_rtcp_compound(payload)
    assert result is not None
    assert result["status"] == "malformed"
    assert result["error"] == "RTCP padding bit is set on a non-final compound packet"
    assert result["packets"] == []


def test_compound_rtcp_allows_padding_on_final_individual_packet_only():
    payload = _rr() + _padded_app()
    result = parse_rtcp_compound(payload)
    assert result is not None
    assert result["status"] == "candidate"
    assert result["packet_count"] == 2
    assert [packet["type"] for packet in result["packets"]] == [201, 204]
    assert result["packets"][-1]["name"] == "TEST"  # RTCP APP's four-byte application name
    assert [packet["packet_offset"] for packet in result["packets"]] == [0, 8]
    assert result["packets"][-1]["padding"] is True
    assert result["packets"][-1]["length"] == 16


def test_reduced_size_single_rtcp_packet_may_carry_final_padding():
    result = parse_rtcp_compound(_padded_app())
    assert result is not None
    assert result["status"] == "candidate"
    assert result["packet_count"] == 1
    assert result["packets"][0]["padding"] is True
    assert result["packets"][0]["packet_offset"] == 0


def test_final_rtcp_padding_count_must_be_nonzero_and_inside_packet():
    zero_padding = _padded_app(padding_count=0)
    zero_result = parse_rtcp_compound(zero_padding)
    assert zero_result is not None
    assert zero_result["status"] == "malformed"
    assert zero_result["error"] == "RTCP padding length is invalid"

    oversized_padding = _padded_app(padding_count=13)
    oversized_result = parse_rtcp_compound(oversized_padding)
    assert oversized_result is not None
    assert oversized_result["status"] == "malformed"
    assert oversized_result["error"] == "RTCP padding length is invalid"



def test_final_rtcp_padding_count_must_be_a_multiple_of_four():
    payload = _padded_app(padding_count=2)
    result = parse_rtcp_compound(payload)
    assert result is not None
    assert result["status"] == "malformed"
    assert result["error"] == "RTCP padding length is invalid"
