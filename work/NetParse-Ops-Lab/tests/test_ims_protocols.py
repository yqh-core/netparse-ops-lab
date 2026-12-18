from __future__ import annotations

import ipaddress
import struct

from netparse.communications import build_communication_report, _sdp_media_direction_contract
from netparse.knowledge import get_ims_rule_catalog
from netparse.decoder import decode_packet
from netparse.models import CapturePacket
from netparse.pcap import read_capture
from netparse.protocols.rtcp import parse_rtcp_compound
from netparse.protocols.sctp import parse_sctp_packet
from netparse.protocols.diameter import parse_diameter_message
from netparse.protocols.rtp import parse_rtp_packet
from netparse.protocols.sdp import parse_sdp
from netparse.protocols.sip import extract_sip_stream_messages, parse_sip_datagram
from netparse.service import (
    _build_scoped_communication_analysis,
    analyze_capture,
    analyze_capture_batch,
)


def _sip(start_line: str, headers: list[str], body: str = "") -> bytes:
    body_bytes = body.encode("ascii")
    all_headers = list(headers)
    if not any(line.lower().startswith("content-length:") for line in all_headers):
        all_headers.append(f"Content-Length: {len(body_bytes)}")
    return (start_line + "\r\n" + "\r\n".join(all_headers) + "\r\n\r\n").encode("ascii") + body_bytes


def _sdp(address: str, port: int) -> str:
    return (
        "v=0\r\n"
        f"o=- 1 1 IN IP4 {address}\r\n"
        "s=dispatch-call\r\n"
        f"c=IN IP4 {address}\r\n"
        "t=0 0\r\n"
        f"m=audio {port} RTP/AVP 0 101\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=rtpmap:101 telephone-event/8000\r\n"
        "a=fmtp:101 0-15\r\n"
        "a=ptime:20\r\n"
    )


def _sdp_revision(address: str, port: int, session_id: int, version: int) -> str:
    return (
        "v=0\r\n"
        f"o=- {session_id} {version} IN IP4 {address}\r\n"
        "s=dispatch-call\r\n"
        f"c=IN IP4 {address}\r\n"
        "t=0 0\r\n"
        f"m=audio {port} RTP/AVP 0\r\n"
        "a=mid:audio\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=ptime:20\r\n"
    )


def _udp_frame(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    src = ipaddress.ip_address(src_ip).packed
    dst = ipaddress.ip_address(dst_ip).packed
    udp_length = 8 + len(payload)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_length, 0) + payload
    total_length = 20 + len(udp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_length, 1, 0x4000, 64, 17, 0, src, dst) + udp
    # Linux cooked capture v2: protocol, reserved, ifindex, ARPHRD, packet type, halen, address.
    sll2 = struct.pack("!HHIHBB8s", 0x0800, 0, 4, 1, 0, 6, bytes.fromhex("0011223344550000"))
    return sll2 + ip


def _tcp_frame(
    src_ip: str, dst_ip: str, src_port: int, dst_port: int,
    seq: int, ack: int, payload: bytes = b"", flags: int = 0x18,
) -> bytes:
    src = ipaddress.ip_address(src_ip).packed
    dst = ipaddress.ip_address(dst_ip).packed
    offset_flags = (5 << 12) | flags
    tcp = struct.pack("!HHIIHHHH", src_port, dst_port, seq, ack, offset_flags, 65535, 0, 0) + payload
    total_length = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_length, 7, 0x4000, 64, 6, 0, src, dst) + tcp
    sll2 = struct.pack("!HHIHBB8s", 0x0800, 0, 4, 1, 0, 6, bytes.fromhex("0011223344550000"))
    return sll2 + ip


def _pcap(frames: list[bytes]) -> bytes:
    output = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 276))
    for index, frame in enumerate(frames):
        output.extend(struct.pack("<IIII", 1, index * 20000, len(frame), len(frame)))
        output.extend(frame)
    return bytes(output)


def _internet_checksum(data: bytes) -> int:
    """Return the IPv4 one's-complement checksum used by synthetic frame helpers."""
    padded = data if len(data) % 2 == 0 else data + b"\x00"
    total = sum(int.from_bytes(padded[index:index + 2], "big") for index in range(0, len(padded), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _crc32c(data: bytes) -> int:
    """Compute SCTP's CRC32c (Castagnoli) for deterministic test packets."""
    crc = 0xFFFFFFFF
    for octet in data:
        crc ^= octet
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def test_on_demand_packet_summary_omits_empty_application_facts_for_tcp_only_capture():
    # Ordinary TCP packets have no application decoder fact. Keep the compact
    # TCP report contract instead of serializing application:null for every row.
    packet = _tcp_frame(
        "10.0.0.1", "10.0.0.2", 40000, 40001,
        seq=100, ack=0, payload=b"", flags=0x02,
    )
    report = analyze_capture(_pcap([packet]), packet_detail_mode="on_demand")
    assert report["packets"]
    first = report["packets"][0]
    assert "TCP" in first["protocol_stack"]
    assert "application" not in first


def test_sip_udp_request_response_and_authentication_values_are_not_retained():
    secret = "do-not-return-this-digest-value"
    payload = _sip("REGISTER sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-one",
        "From: <sip:1001@ims.example>;tag=from-one",
        "To: <sip:1001@ims.example>",
        "Call-ID: registration-1",
        "CSeq: 2 REGISTER",
        f'Authorization: Digest username="1001", response="{secret}"',
        "Event: reg",
    ])
    parsed = parse_sip_datagram(payload)
    assert parsed is not None
    assert parsed["status"] == "ok"
    assert parsed["method"] == "REGISTER"
    assert parsed["call_id"] == "registration-1"
    assert parsed["cseq"] == {"number": 2, "method": "REGISTER"}
    assert parsed["from_tag"] == "from-one"
    assert parsed["authorization_present"] is True
    assert "authorization" not in parsed["headers"]
    assert secret not in repr(parsed)
    assert parsed["event"] == "reg"


def test_sip_sdp_body_parses_and_content_length_truncation_is_explicit():
    sdp = _sdp("10.0.0.1", 40000)
    payload = _sip("INVITE sip:1002@ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-invite",
        "From: <sip:1001@ims.example>;tag=a",
        "To: <sip:1002@ims.example>",
        "Call-ID: call-1",
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], sdp)
    parsed = parse_sip_datagram(payload)
    assert parsed and parsed["sdp"]["status"] == "ok"
    assert parsed["sdp"]["media_count"] == 1
    media = parsed["sdp"]["media"][0]
    assert media["port"] == 40000
    assert media["rtcp_port"] == 40001
    assert media["rtcp_port_source"] == "sdp-default-port-plus-one"
    assert media["rtpmap"][0] == {"encoding": "PCMU", "clock_rate": 8000, "channels": 1}
    assert media["ptime_ms"] == 20.0

    truncated = payload[:-8]
    parsed_truncated = parse_sip_datagram(truncated)
    assert parsed_truncated and parsed_truncated["status"] == "truncated"
    assert parsed_truncated["sdp"] is None


def test_sdp_multiple_media_sections_keep_direction_and_zero_port():
    sdp = (
        "v=0\r\n"
        "o=- 1 9 IN IP6 2001:db8::1\r\n"
        "s=-\r\n"
        "c=IN IP6 2001:db8::1\r\n"
        "t=0 0\r\n"
        "m=audio 40000 RTP/AVP 0\r\n"
        "a=sendonly\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 H264/90000\r\n"
    )
    parsed = parse_sdp(sdp)
    assert parsed["media_count"] == 2
    assert parsed["media"][0]["direction"] == "sendonly"
    assert parsed["media"][0]["connection"]["ip_version"] == 6
    assert parsed["media"][0]["active"] is True
    assert parsed["media"][1]["active"] is False
    assert parsed["media"][1]["rtcp_port"] is None


def test_sip_stream_framing_waits_for_complete_content_length():
    first = _sip("OPTIONS sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/TCP 10.0.0.1;branch=z9hG4bK-stream",
        "From: <sip:1001@ims.example>;tag=a",
        "To: <sip:ims.example>",
        "Call-ID: stream-1",
        "CSeq: 1 OPTIONS",
    ])
    second = _sip("BYE sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/TCP 10.0.0.1;branch=z9hG4bK-stream-2",
        "From: <sip:1001@ims.example>;tag=a",
        "To: <sip:ims.example>;tag=b",
        "Call-ID: stream-1",
        "CSeq: 2 BYE",
    ])
    joined = first + second
    partial = extract_sip_stream_messages(joined[:-3])
    assert len(partial["messages"]) == 1
    assert parse_sip_datagram(partial["messages"][0])["method"] == "OPTIONS"
    assert partial["remainder"] == second[:-3]
    complete = extract_sip_stream_messages(joined)
    assert complete["error"] is None
    assert len(complete["messages"]) == 2
    assert complete["remainder"] == b""


def test_sip_over_tcp_reassembles_split_messages_and_survives_on_demand_mode():
    call_id = "tcp-sip-call-1"
    from_header = "From: <sip:1001@ims.example>;tag=caller"
    to_header = "To: <sip:1002@ims.example>;tag=callee"
    request = _sip("INVITE sip:1002@ims.example SIP/2.0", [
        "Via: SIP/2.0/TCP 10.0.0.1:5069;branch=z9hG4bK-tcp-invite",
        from_header, "To: <sip:1002@ims.example>",
        f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 40000))
    response = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/TCP 10.0.0.1:5069;branch=z9hG4bK-tcp-invite",
        from_header, to_header, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp("10.0.0.2", 50000))
    ack = _sip("ACK sip:1002@ims.example SIP/2.0", [
        "Via: SIP/2.0/TCP 10.0.0.1:5069;branch=z9hG4bK-tcp-ack",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])

    request_cut = 4  # split the INVITE start-line itself; SIP is not on a default port
    response_cut = 97
    client_seq = 101
    server_seq = 901
    frames = [
        _tcp_frame("10.0.0.1", "10.0.0.2", 5069, 5069, 100, 0, flags=0x02),
        _tcp_frame("10.0.0.2", "10.0.0.1", 5069, 5069, 900, 101, flags=0x12),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5069, 5069, client_seq, 901, flags=0x10),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5069, 5069, client_seq, 901, request[:request_cut]),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5069, 5069, client_seq + request_cut, 901, request[request_cut:]),
        _tcp_frame("10.0.0.2", "10.0.0.1", 5069, 5069, server_seq, client_seq + len(request), response[:response_cut]),
        _tcp_frame("10.0.0.2", "10.0.0.1", 5069, 5069, server_seq + response_cut, client_seq + len(request), response[response_cut:]),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5069, 5069, client_seq + len(request), server_seq + len(response), ack),
    ]
    report = analyze_capture(_pcap(frames), filename="sip-tcp-synthetic.pcap")
    communication = report["communication_analysis"]
    assert communication["tcp_sip"]["status"] == "analyzed"
    assert communication["tcp_sip"]["message_count"] == 3
    messages = communication["sip"]["messages"]
    assert [item["message"] for item in messages] == ["INVITE", "SIP/200 OK", "ACK"]
    assert {item["transport"] for item in messages} == {"TCP"}
    assert all(item["frame_indices"] for item in messages)
    assert any(direction["isn_known"] and direction["base_method"] == "isn_plus_one"
               for direction in communication["tcp_sip"]["directions"])
    assert communication["calls"]["groups"][0]["state"] == "established_observed"

    on_demand = analyze_capture(
        _pcap(frames), filename="sip-tcp-on-demand.pcap", packet_detail_mode="on_demand",
    )
    assert on_demand["communication_analysis"]["tcp_sip"]["message_count"] == 3
    assert all(packet["payload_hex"] == "" for packet in on_demand["packets"])

    diagnostics_only = analyze_capture(
        _pcap(frames), filename="sip-tcp-diagnostics-only.pcap", tcp_mode="diagnostics_only",
    )
    assert diagnostics_only["communication_analysis"]["tcp_sip"]["status"] == "not_analyzed"
    assert diagnostics_only["communication_analysis"]["tcp_sip"]["message_count"] == 0


def test_sip_over_tcp_gap_is_not_filled_or_crossed_during_framing():
    request = _sip("INVITE sip:1002@ims.example SIP/2.0", [
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bK-gap",
        "From: <sip:1001@ims.example>;tag=a",
        "To: <sip:1002@ims.example>",
        "Call-ID: tcp-gap-call", "CSeq: 1 INVITE",
    ])
    cut = 72
    client_seq = 101
    frames = [
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, 100, 0, flags=0x02),
        _tcp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, 900, 101, flags=0x12),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, client_seq, 901, flags=0x10),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, client_seq, 901, request[:cut]),
        # Ten unobserved sequence bytes separate the tail from the first run.
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, client_seq + cut + 10, 901, request[cut:]),
    ]
    report = analyze_capture(_pcap(frames), filename="sip-tcp-gap.pcap")
    communication = report["communication_analysis"]
    assert communication["tcp_sip"]["message_count"] == 0
    assert communication["tcp_sip"]["incomplete_streams"]
    assert any(
        item["status"] == "incomplete_message"
        for item in communication["tcp_sip"]["incomplete_streams"]
    )
    assert "IMS_CALL_SIP_TCP_INCOMPLETE_MESSAGE" in {
        item["code"] for item in communication["diagnostics"]
    }


def test_rtp_header_csrc_extension_and_padding_boundaries():
    # V=2, P=1, X=1, CC=1; marker=1, PT=0.
    header = bytes([0xB1, 0x80]) + struct.pack("!HII", 65535, 123456, 0x01020304)
    csrc = struct.pack("!I", 0x05060708)
    extension = struct.pack("!HHI", 0xBEDE, 1, 0x11223344)
    payload = b"voice" + b"\x00\x02"
    parsed = parse_rtp_packet(header + csrc + extension + payload)
    assert parsed is not None
    assert parsed["status"] == "candidate"
    assert parsed["sequence_number"] == 65535
    assert parsed["marker"] is True
    assert parsed["csrcs"] == [0x05060708]
    assert parsed["extension_profile"] == 0xBEDE
    assert parsed["padding_length"] == 2
    assert parsed["payload_length"] == 5

    malformed = parse_rtp_packet(bytes([0x90, 0x00]) + b"\x00" * 10)
    assert malformed and malformed["status"] == "malformed"


def test_rtcp_compound_sr_rr_sdes_and_length_validation():
    sr = bytes([0x80, 200, 0, 6]) + struct.pack(
        "!IIIIII", 0x01020304, 1, 2, 3, 4, 5
    )
    # One SDES CNAME item: SSRC + item type/length/value + END + alignment.
    sdes_body = struct.pack("!I", 0x01020304) + bytes([1, 3]) + b"abc" + b"\x00\x00\x00"
    sdes = bytes([0x81, 202, 0, 3]) + sdes_body
    rr = bytes([0x80, 201, 0, 1]) + struct.pack("!I", 0x05060708)
    parsed = parse_rtcp_compound(sr + sdes + rr)
    assert parsed and parsed["status"] == "candidate"
    assert parsed["type_counts"] == {"SR": 1, "SDES": 1, "RR": 1}
    assert [item["packet_offset"] for item in parsed["packets"]] == [0, 28, 44]
    assert parsed["packets"][0]["sender_packet_count"] == 4
    assert parsed["packets"][1]["chunks"][0]["items"][0]["type"] == 1

    broken = parse_rtcp_compound(bytes([0x80, 200, 0, 20]) + b"\x00" * 8)
    assert broken and broken["status"] == "malformed"


def test_complete_udp_sip_sdp_rtp_rtcp_flow_is_exposed_in_analysis_report():
    call_id = "dispatch-test-call"
    from_header = "From: <sip:1001@ims.example>;tag=from-a"
    to_header = "To: <sip:1002@ims.example>;tag=to-b"
    base_headers = [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-test",
        from_header, "To: <sip:1001@ims.example>",
        "Call-ID: reg-test", "CSeq: 1 REGISTER",
    ]
    register = _sip("REGISTER sip:ims.example SIP/2.0", base_headers)
    challenge = _sip("SIP/2.0 401 Unauthorized", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-test",
        from_header, "To: <sip:1001@ims.example>;tag=reg",
        "Call-ID: reg-test", "CSeq: 1 REGISTER",
    ])
    register_retry = _sip("REGISTER sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-test-2",
        from_header, "To: <sip:1001@ims.example>;tag=reg",
        "Call-ID: reg-test", "CSeq: 2 REGISTER",
        'Authorization: Digest username="1001", response="secret"',
    ])
    register_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-test-2",
        from_header, "To: <sip:1001@ims.example>;tag=reg",
        "Call-ID: reg-test", "CSeq: 2 REGISTER",
    ])

    offer = _sip("INVITE sip:1002@ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-invite",
        from_header, "To: <sip:1002@ims.example>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 40000))
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-invite",
        from_header, to_header, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp("10.0.0.2", 50000))
    ack = _sip("ACK sip:1002@ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-ack",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    bye = _sip("BYE sip:1002@ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-bye",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])
    bye_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-bye",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])

    rtp_a = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, 0x11111111) + b"\x00" * 160
    rtp_b = bytes([0x80, 0x00]) + struct.pack("!HII", 200, 320, 0x22222222) + b"\x00" * 160
    sr = bytes([0x80, 200, 0, 6]) + struct.pack("!IIIIII", 0x22222222, 1, 2, 3, 4, 5)
    sdes_body = struct.pack("!I", 0x22222222) + bytes([1, 3]) + b"abc" + b"\x00\x00\x00"
    sdes = bytes([0x81, 202, 0, 3]) + sdes_body
    rr_block = (
        (0x11111111).to_bytes(4, "big")
        + bytes([128])
        + bytes([0, 0, 2])
        + (1234).to_bytes(4, "big")
        + (80).to_bytes(4, "big")
        + (10).to_bytes(4, "big")
        + (20).to_bytes(4, "big")
    )
    rr = bytes([0x81, 201, 0, 7]) + (0x22222222).to_bytes(4, "big") + rr_block

    frames = [
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, register),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, challenge),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, register_retry),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, register_ok),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack),
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp_a),
        _udp_frame("10.0.0.2", "10.0.0.1", 50000, 40000, rtp_b),
        _udp_frame("10.0.0.2", "10.0.0.1", 50001, 40001, sr + sdes),
        _udp_frame("10.0.0.2", "10.0.0.1", 50001, 40001, rr),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, bye),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, bye_ok),
    ]
    report = analyze_capture(_pcap(frames), filename="dispatch-synthetic.pcap")
    communication = report["communication_analysis"]
    assert report["packet_count"] == len(frames)
    assert communication["registration"]["successful_groups"] == 1
    registration = communication["registration"]["groups"][0]
    assert registration["challenge_observed"] is True
    assert registration["authenticated_retry_observed"] is True
    assert communication["sip"]["message_count"] == 9
    assert communication["sdp"]["revision_count"] == 2
    assert communication["sdp"]["media_section_count"] == 2
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 2
    assert communication["media"]["rtp_flow_count"] == 2
    assert communication["media"]["rtp_flows"][0]["call_id"] == call_id
    assert communication["media"]["rtcp_confirmed_by_sdp_datagrams"] == 2
    assert communication["media"]["rtcp_packet_type_counts"] == {"SR": 1, "SDES": 1, "RR": 1}
    rr_blocks = communication["media"]["confirmed_receiver_report_blocks"]
    assert len(rr_blocks) == 1
    rr_report = rr_blocks[0]
    assert rr_report["report_type"] == "RR"
    assert rr_report["reporter_ssrc"] == 0x22222222
    assert rr_report["report_target_ssrc"] == 0x11111111
    assert rr_report["reporter_side"] == "answerer"
    assert rr_report["reported_stream_direction"] == "inbound_to_reporter"
    assert rr_report["clock_rate"] == 8000
    assert rr_report["interarrival_jitter_ticks"] == 80
    assert rr_report["interarrival_jitter_ms"] == 10.0
    assert rr_report["fraction_lost_percent"] == 50.0
    assert communication["media"]["receiver_report_packet_count"] == 1
    assert communication["media"]["confirmed_receiver_report_packet_count"] == 1
    assert communication["media"]["unmatched_receiver_report_packet_count"] == 0
    assert rr_report["reported_stream_evidence_frames"] == [8]
    observed_call = communication["calls"]["groups"][0]
    assert "BYE" in observed_call["request_methods"], observed_call
    assert observed_call["message_count"] >= 5, observed_call
    assert observed_call["state"] == "released_observed", observed_call
    released_dialogs = [
        dialog for dialog in observed_call["dialogs"]
        if dialog["state"] == "released_observed"
    ]
    assert released_dialogs
    assert any("to-b" in dialog["local_or_remote_tags"] for dialog in released_dialogs)
    assert report["protocol_counts"]["SIP"] == 9
    assert report["protocol_counts"]["SDP"] == 2
    assert report["protocol_counts"]["RTP"] == 2
    assert "secret" not in repr(communication)


def test_sip_application_facts_survive_on_demand_packet_compaction():
    payload = _sip("OPTIONS sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-opt",
        "From: <sip:1001@ims.example>;tag=a",
        "To: <sip:ims.example>",
        "Call-ID: options-1",
        "CSeq: 1 OPTIONS",
    ])
    frame = _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, payload)
    capture = _pcap([frame])
    report = analyze_capture(capture, packet_detail_mode="on_demand")
    assert report["communication_analysis"]["sip"]["message_count"] == 1
    assert report["packets"][0]["application"]["protocol"] == "SIP"



def _diameter(
    app_id: int, command: int, request: bool, hop: int, avps: list[bytes],
    end_to_end: int = 0xABCDEF01,
) -> bytes:
    body = b"".join(avps)
    length = 20 + len(body)
    flags = 0x80 if request else 0
    return bytes([1]) + length.to_bytes(3, "big") + bytes([flags]) + command.to_bytes(3, "big") + (
        app_id.to_bytes(4, "big") + hop.to_bytes(4, "big") + end_to_end.to_bytes(4, "big") + body
    )


def _avp(code: int, value: bytes, flags: int = 0x40, vendor_id: int | None = None) -> bytes:
    header_length = 12 if vendor_id is not None else 8
    length = header_length + len(value)
    header = code.to_bytes(4, "big") + bytes([flags | (0x80 if vendor_id is not None else 0)]) + length.to_bytes(3, "big")
    if vendor_id is not None:
        header += vendor_id.to_bytes(4, "big")
    raw = header + value
    return raw + bytes((-len(raw)) % 4)


def _sctp_frame(
    src_ip: str, dst_ip: str, src_port: int, dst_port: int, user_data: bytes,
    ppid: int = 46, flags: int = 0x03, *, tsn: int = 100,
    stream_id: int = 1, stream_sequence: int = 1,
    verification_tag: int = 0x11223344,
) -> bytes:
    data_length = 16 + len(user_data)
    chunk = bytes([0, flags]) + data_length.to_bytes(2, "big") + (
        tsn.to_bytes(4, "big") + stream_id.to_bytes(2, "big") + stream_sequence.to_bytes(2, "big")
        + ppid.to_bytes(4, "big") + user_data
    )
    chunk += bytes((-len(chunk)) % 4)
    sctp = src_port.to_bytes(2, "big") + dst_port.to_bytes(2, "big") + (
        verification_tag.to_bytes(4, "big") + bytes(4) + chunk
    )
    src = ipaddress.ip_address(src_ip).packed
    dst = ipaddress.ip_address(dst_ip).packed
    total_length = 20 + len(sctp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_length, 2, 0x4000, 64, 132, 0, src, dst) + sctp
    sll2 = struct.pack("!HHIHBB8s", 0x0800, 0, 4, 1, 0, 6, bytes.fromhex("0011223344550000"))
    return sll2 + ip


def _sctp_idata_frame(
    src_ip: str, dst_ip: str, src_port: int, dst_port: int,
    user_data: bytes = b"", *, tsn: int = 100, stream_id: int = 1,
    message_id: int = 1, ppid_or_fsn: int = 46, flags: int = 0x03,
    verification_tag: int = 0x11223344,
) -> bytes:
    src = ipaddress.ip_address(src_ip).packed
    dst = ipaddress.ip_address(dst_ip).packed
    length = 20 + len(user_data)
    chunk = (
        bytes([64, flags]) + length.to_bytes(2, "big")
        + tsn.to_bytes(4, "big") + stream_id.to_bytes(2, "big")
        + bytes(2) + message_id.to_bytes(4, "big")
        + ppid_or_fsn.to_bytes(4, "big") + user_data
    )
    chunk += bytes((-len(chunk)) % 4)
    sctp = (
        src_port.to_bytes(2, "big") + dst_port.to_bytes(2, "big")
        + verification_tag.to_bytes(4, "big") + bytes(4) + chunk
    )
    sctp = sctp[:8] + _crc32c(sctp).to_bytes(4, "little") + sctp[12:]
    total_length = 20 + len(sctp)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_length, 8, 0x4000, 64, 132, 0, src, dst,
    )
    ip = ip[:10] + _internet_checksum(ip).to_bytes(2, "big") + ip[12:]
    sll2 = struct.pack(
        "!HHIHBB8s", 0x0800, 0, 4, 1, 0, 6, bytes.fromhex("0011223344550000"),
    )
    return sll2 + ip + sctp


def test_diameter_message_parses_command_and_avp_metadata_without_values():
    private_value = b"subscriber-number-1001"
    avps = [
        _avp(264, b"hss.example"),
        _avp(296, b"ims.example"),
        _avp(1, private_value),
        _avp(268, (2001).to_bytes(4, "big")),
    ]
    message = _diameter(16777216, 300, True, 0x12345678, avps)
    parsed = parse_diameter_message(message)
    assert parsed is not None
    assert parsed["status"] == "ok"
    assert parsed["request"] is True
    assert parsed["command_name"] == "UAR/UAA"
    assert parsed["application_id"] == 16777216
    assert parsed["result_codes"] == [2001]
    assert {item["name"] for item in parsed["avps"]} >= {"Origin-Host", "Origin-Realm", "User-Name", "Result-Code"}
    assert private_value.decode() not in repr(parsed)


def test_sctp_data_chunk_and_diameter_cx_transaction_are_exposed():
    app_id = 16777216
    request = _diameter(app_id, 300, True, 0x01020304, [
        _avp(264, b"icscf.example"), _avp(1, b"private-subscriber"),
    ])
    answer = _diameter(app_id, 300, False, 0x01020304, [
        _avp(264, b"hss.example"), _avp(268, (2001).to_bytes(4, "big")),
    ])
    capture = _pcap([
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, request),
        _sctp_frame("10.0.0.2", "10.0.0.1", 3868, 3868, answer),
    ])
    report = analyze_capture(capture, filename="diameter-cx.pcap")
    public_chunk = report["packets"][0]["application"]["sctp"]["chunks"][0]
    assert "user_data" not in public_chunk
    assert "payload_bytes" not in public_chunk
    assert "private-subscriber" not in repr(report["packets"])
    communication = report["communication_analysis"]
    assert report["protocol_counts"]["SCTP"] == 2
    assert report["protocol_counts"]["Diameter"] == 2
    assert communication["sctp"]["packet_count"] == 2
    assert communication["diameter"]["message_count"] == 2
    assert communication["diameter"]["command_counts"] == {"UAR/UAA": 2}
    transaction = communication["diameter"]["transactions"][0]
    assert transaction["state"] == "answered_observed"
    assert transaction["result_codes"] == [2001]
    assert "User-Name" in transaction["avp_names"]
    assert "private-subscriber" not in repr(communication)


def test_sctp_data_fragment_is_not_misdecoded_as_complete_diameter():
    diameter = _diameter(16777216, 300, True, 7, [_avp(264, b"hss.example")])
    frame = _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, diameter[:24], flags=0x02)
    parsed = parse_sctp_packet(read_capture(_pcap([frame]))[0].data[20 + 20:])
    assert parsed is not None
    assert parsed["chunks"][0]["status"] == "fragment"
    assert parsed["chunks"][0]["diameter_status"] == "reassembly-required"
    assert "diameter" not in parsed["chunks"][0]

    # Raw DATA is an internal parser fact, not part of a serialized analysis report.
    report = analyze_capture(_pcap([frame]), filename="sctp-fragment-redaction.pcap")
    report_chunk = report["packets"][0]["application"]["sctp"]["chunks"][0]
    assert "user_data" not in report_chunk
    assert "payload_bytes" not in report_chunk

    on_demand = analyze_capture(
        _pcap([frame]), filename="sctp-fragment-on-demand.pcap",
        packet_detail_mode="on_demand",
    )
    demand_chunk = on_demand["packets"][0]["application"]["sctp"]["chunks"][0]
    assert "user_data" not in demand_chunk
    assert "payload_bytes" not in demand_chunk


def test_sctp_data_tsns_reassemble_out_of_order_into_diameter():
    diameter = _diameter(16777216, 300, True, 0x01020304, [
        _avp(264, b"icscf.example"), _avp(1, b"private-subscriber"),
    ])
    pieces = [diameter[:19], diameter[19:41], diameter[41:]]
    frames = [
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, pieces[2],
                    flags=0x01, tsn=102),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, pieces[0],
                    flags=0x02, tsn=100),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, pieces[1],
                    flags=0x00, tsn=101),
    ]
    report = analyze_capture(_pcap(frames), filename="sctp-out-of-order-diameter.pcap")
    communication = report["communication_analysis"]
    assert communication["sctp"]["complete_user_message_count"] == 1
    assert communication["sctp"]["diameter_user_message_count"] == 1
    assert communication["diameter"]["message_count"] == 1
    transaction = communication["diameter"]["transactions"][0]
    assert transaction["state"] == "request_without_answer_in_capture"
    assert transaction["request_frames"] == [2]  # Wireshark frame numbers are 1-based.
    assert communication["sctp"]["incomplete_messages"] == []
    assert "private-subscriber" not in repr(report)


def test_sctp_data_gap_does_not_synthesize_a_complete_diameter_message():
    diameter = _diameter(16777216, 300, True, 0x01020304, [])
    frames = [
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, diameter[:12],
                    flags=0x02, tsn=100),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, diameter[12:],
                    flags=0x01, tsn=102),
    ]
    report = analyze_capture(_pcap(frames), filename="sctp-data-gap.pcap")
    communication = report["communication_analysis"]
    assert communication["diameter"]["message_count"] == 0
    assert communication["sctp"]["complete_user_message_count"] == 0
    statuses = {item["status"] for item in communication["sctp"]["incomplete_messages"]}
    assert "incomplete_user_message" in statuses
    assert "orphan_fragment" in statuses
    sctp_findings = [
        item for item in communication["diagnostics"]
        if str(item.get("code", "")).startswith("IMS_SCTP_DATA_")
    ]
    assert sctp_findings
    assert all(item.get("rule_id") == "SCTP-REASS-001" for item in sctp_findings)
    assert all(item.get("knowledge", {}).get("protocols") == ["SCTP"] for item in sctp_findings)


def test_sctp_and_diameter_findings_keep_separate_failure_domain_rules():
    partial = _diameter(16777216, 300, True, 0x01020304, [])
    complete_request = _diameter(16777216, 300, True, 0x10203040, [])
    frames = [
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, partial[:12],
                    flags=0x02, tsn=100),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, partial[12:],
                    flags=0x01, tsn=102),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, complete_request,
                    flags=0x03, tsn=200),
    ]
    diagnostics = analyze_capture(_pcap(frames))["communication_analysis"]["diagnostics"]
    sctp_finding = next(
        item for item in diagnostics if item["code"] == "IMS_SCTP_DATA_INCOMPLETE_USER_MESSAGE"
    )
    diameter_finding = next(
        item for item in diagnostics if item["code"] == "IMS_DIAMETER_NO_ANSWER"
    )
    assert sctp_finding["rule_id"] == "SCTP-REASS-001"
    assert sctp_finding["knowledge"]["protocols"] == ["SCTP"]
    assert diameter_finding["rule_id"] == "SCTP-DIA-001"
    assert diameter_finding["knowledge"]["protocols"] == ["Diameter"]
    assert sctp_finding["evidence"] != diameter_finding["evidence"]


def test_sctp_duplicate_identical_tsn_is_deduplicated():
    diameter = _diameter(16777216, 300, True, 0x01020304, [])
    left, right = diameter[:13], diameter[13:]
    frames = [
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, left,
                    flags=0x02, tsn=100),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, left,
                    flags=0x02, tsn=100),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, right,
                    flags=0x01, tsn=101),
    ]
    communication = analyze_capture(_pcap(frames))["communication_analysis"]
    assert communication["diameter"]["message_count"] == 1
    assert communication["sctp"]["duplicate_tsn_count"] == 1
    entry = communication["diameter"]["transactions"][0]
    assert entry["request_frames"] == [1]  # Wireshark frame numbers are 1-based.


def test_sctp_conflicting_duplicate_tsn_blocks_diameter_reassembly():
    diameter = _diameter(16777216, 300, True, 0x01020304, [])
    left, right = diameter[:13], diameter[13:]
    conflicting = bytes([left[0] ^ 0x01]) + left[1:]
    frames = [
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, left,
                    flags=0x02, tsn=100),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, conflicting,
                    flags=0x02, tsn=100),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, right,
                    flags=0x01, tsn=101),
    ]
    communication = analyze_capture(_pcap(frames))["communication_analysis"]
    assert communication["diameter"]["message_count"] == 0
    assert communication["sctp"]["conflicting_tsn_count"] == 1
    assert any(item["status"] == "conflicting_tsn"
               for item in communication["sctp"]["incomplete_messages"])


def test_sctp_data_reassembly_handles_tsn_wraparound():
    diameter = _diameter(16777216, 300, True, 0x01020304, [])
    pieces = [diameter[:10], diameter[10:20], diameter[20:]]
    frames = [
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, pieces[0],
                    flags=0x02, tsn=0xFFFFFFFE),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, pieces[1],
                    flags=0x00, tsn=0xFFFFFFFF),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, pieces[2],
                    flags=0x01, tsn=0),
    ]
    communication = analyze_capture(_pcap(frames))["communication_analysis"]
    assert communication["diameter"]["message_count"] == 1
    assert communication["sctp"]["complete_user_message_count"] == 1


def test_sctp_user_message_can_contain_multiple_diameter_messages():
    first = _diameter(16777216, 300, True, 0x01020304, [])
    second = _diameter(16777216, 301, True, 0x05060708, [])
    frame = _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, first + second)
    communication = analyze_capture(_pcap([frame]))["communication_analysis"]
    assert communication["sctp"]["diameter_user_message_count"] == 1
    assert communication["diameter"]["message_count"] == 2
    assert communication["diameter"]["command_counts"] == {"UAR/UAA": 1, "SAR/SAA": 1}


def test_sctp_multiple_independent_complete_stream_messages_are_not_crossed():
    first = _diameter(16777216, 300, True, 0x01020304, [])
    second = _diameter(16777216, 301, True, 0x05060708, [])
    frames = [
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, first,
                    flags=0x03, tsn=100, stream_id=1, stream_sequence=1),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, second,
                    flags=0x03, tsn=101, stream_id=2, stream_sequence=1),
    ]
    communication = analyze_capture(_pcap(frames))["communication_analysis"]
    assert communication["sctp"]["complete_user_message_count"] == 2
    assert communication["diameter"]["message_count"] == 2
    assert {item["command_code"] for item in communication["diameter"]["transactions"]} == {300, 301}
    assert communication["sctp"]["incomplete_messages"] == []


def test_sctp_diameter_valid_message_plus_truncated_tail_preserves_both_results():
    complete = _diameter(16777216, 300, True, 0x01020304, [])
    truncated = _diameter(16777216, 301, True, 0x05060708, [])
    # Preserve a declared 28-byte Diameter message while capturing only 25 bytes.
    # A 20-byte all-zero tail would be a valid, complete empty AVP message.
    truncated = truncated[:1] + (28).to_bytes(3, "big") + truncated[4:20] + bytes(5)
    user_message = complete + truncated
    frame = _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, user_message)
    communication = analyze_capture(_pcap([frame]))["communication_analysis"]
    assert communication["diameter"]["message_count"] == 1
    assert communication["diameter"]["transactions"][0]["command_code"] == 300
    assert any(
        item["status"] == "incomplete_diameter_stream"
        for item in communication["sctp"]["incomplete_messages"]
    )


def test_sctp_port_3868_without_diameter_ppid_is_not_decoded_as_diameter():
    payload = _diameter(16777216, 300, True, 0x01020304, [])
    frame = _sctp_frame(
        "10.0.0.1", "10.0.0.2", 3868, 3868, payload,
        ppid=0, flags=0x03,
    )
    communication = analyze_capture(_pcap([frame]))["communication_analysis"]
    assert communication["diameter"]["message_count"] == 0
    assert communication["sctp"]["complete_user_message_count"] == 1
    assert communication["sctp"]["diameter_user_message_count"] == 0


def test_diameter_answer_end_to_end_mismatch_is_not_confirmed_as_answer():
    request = _diameter(
        16777216, 300, True, 0x11223344, [], end_to_end=0x11111111,
    )
    answer = _diameter(
        16777216, 300, False, 0x11223344, [
            _avp(268, (2001).to_bytes(4, "big")),
        ], end_to_end=0x22222222,
    )
    frames = [
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, request, tsn=100),
        _sctp_frame("10.0.0.2", "10.0.0.1", 3868, 3868, answer, tsn=100),
    ]
    communication = analyze_capture(_pcap(frames))["communication_analysis"]
    transaction = communication["diameter"]["transactions"][0]
    assert transaction["state"] == "answer_identifier_mismatch"
    assert transaction["end_to_end"]["consistent"] is False
    assert "IMS_DIAMETER_END_TO_END_MISMATCH" in {
        item["code"] for item in communication["diagnostics"]
    }


def test_sctp_classic_data_does_not_allow_interleaved_fragmented_messages():
    first = _diameter(16777216, 300, True, 0x01020304, [])
    other = _diameter(16777216, 301, True, 0x05060708, [])
    frames = [
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, first[:12],
                    flags=0x02, tsn=100, stream_id=1, stream_sequence=1),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, other,
                    flags=0x03, tsn=101, stream_id=2, stream_sequence=1),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, first[12:],
                    flags=0x01, tsn=102, stream_id=1, stream_sequence=1),
    ]
    communication = analyze_capture(_pcap(frames))["communication_analysis"]
    assert communication["diameter"]["message_count"] == 1
    assert communication["diameter"]["transactions"][0]["command_code"] == 301
    assert any(
        "consecutive TSNs" in item["reason"]
        for item in communication["sctp"]["incomplete_messages"]
    )


def test_sctp_i_data_interleaving_is_reported_and_not_misdecoded():
    diameter = _diameter(16777216, 300, True, 0x01020304, [])
    frames = [
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, diameter[:12],
                    flags=0x02, tsn=100),
        _sctp_idata_frame("10.0.0.1", "10.0.0.2", 3868, 3868,
                          tsn=101, message_id=4, flags=0x03),
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, diameter[12:],
                    flags=0x01, tsn=102),
    ]
    communication = analyze_capture(_pcap(frames))["communication_analysis"]
    assert communication["diameter"]["message_count"] == 0
    assert communication["sctp"]["unsupported_idata_chunk_count"] == 1
    assert any(
        item["status"] == "unsupported_idata"
        for item in communication["sctp"]["incomplete_messages"]
    )
    assert any(
        "I-DATA chunk interrupted" in item["reason"]
        for item in communication["sctp"]["incomplete_messages"]
    )


def test_sdp_field_spans_keep_exact_crlf_offsets():
    sdp = _sdp("10.0.0.1", 40000).encode("ascii")
    parsed = parse_sdp(sdp)
    for span in parsed["field_spans"]:
        offset = span["byte_offset"]
        raw = span["raw_line"].encode("ascii")
        assert sdp[offset:offset + len(raw)] == raw




def test_register_reports_registrar_granted_contact_bindings_separately_from_request():
    call_id = "register-binding-grant"
    from_header = "From: <sip:1001@ims.example>;tag=ue"
    to_header = "To: <sip:1001@ims.example>"
    request = _sip("REGISTER sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-binding-1",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 REGISTER",
        "Expires: 7200",
        'Contact: "Desk, east" <sip:1001@ue-a.example>;expires=3600, <sip:1001@ue-b.example>;expires=1800',
    ])
    response = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-binding-1",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 1 REGISTER",
        "Contact: <sip:1001@ue-a.example>;expires=2400, <sip:1001@ue-b.example>;expires=600",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, request),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, response),
    ]))
    communication = report["communication_analysis"]
    registration = communication["registration"]["groups"][0]
    transaction = registration["transactions"][0]

    assert transaction["requested_bindings"] == [
        {
            "contact_ref": "contact-001",
            "requested_expires_seconds": 3600,
            "requested_action": "register_or_refresh",
        },
        {
            "contact_ref": "contact-002",
            "requested_expires_seconds": 1800,
            "requested_action": "register_or_refresh",
        },
    ]
    assert transaction["granted_bindings"] == [
        {
            "contact_ref": "contact-001",
            "granted_expires_seconds": 2400,
            "expiry_observed": True,
            "binding_state": "active",
        },
        {
            "contact_ref": "contact-002",
            "granted_expires_seconds": 600,
            "expiry_observed": True,
            "binding_state": "active",
        },
    ]
    assert transaction["granted_binding_snapshot_status"] == "observed"
    assert registration["latest_granted_bindings"] == transaction["granted_bindings"]
    # Contact URIs are used only for in-memory correlation; they are not emitted.
    assert "ue-a.example" not in repr(communication)
    assert "ue-b.example" not in repr(communication)


def test_register_wildcard_unregister_is_explicit_and_does_not_reuse_stale_binding_snapshot():
    call_id = "register-wildcard-unregister"
    from_header = "From: <sip:1001@ims.example>;tag=ue"
    to_header = "To: <sip:1001@ims.example>"
    unregister = _sip("REGISTER sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-wildcard-1",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 2 REGISTER",
        "Expires: 0", "Contact: *",
    ])
    response = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-wildcard-1",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 2 REGISTER",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, unregister),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, response),
    ]))
    registration = report["communication_analysis"]["registration"]["groups"][0]
    transaction = registration["transactions"][0]

    assert transaction["request_state"] == "unregistration_observed"
    assert transaction["unregistration_scope"] == "all_bindings"
    assert transaction["requested_bindings"] == [{
        "contact_ref": "all_contacts",
        "requested_expires_seconds": 0,
        "requested_action": "remove_all",
    }]
    assert transaction["granted_binding_snapshot_status"] == "contact_list_not_observed"
    assert registration["latest_granted_bindings"] is None
    assert registration["latest_granted_binding_snapshot_status"] == "contact_list_not_observed"


def test_register_does_not_infer_granted_contact_expiry_from_request_or_response_expires_header():
    call_id = "register-grant-not-observed"
    from_header = "From: <sip:1001@ims.example>;tag=ue"
    to_header = "To: <sip:1001@ims.example>"
    request = _sip("REGISTER sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-no-grant-1",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 REGISTER",
        "Expires: 3600", "Contact: <sip:1001@ue-a.example>;expires=3600",
    ])
    response = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-no-grant-1",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 1 REGISTER", "Expires: 300",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, request),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, response),
    ]))
    registration = report["communication_analysis"]["registration"]["groups"][0]
    transaction = registration["transactions"][0]

    assert transaction["requested_bindings"][0]["requested_expires_seconds"] == 3600
    assert transaction["registrar_expires_header"] == 300
    assert transaction["granted_bindings"] == []
    assert transaction["granted_binding_snapshot_status"] == "contact_list_not_observed"
    assert registration["latest_granted_bindings"] is None



def test_register_single_contact_removal_does_not_mark_entire_aor_unregistered():
    call_id = "register-partial-binding-removal"
    from_header = "From: <sip:1001@ims.example>;tag=ue"
    to_header = "To: <sip:1001@ims.example>"
    request = _sip("REGISTER sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-partial-remove-1",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 4 REGISTER",
        'Contact: <sip:1001@ue-a.example>;expires=0, <sip:1001@ue-b.example>;expires=1800',
    ])
    response = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-partial-remove-1",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 4 REGISTER",
        "Contact: <sip:1001@ue-b.example>;expires=1200",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, request),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, response),
    ]))
    registration = report["communication_analysis"]["registration"]["groups"][0]
    transaction = registration["transactions"][0]

    assert transaction["request_role"] == "contact_removal"
    assert transaction["request_state"] == "contact_removal_observed"
    assert transaction["unregistration_scope"] == "listed_contacts"
    assert [item["requested_action"] for item in transaction["requested_bindings"]] == [
        "remove", "register_or_refresh",
    ]
    assert transaction["granted_bindings"] == [{
        "contact_ref": "contact-002",
        "granted_expires_seconds": 1200,
        "expiry_observed": True,
        "binding_state": "active",
    }]
    assert registration["state"] == "success_observed"
    assert "IMS_REGISTER_UNREGISTER_OBSERVED" not in {
        item["code"] for item in report["communication_analysis"]["diagnostics"]
    }



def test_register_wildcard_contact_with_other_contacts_is_not_full_unregistration():
    call_id = "register-invalid-wildcard-combination"
    from_header = "From: <sip:1001@ims.example>;tag=ue"
    to_header = "To: <sip:1001@ims.example>"
    request = _sip("REGISTER sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-wildcard-invalid-1",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 5 REGISTER",
        "Expires: 0", "Contact: *, <sip:1001@ue-b.example>",
    ])
    response = _sip("SIP/2.0 400 Bad Request", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-wildcard-invalid-1",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 5 REGISTER",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, request),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, response),
    ]))
    registration = report["communication_analysis"]["registration"]["groups"][0]
    transaction = registration["transactions"][0]

    assert transaction["request_state"] == "failure_observed"
    assert transaction["wildcard_contact_valid"] is False
    assert transaction["unregistration_scope"] == "invalid_wildcard_request"
    assert transaction["requested_bindings"][0]["requested_action"] == "invalid_wildcard_combination"
    assert registration["state"] == "failure_observed"
    assert "IMS_REGISTER_UNREGISTER_OBSERVED" not in {
        item["code"] for item in report["communication_analysis"]["diagnostics"]
    }


def test_release_pending_is_not_reported_as_confirmed_release():
    call_id = "call-release-pending"
    invite = _sip("INVITE sip:1002@ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-rel-1",
        "From: <sip:1001@ims.example>;tag=a",
        "To: <sip:1002@ims.example>",
        f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-rel-1",
        "From: <sip:1001@ims.example>;tag=a",
        "To: <sip:1002@ims.example>;tag=b",
        f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ack = _sip("ACK sip:1002@ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-rel-ack",
        "From: <sip:1001@ims.example>;tag=a",
        "To: <sip:1002@ims.example>;tag=b",
        f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    bye = _sip("BYE sip:1002@ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-rel-bye",
        "From: <sip:1001@ims.example>;tag=a",
        "To: <sip:1002@ims.example>;tag=b",
        f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, ok),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, bye),
    ]))
    call = report["communication_analysis"]["calls"]["groups"][0]
    assert call["state"] == "release_pending"
    assert "IMS_CALL_RELEASE_INCOMPLETE" in {
        item["code"] for item in report["communication_analysis"]["diagnostics"]
    }


def test_rtcp_rr_report_block_fields_are_decoded():
    ssrc = 0x01020304
    report_block = (
        ssrc.to_bytes(4, "big")
        + bytes([64])
        + bytes([0, 0, 5])
        + (1234).to_bytes(4, "big")
        + (80).to_bytes(4, "big")
        + (10).to_bytes(4, "big")
        + (20).to_bytes(4, "big")
    )
    rr = bytes([0x81, 201, 0, 7]) + (0x05060708).to_bytes(4, "big") + report_block
    parsed = parse_rtcp_compound(rr)
    assert parsed and parsed["status"] == "candidate"
    block = parsed["packets"][0]["report_blocks"][0]
    assert block["ssrc"] == ssrc
    assert block["fraction_lost"] == 64
    assert block["cumulative_packets_lost"] == 5
    assert block["highest_sequence"] == 1234
    assert block["interarrival_jitter"] == 80
    assert block["report_block_index"] == 0
    assert block["report_block_offset"] == 8
    assert block["report_block_end_offset"] == 32
    assert block["report_block_length"] == 24


def test_rtcp_report_block_fields_are_available_as_absolute_frame_offsets():
    ssrc = 0x01020304
    report_block = (
        ssrc.to_bytes(4, "big")
        + bytes([64])
        + bytes([0, 0, 5])
        + (1234).to_bytes(4, "big")
        + (80).to_bytes(4, "big")
        + (10).to_bytes(4, "big")
        + (20).to_bytes(4, "big")
    )
    rr = bytes([0x81, 201, 0, 7]) + (0x05060708).to_bytes(4, "big") + report_block
    frame = _udp_frame("10.0.0.1", "10.0.0.2", 50001, 50002, rr)
    packet = CapturePacket(1, 1.0, len(frame), len(frame), 276, frame)
    decoded = decode_packet(packet)
    fields = {field.name: field for field in decoded.fields}

    target = fields["RTCP Report Block 1 Report Target SSRC"]
    jitter = fields["RTCP Report Block 1 Interarrival Jitter"]
    assert target.byte_offset == len(frame) - len(rr) + 8
    assert target.value == ssrc
    assert target.raw_hex == ssrc.to_bytes(4, "big").hex(" ").upper()
    assert jitter.byte_offset == len(frame) - len(rr) + 20
    assert jitter.value == 80
    assert jitter.unit == "RTP clock ticks"


def test_diameter_request_without_answer_and_error_result_generate_findings():
    app_id = 16777216
    request = _diameter(app_id, 300, True, 0x10203040, [
        _avp(264, b"icscf.example"), _avp(1, b"private-subscriber"),
    ])
    no_answer_report = analyze_capture(_pcap([
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, request),
    ]))
    no_answer_codes = {
        item["code"] for item in no_answer_report["communication_analysis"]["diagnostics"]
    }
    assert "IMS_DIAMETER_NO_ANSWER" in no_answer_codes
    no_answer_finding = next(
        item for item in no_answer_report["communication_analysis"]["diagnostics"]
        if item["code"] == "IMS_DIAMETER_NO_ANSWER"
    )
    assert no_answer_finding["rule_id"] == "SCTP-DIA-001"
    assert no_answer_finding["knowledge"]["protocols"] == ["Diameter"]
    assert not any(
        item["rule_id"] == "SCTP-REASS-001"
        for item in no_answer_report["communication_analysis"]["diagnostics"]
        if item["code"].startswith("IMS_DIAMETER")
    )

    answer = _diameter(app_id, 300, False, 0x10203040, [
        _avp(268, (5001).to_bytes(4, "big")),
    ])
    error_report = analyze_capture(_pcap([
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, request),
        _sctp_frame("10.0.0.2", "10.0.0.1", 3868, 3868, answer),
    ]))
    error_codes = {
        item["code"] for item in error_report["communication_analysis"]["diagnostics"]
    }
    assert "IMS_DIAMETER_RESULT_FAILURE" in error_codes
    error_finding = next(
        item for item in error_report["communication_analysis"]["diagnostics"]
        if item["code"] == "IMS_DIAMETER_RESULT_FAILURE"
    )
    assert error_finding["rule_id"] == "SCTP-DIA-001"


def test_diameter_malformed_sctp_user_message_maps_to_diameter_rule():
    malformed = bytes([2]) + bytes(19)  # Invalid Diameter version in a complete PPID 46 user message.
    report = analyze_capture(_pcap([
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, malformed),
    ]))
    diagnostics = report["communication_analysis"]["diagnostics"]
    finding = next(
        item for item in diagnostics
        if item["code"] == "IMS_DIAMETER_MESSAGE_INVALID_DIAMETER_USER_MESSAGE"
    )
    assert finding["rule_id"] == "SCTP-DIA-001"
    assert finding["knowledge"]["protocols"] == ["Diameter"]
    assert not any(
        item["code"].startswith("IMS_SCTP_DATA_")
        for item in diagnostics
    )


def test_diameter_informational_result_1001_is_not_reported_as_failure():
    app_id = 16777216
    hop = 0x22334455
    request = _diameter(app_id, 300, True, hop, [])
    answer = _diameter(app_id, 300, False, hop, [
        _avp(268, (1001).to_bytes(4, "big")),
    ])
    report = analyze_capture(_pcap([
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, request),
        _sctp_frame("10.0.0.2", "10.0.0.1", 3868, 3868, answer),
    ]))
    diagnostics = report["communication_analysis"]["diagnostics"]
    codes = {item["code"] for item in diagnostics}
    assert "IMS_DIAMETER_INFORMATIONAL_RESULT" in codes
    assert "IMS_DIAMETER_RESULT_FAILURE" not in codes


def test_diameter_redirect_result_3006_is_not_reported_as_terminal_failure():
    app_id = 16777216
    hop = 0x33445566
    request = _diameter(app_id, 300, True, hop, [])
    answer = _diameter(app_id, 300, False, hop, [
        _avp(268, (3006).to_bytes(4, "big")),
        _avp(292, b"aaa://redirect.example"),
    ])
    report = analyze_capture(_pcap([
        _sctp_frame("10.0.0.1", "10.0.0.2", 3868, 3868, request),
        _sctp_frame("10.0.0.2", "10.0.0.1", 3868, 3868, answer),
    ]))
    diagnostics = report["communication_analysis"]["diagnostics"]
    codes = {item["code"] for item in diagnostics}
    assert "IMS_DIAMETER_REDIRECT_INDICATION" in codes
    assert "IMS_DIAMETER_RESULT_FAILURE" not in codes
    assert "aaa://redirect.example" not in repr(report["communication_analysis"])


def test_diameter_base_avp_names_follow_iana_and_vendor_codes_do_not_alias():
    base = _diameter(16777216, 300, True, 0x44556677, [
        _avp(267, (1).to_bytes(4, "big")),
        _avp(287, (2).to_bytes(4, "big")),
        _avp(292, b"aaa://base-redirect.example"),
        _avp(301, (3).to_bytes(4, "big")),
        _avp(480, (1).to_bytes(4, "big")),
        _avp(483, (1).to_bytes(4, "big")),
        _avp(485, (4).to_bytes(4, "big")),
    ])
    parsed = parse_diameter_message(base)
    assert parsed is not None
    assert [item["name"] for item in parsed["avps"]] == [
        "Firmware-Version", "Accounting-Sub-Session-Id", "Redirect-Host",
        "DRMP", "Accounting-Record-Type", "Accounting-Realtime-Required",
        "Accounting-Record-Number",
    ]

    vendor = _diameter(16777216, 300, True, 0x55667788, [
        _avp(268, (5001).to_bytes(4, "big"), vendor_id=99999),
        _avp(292, b"aaa://vendor-host.example", vendor_id=99999),
    ])
    vendor_parsed = parse_diameter_message(vendor)
    assert vendor_parsed is not None
    assert vendor_parsed["result_codes"] == []
    assert [item["name"] for item in vendor_parsed["avps"]] == ["AVP-268", "AVP-292"]
    assert "aaa://vendor-host.example" not in repr(vendor_parsed)


def test_diameter_3gpp_cx_sh_avps_are_scoped_to_vendor_id_10415():
    message = _diameter(16777216, 300, True, 0x66778899, [
        _avp(600, b"private-visited-network", vendor_id=10415),
        _avp(601, b"private-public-identity", vendor_id=10415),
        _avp(607, (2).to_bytes(4, "big"), vendor_id=10415),
        _avp(700, b"private-sh-identity", vendor_id=10415),
        _avp(703, (0).to_bytes(4, "big"), vendor_id=10415),
        _avp(600, b"private-other-vendor", vendor_id=424242),
    ])
    parsed = parse_diameter_message(message)
    assert parsed is not None
    assert [item["name"] for item in parsed["avps"]] == [
        "Visited-Network-Identifier", "Public-Identity",
        "SIP-Number-Auth-Items", "User-Identity", "Data-Reference", "AVP-600",
    ]
    rendered = repr(parsed)
    for private_value in (
        "private-visited-network", "private-public-identity",
        "private-sh-identity", "private-other-vendor",
    ):
        assert private_value not in rendered


def test_rtp_marker_and_dynamic_payload_type_overlap_is_resolved_by_sdp():
    sdp = _sdp("10.0.0.1", 40000).replace(
        "m=audio 40000 RTP/AVP 0 101",
        "m=audio 40000 RTP/AVP 72",
    ).replace("a=rtpmap:0 PCMU/8000", "a=rtpmap:72 G729/8000")
    invite = _sip("INVITE sip:1002@ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-pt-overlap",
        "From: <sip:1001@ims.example>;tag=caller",
        "To: <sip:1002@ims.example>",
        "Call-ID: pt-overlap-call", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], sdp)
    answer_sdp = _sdp_revision("10.0.0.2", 50000, 20, 1).replace(
        "RTP/AVP 0", "RTP/AVP 72"
    ).replace("a=rtpmap:0 PCMU/8000", "a=rtpmap:72 G729/8000")
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-pt-overlap",
        "From: <sip:1001@ims.example>;tag=caller",
        "To: <sip:1002@ims.example>;tag=callee",
        "Call-ID: pt-overlap-call", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], answer_sdp)
    # Marker=1 and PT=72 make the second RTP octet 200 (the RTCP SR packet type).
    rtp = bytes([0x80, 0xC8]) + struct.pack("!HII", 100, 160, 0x12345678) + b"\x00" * 160
    capture = _pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp),
    ])
    report = analyze_capture(capture)
    media = report["communication_analysis"]["media"]
    assert media["rtp_candidate_packets"] == 1
    assert media["rtp_confirmed_by_sdp_packets"] == 1
    assert media["rtcp_candidate_datagrams"] == 1
    assert media["rtcp_confirmed_by_sdp_datagrams"] == 0
    assert report["packets"][2]["protocol_stack"][-1] == "RTP"
    assert report["packets"][2]["application"]["rtp_confirmed_by_sdp"] is True
    assert report["packets"][2]["application"]["rtcp_confirmed_by_sdp"] is False




def test_sdp_answer_with_extra_media_section_does_not_activate_offer_contracts():
    call_id = "answer-extra-media-section"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_header = "To: <sip:callee@example.invalid>;tag=callee"
    offer_sdp = _sdp_revision("10.0.0.1", 40000, 10, 1)
    answer_sdp = _sdp_revision("10.0.0.2", 50000, 20, 1) + (
        "m=video 51000 RTP/AVP 96\r\n"
        "c=IN IP4 10.0.0.2\r\n"
        "a=mid:video\r\n"
        "a=rtpmap:96 H264/90000\r\n"
    )
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-extra-media",
        from_header, "To: <sip:callee@example.invalid>",
        f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], offer_sdp)
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-extra-media",
        from_header, to_header, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], answer_sdp)
    rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 1, 160, 0x01020304) + b"\x00" * 32

    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp),
    ]))
    communication = report["communication_analysis"]
    sdp = communication["sdp"]

    # RFC 3264 requires the answer to contain the same number of m-lines.
    # An otherwise matching audio line must not be promoted as a valid answer
    # when the answer also contains an unoffered video m-line.
    assert len(sdp["revisions"][-1]["media"]) == 2
    assert any(
        item.get("status") == "answer_media_section_unoffered"
        and item.get("media_index") == 1
        for item in sdp["pending_negotiations"]
    )
    assert sdp["effective_media_contract_count"] == 1
    assert sdp["effective_media_contracts"][0]["active"] is False
    assert sdp["effective_media_contracts"][0]["state"] == "offer_answer_media_section_count_mismatch"
    # Some RTCP datagrams may remain generic RTP candidates until the RTCP
    # parser confirms them; only SDP-confirmed RTP flows are excluded here.
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 0
    assert report["packets"][2]["application"]["rtp_confirmed_by_sdp"] is False
    mismatch_findings = [
        finding for finding in communication["diagnostics"]
        if finding["code"] == "IMS_SDP_MEDIA_SECTION_MISMATCH"
    ]
    assert len(mismatch_findings) == 1
    assert mismatch_findings[0]["severity"] == "warning"
    assert mismatch_findings[0]["standard"] == "RFC 3264; RFC 8866; RFC 3261"
    assert "no corresponding m-line in the offer" in mismatch_findings[0]["detail"]
    assert mismatch_findings[0]["evidence"] == [sdp["revisions"][-1]["frame"]]


def test_sdp_media_no_rtp_finding_uses_frame_order_when_capture_timestamps_are_missing():
    call_id = "sdp-media-no-rtp-missing-time"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"
    branch = "z9hG4bK-sdp-media-no-rtp-missing-time"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 40000))
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.2", 50000))
    frames = [
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
    ]
    packets = [
        decode_packet(CapturePacket(
            index=index,
            timestamp=0.0,
            captured_len=len(frame),
            original_len=len(frame),
            link_type=276,
            data=frame,
            timestamp_available=False,
        ))
        for index, frame in enumerate(frames, start=1)
    ]

    communication = build_communication_report(packets)
    assert communication["chronology"]["source"] == "capture_frame_order_fallback"
    assert communication["chronology"]["timestamp_completeness"] == "partial"
    assert communication["sdp"]["effective_media_contract_count"] == 1
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 0
    finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_MEDIA_RTP_NOT_OBSERVED"
    )
    assert finding["severity"] == "warning"
    assert finding["evidence"] == [1, 2]
    assert any("does not prove" in caveat.lower() for caveat in finding["caveats"])


def test_sdp_offer_without_answer_does_not_confirm_rtp_candidate():
    offer_sdp = _sdp_revision("10.0.0.1", 40000, 10, 1)
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-offer-only",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:callee@example.invalid>",
        "Call-ID: offer-without-answer", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], offer_sdp)
    rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 1, 160, 0x01020304) + b"\x00" * 32
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp),
    ]))
    communication = report["communication_analysis"]
    assert communication["sdp"]["revision_count"] == 1
    assert communication["sdp"]["negotiation_count"] == 0
    assert communication["sdp"]["effective_media_contract_count"] == 0
    assert communication["sdp"]["pending_negotiation_count"] == 1
    sdp_findings = [
        finding for finding in communication["diagnostics"]
        if finding["code"] == "IMS_SDP_OFFER_ANSWER_NOT_OBSERVED"
    ]
    assert len(sdp_findings) == 1
    assert sdp_findings[0]["rule_id"] == "SDP-OA-001"
    assert sdp_findings[0]["knowledge"]["validation_status"] == "synthetic_regression_only"
    assert communication["media"]["rtp_candidate_packets"] == 1
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 0
    assert communication["media"]["rtp_flow_count"] == 0
    assert report["packets"][1]["application"]["rtp_confirmed_by_sdp"] is False

def test_forked_call_group_is_not_released_when_one_tagged_dialog_remains_established():
    call_id = "forked-call-group"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-fork-invite",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ok_one = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-fork-invite",
        from_header, to_base + ";tag=callee-one",
        f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ack_one = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-fork-ack-one",
        from_header, to_base + ";tag=callee-one",
        f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    ok_two = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-fork-invite",
        from_header, to_base + ";tag=callee-two",
        f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ack_two = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-fork-ack-two",
        from_header, to_base + ";tag=callee-two",
        f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    bye_one = _sip("BYE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-fork-bye-one",
        from_header, to_base + ";tag=callee-one",
        f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])
    bye_ok_one = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-fork-bye-one",
        from_header, to_base + ";tag=callee-one",
        f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, ok_one),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack_one),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, ok_two),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack_two),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, bye_one),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, bye_ok_one),
    ]))
    calls = report["communication_analysis"]["calls"]["groups"]
    assert len(calls) == 1
    call = calls[0]
    assert call["dialog_count"] == 2
    assert sorted(dialog["state"] for dialog in call["dialogs"]) == [
        "established_observed", "released_observed"
    ]
    assert call["state"] == "partially_released"
    assert "IMS_CALL_FORK_PARTIALLY_RELEASED" in {
        item["code"] for item in report["communication_analysis"]["diagnostics"]
    }


def test_initial_invite_without_remote_to_tag_is_not_counted_as_dialog():
    call_id = "no-confirmed-dialog-yet"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-no-dialog",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:callee@example.invalid>",
        f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
    ]))
    call = report["communication_analysis"]["calls"]["groups"][0]
    assert call["dialog_count"] == 0
    assert call["state"] == "setup_observed_incomplete"



def test_sip_over_tcp_identical_retransmission_is_not_parsed_twice():
    request = _sip("OPTIONS sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bK-retrans",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:ims.example>",
        "Call-ID: tcp-identical-retransmission",
        "CSeq: 1 OPTIONS",
        'Authorization: Digest username="caller", response="tcp-digest-secret"',
    ])
    client_seq, server_seq = 101, 901
    cut = 64
    first = request[:cut]
    tail = request[cut:]
    frames = [
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, 100, 0, flags=0x02),
        _tcp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, 900, 101, flags=0x12),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, client_seq, server_seq, flags=0x10),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, client_seq, server_seq, first),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, client_seq, server_seq, first),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, client_seq + cut, server_seq, tail),
    ]
    report = analyze_capture(_pcap(frames), filename="sip-tcp-identical-retransmission.pcap")
    tcp_sip = report["communication_analysis"]["tcp_sip"]
    assert tcp_sip["message_count"] == 1
    assert "tcp-digest-secret" not in repr(tcp_sip)
    client_direction = next(item for item in tcp_sip["directions"] if item["direction"] == "10.0.0.1:5060")
    assert client_direction["isn_known"] is True
    assert client_direction["base_method"] == "isn_plus_one"
    assert client_direction["identical_overlap_bytes"] == len(first)
    assert tcp_sip["messages"][0]["frame_indices"]


def test_sip_over_tcp_conflicting_retransmission_is_not_trusted():
    request = _sip("OPTIONS sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bK-conflict",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:ims.example>",
        "Call-ID: tcp-conflicting-retransmission",
        "CSeq: 1 OPTIONS",
    ])
    client_seq, server_seq = 101, 901
    cut = len(request) // 2
    first = request[:cut]
    conflicting = bytearray(first)
    # Change a header byte while preserving the initial SIP method signature.
    conflicting[-1] ^= 0x01
    frames = [
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, 100, 0, flags=0x02),
        _tcp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, 900, 101, flags=0x12),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, client_seq, server_seq, flags=0x10),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, client_seq, server_seq, first),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, client_seq, server_seq, bytes(conflicting)),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, client_seq + cut, server_seq, request[cut:]),
    ]
    report = analyze_capture(_pcap(frames), filename="sip-tcp-conflicting-retransmission.pcap")
    tcp_sip = report["communication_analysis"]["tcp_sip"]
    assert tcp_sip["message_count"] == 0
    assert any(item["status"] == "overlap_conflict" for item in tcp_sip["incomplete_streams"])
    assert "IMS_CALL_SIP_TCP_OVERLAP_CONFLICT" in {
        item["code"] for item in report["communication_analysis"]["diagnostics"]
    }



def test_sip_tcp_flow_tuple_reuse_keeps_connection_generations_separate():
    first_request = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bK-generation-one",
        "From: <sip:caller@example.invalid>;tag=a",
        "To: <sip:callee@example.invalid>",
        "Call-ID: sip-tcp-generation-one",
        "CSeq: 1 INVITE",
    ])
    second_request = _sip("OPTIONS sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bK-generation-two",
        "From: <sip:caller@example.invalid>;tag=b",
        "To: <sip:ims.example>",
        "Call-ID: sip-tcp-generation-two",
        "CSeq: 1 OPTIONS",
    ])
    frames = [
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, 100, 0, flags=0x02),
        _tcp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, 900, 101, flags=0x12),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, 101, 901, flags=0x10),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, 101, 901, first_request[:64]),
        # Same canonical 4-tuple, but a new initial SYN with a different ISN.
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, 50000, 0, flags=0x02),
        _tcp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, 70000, 50001, flags=0x12),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, 50001, 70001, flags=0x10),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, 50001, 70001, second_request),
    ]
    report = analyze_capture(_pcap(frames), filename="sip-tcp-generation-reuse.pcap")
    tcp_sip = report["communication_analysis"]["tcp_sip"]
    assert report["session_count"] == 2
    assert tcp_sip["candidate_connection_count"] == 2
    assert tcp_sip["message_count"] == 1
    assert tcp_sip["messages"][0]["call_id"] == "sip-tcp-generation-two"
    assert any(item["session_id"].endswith("#1") for item in tcp_sip["incomplete_streams"])
    assert not any(item["session_id"].endswith("#2") for item in tcp_sip["incomplete_streams"])


def test_sip_tcp_direction_resource_budget_is_explicit_and_never_parses_partial_bytes(monkeypatch):
    import netparse.communications as communications_module

    monkeypatch.setattr(communications_module, "_MAX_SIP_TCP_DIRECTION_BYTES", 256)
    request = _sip("OPTIONS sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bK-resource",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:ims.example>",
        "Call-ID: tcp-sip-resource-limit",
        "CSeq: 1 OPTIONS",
    ], "x" * 80)
    frames = [
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, 100, 0, flags=0x02),
        _tcp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, 900, 101, flags=0x12),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, 101, 901, flags=0x10),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, 101, 901, request),
    ]
    report = analyze_capture(_pcap(frames), filename="sip-tcp-resource-limit.pcap")
    tcp_sip = report["communication_analysis"]["tcp_sip"]
    assert tcp_sip["message_count"] == 0
    assert tcp_sip["incomplete_streams"][0]["status"] == "resource_limit"
    assert tcp_sip["limits"]["per_direction_bytes"] == 256
    assert "IMS_CALL_SIP_TCP_RESOURCE_LIMIT" in {
        item["code"] for item in report["communication_analysis"]["diagnostics"]
    }



def test_tcp_only_capture_skips_sip_index_and_sctp_reassembly_fast_paths(monkeypatch):
    import netparse.communications as communications_module

    tcp_frame = _tcp_frame(
        "192.0.2.10", "198.51.100.20", 45000, 443,
        seq=1000, ack=0, payload=b"x" * 1200,
    )
    packet = decode_packet(read_capture(_pcap([tcp_frame]))[0])

    def unexpected_stream_reassembly(*args, **kwargs):
        raise AssertionError("TCP-only capture must not enter SIP stream reassembly")

    monkeypatch.setattr(communications_module, "analyze_direction", unexpected_stream_reassembly)
    tcp_sip = communications_module._extract_tcp_sip_messages([packet], [], "full")
    sctp = communications_module._extract_sctp_diameter_messages([packet])

    assert tcp_sip["candidate_connection_count"] == 0
    assert tcp_sip["message_count"] == 0
    assert sctp["association_count"] == 0
    assert sctp["messages"] == []


def test_sip_over_tcp_non_standard_port_is_still_detected_after_fast_path():
    request = _sip("OPTIONS sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/TCP 10.0.0.1:5099;branch=z9hG4bK-nonstandard",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:ims.example>",
        "Call-ID: tcp-nonstandard-port",
        "CSeq: 1 OPTIONS",
    ])
    frames = [
        _tcp_frame("10.0.0.1", "10.0.0.2", 5099, 5081, 100, 0, flags=0x02),
        _tcp_frame("10.0.0.2", "10.0.0.1", 5081, 5099, 900, 101, flags=0x12),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5099, 5081, 101, 901, flags=0x10),
        _tcp_frame("10.0.0.1", "10.0.0.2", 5099, 5081, 101, 901, request),
    ]
    report = analyze_capture(_pcap(frames), filename="sip-tcp-nonstandard-port.pcap")
    assert report["communication_analysis"]["tcp_sip"]["message_count"] == 1
    assert report["communication_analysis"]["tcp_sip"]["messages"][0]["call_id"] == "tcp-nonstandard-port"


def test_sip_stream_framing_rejects_duplicate_and_conflicting_content_length():
    message = _sip("OPTIONS sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/TCP 10.0.0.1;branch=z9hG4bK-cl-duplicate",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:ims.example>",
        "Call-ID: stream-content-length-check",
        "CSeq: 1 OPTIONS",
    ])
    canonical = b"Content-Length: 0\r\n"
    duplicate = message.replace(canonical, canonical + b"l: 0\r\n")
    conflicting = message.replace(canonical, canonical + b"l: 1\r\n")

    duplicate_result = extract_sip_stream_messages(duplicate)
    assert duplicate_result["messages"] == []
    assert duplicate_result["error"] == "SIP stream has duplicate Content-Length headers"
    assert duplicate_result["remainder"] == duplicate
    assert parse_sip_datagram(duplicate)["status"] == "malformed"

    conflict_result = extract_sip_stream_messages(conflicting)
    assert conflict_result["messages"] == []
    assert conflict_result["error"] == "SIP stream has conflicting Content-Length headers"
    assert conflict_result["remainder"] == conflicting
    assert parse_sip_datagram(conflicting)["status"] == "malformed"


def test_sip_via_sent_by_transport_rseq_and_rack_are_structured():
    response = _sip("SIP/2.0 183 Session Progress", [
        "Via: SIP/2.0/UDP [2001:db8::10]:5060;branch=z9hG4bK-reliable",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:callee@example.invalid>;tag=callee",
        "Call-ID: reliable-fields",
        "CSeq: 1 INVITE",
        "Require: 100rel",
        "RSeq: 3456",
    ])
    parsed_response = parse_sip_datagram(response)
    assert parsed_response is not None
    assert parsed_response["via_transport"] == "UDP"
    assert parsed_response["via_sent_by"] == "[2001:db8::10]:5060"
    assert parsed_response["rseq"] == 3456

    prack = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/TCP proxy.example.invalid:5060;branch=z9hG4bK-prack",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:callee@example.invalid>;tag=callee",
        "Call-ID: reliable-fields",
        "CSeq: 2 PRACK",
        "RAck: 3456 1 INVITE",
    ])
    parsed_prack = parse_sip_datagram(prack)
    assert parsed_prack is not None
    assert parsed_prack["via_transport"] == "TCP"
    assert parsed_prack["rack"] == {"rseq": 3456, "cseq": 1, "method": "INVITE"}


def test_sip_transaction_strong_identity_requires_top_via_sent_by():
    strong_call_id = "transaction-strong-identity"
    partial_call_id = "transaction-missing-sent-by"
    shared_from = "From: <sip:operator@example.invalid>;tag=operator"
    service_to = "To: <sip:dispatch@example.invalid>"

    strong_request = _sip("OPTIONS sip:dispatch@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-strong",
        shared_from, service_to, f"Call-ID: {strong_call_id}", "CSeq: 1 OPTIONS",
    ])
    strong_response = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-strong",
        shared_from, "To: <sip:dispatch@example.invalid>;tag=dispatch",
        f"Call-ID: {strong_call_id}", "CSeq: 1 OPTIONS",
    ])
    partial_request = _sip("OPTIONS sip:dispatch@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP ;branch=z9hG4bK-no-sent-by",
        shared_from, service_to, f"Call-ID: {partial_call_id}", "CSeq: 1 OPTIONS",
    ])
    partial_response = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP ;branch=z9hG4bK-no-sent-by",
        shared_from, "To: <sip:dispatch@example.invalid>;tag=dispatch",
        f"Call-ID: {partial_call_id}", "CSeq: 1 OPTIONS",
    ])

    frames = [
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, strong_request),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, strong_response),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, partial_request),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, partial_response),
    ]
    communication = analyze_capture(_pcap(frames))["communication_analysis"]
    transactions = communication["sip"]["transactions"]
    strong = next(item for item in transactions if item["call_id"] == strong_call_id)
    partial = next(item for item in transactions if item["call_id"] == partial_call_id)

    assert strong["via_branch"] == "z9hG4bK-strong"
    assert strong["via_sent_by"] == "10.0.0.1:5060"
    assert strong["correlation_quality"] == "strong"
    assert partial["via_branch"] == "z9hG4bK-no-sent-by"
    assert partial["via_sent_by"] is None
    assert partial["correlation_quality"] == "partial"


def test_sip_transaction_cseq_method_conflict_does_not_cross_match():
    call_id = "transaction-cseq-method-conflict"
    from_header = "From: <sip:operator@example.invalid>;tag=operator"
    to_header = "To: <sip:dispatch@example.invalid>;tag=dispatch"
    shared_via = "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-method-conflict"

    request = _sip("OPTIONS sip:dispatch@example.invalid SIP/2.0", [
        shared_via, from_header, to_header, f"Call-ID: {call_id}", "CSeq: 7 OPTIONS",
    ])
    matching_response = _sip("SIP/2.0 200 OK", [
        shared_via, from_header, to_header, f"Call-ID: {call_id}", "CSeq: 7 OPTIONS",
    ])
    conflicting_response = _sip("SIP/2.0 200 OK", [
        shared_via, from_header, to_header, f"Call-ID: {call_id}", "CSeq: 7 INVITE",
    ])

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, request),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, matching_response),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, conflicting_response),
    ]))["communication_analysis"]
    transactions = communication["sip"]["transactions"]
    options = next(item for item in transactions if item["method"] == "OPTIONS")
    invite = next(item for item in transactions if item["method"] == "INVITE")

    assert options["request_frames"] == [1]
    assert options["response_frames"] == [2]
    assert options["final_response_code"] == 200
    assert invite["request_frames"] == []
    assert invite["response_frames"] == [3]
    # A final status code does not imply that the originating request was captured.
    assert invite["state"] == "response_without_request_observed"


def test_sip_transaction_via_sent_by_conflict_does_not_cross_match():
    call_id = "transaction-sent-by-conflict"
    from_header = "From: <sip:operator@example.invalid>;tag=operator"
    to_header = "To: <sip:dispatch@example.invalid>;tag=dispatch"
    request = _sip("OPTIONS sip:dispatch@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-sent-by-conflict",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 9 OPTIONS",
    ])
    response = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.254:5060;branch=z9hG4bK-sent-by-conflict",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 9 OPTIONS",
    ])

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, request),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, response),
    ]))["communication_analysis"]
    transactions = communication["sip"]["transactions"]
    request_transaction = next(item for item in transactions if item["request_frames"])
    response_transaction = next(item for item in transactions if not item["request_frames"])

    assert request_transaction["via_sent_by"] == "10.0.0.1:5060"
    assert request_transaction["request_frames"] == [1]
    assert request_transaction["response_frames"] == []
    assert request_transaction["state"] == "request_without_response_observed"
    assert response_transaction["via_sent_by"] == "10.0.0.254:5060"
    assert response_transaction["request_frames"] == []
    assert response_transaction["response_frames"] == [2]
    assert response_transaction["state"] == "response_without_request_observed"


def test_register_challenge_retry_then_refresh_failure_is_not_reported_as_success():
    call_id = "register-refresh-lifecycle"
    from_header = "From: <sip:1001@ims.example>;tag=ue"
    to_header = "To: <sip:1001@ims.example>"

    register_initial = _sip("REGISTER sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reg-1",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 REGISTER",
        "Expires: 3600",
    ])
    challenge = _sip("SIP/2.0 401 Unauthorized", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reg-1",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 1 REGISTER",
        'WWW-Authenticate: Digest realm="ims.example", nonce="redacted-test-nonce"',
    ])
    register_authenticated = _sip("REGISTER sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reg-2",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 2 REGISTER", "Expires: 3600",
        'Authorization: Digest username="1001", response="never-return-this"',
    ])
    register_success = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reg-2",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 2 REGISTER",
    ])
    register_refresh = _sip("REGISTER sip:ims.example SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reg-3",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 3 REGISTER", "Expires: 60",
    ])
    refresh_failure = _sip("SIP/2.0 503 Service Unavailable", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reg-3",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 3 REGISTER",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, register_initial),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, challenge),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, register_authenticated),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, register_success),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, register_refresh),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, refresh_failure),
    ]))
    communication = report["communication_analysis"]
    registration = communication["registration"]["groups"][0]
    assert registration["authenticated_retry_observed"] is True
    assert registration["challenge_retry_pairs"][0]["matched"] is True
    assert registration["challenge_retry_pairs"][0]["authenticated_retry_cseq"] == 2
    assert registration["previous_success_observed"] is True
    assert registration["state"] == "refresh_failure_observed"
    assert [item["request_role"] for item in registration["transactions"]] == [
        "initial_or_auth_retry", "initial_or_auth_retry", "refresh",
    ]
    assert registration["transactions"][-1]["final_response_code"] == 503
    registration_finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_REGISTER_NOT_CONFIRMED"
    )
    assert registration_finding["rule_id"] == "SIP-REG-001"
    assert registration_finding["knowledge"]["catalog_version"] == "1.10.0"
    assert registration_finding["knowledge"]["status"] == "active"
    assert registration_finding["knowledge"]["validation_status"] == "synthetic_regression_only"
    assert registration_finding["knowledge"]["business_impact_severity"] == "unknown"
    assert registration_finding["knowledge"]["evidence_completeness"] == "unknown"
    assert "IMS_REGISTER_AUTH_CHALLENGE_HANDLED" not in {
        item["code"] for item in communication["diagnostics"]
    }
    assert "never-return-this" not in repr(communication)


def test_sip_reliable_183_prack_ack_and_dialog_tag_direction_are_correlated():
    call_id = "reliable-183-dialog"
    from_header = "From: <sip:caller@example.invalid>;tag=caller-tag"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee-tag"

    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-invite-183",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    trying = _sip("SIP/2.0 100 Trying", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-invite-183",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ringing = _sip("SIP/2.0 180 Ringing", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-invite-183",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    progress = _sip("SIP/2.0 183 Session Progress", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-invite-183",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 3456",
    ])
    prack = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-prack-183",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "RAck: 3456 1 INVITE",
    ])
    prack_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-prack-183",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
    ])
    invite_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-invite-183",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-ack-183",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])

    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, trying),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, ringing),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, progress),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, prack),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, prack_ok),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, invite_ok),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack),
    ]))
    communication = report["communication_analysis"]
    call = communication["calls"]["groups"][0]
    assert call["provisional_responses"] == [
        {"frame": 2, "timestamp": 1.02, "status_code": 100, "reason": "Trying", "reliable": False, "rseq": None, "sdp_observed": False},
        {"frame": 3, "timestamp": 1.04, "status_code": 180, "reason": "Ringing", "reliable": False, "rseq": None, "sdp_observed": False},
        {"frame": 4, "timestamp": 1.06, "status_code": 183, "reason": "Session Progress", "reliable": True, "rseq": 3456, "sdp_observed": False},
    ]
    sip_messages = {message["frame"]: message for message in communication["sip"]["messages"]}
    assert sip_messages[4]["require_100rel"] is True
    assert sip_messages[4]["rseq"] == 3456
    assert sip_messages[4]["via_branch"] == "z9hG4bK-invite-183"
    assert sip_messages[5]["rack"] == {"rseq": 3456, "cseq": 1, "method": "INVITE"}
    dialog = call["dialogs"][0]
    assert dialog["initiating_tag"] == "caller-tag"
    assert dialog["responding_tag"] == "callee-tag"
    assert dialog["tag_role_source"] == "initial_invite_from_to_tags"
    assert dialog["tag_role_confidence"] == "high"
    assert dialog["state"] == "established_observed"
    assert dialog["reliable_provisional_responses"][0]["state"] == "prack_2xx_observed"
    dialog_timeline = {event["frame"]: event for event in dialog["timeline"]}
    assert dialog_timeline[4]["reliable_100rel"] is True
    assert dialog_timeline[4]["rseq"] == 3456
    assert dialog_timeline[5]["rack"] == {"rseq": 3456, "cseq": 1, "method": "INVITE"}
    call_timeline = {event["frame"]: event for event in call["timeline"]}
    assert call_timeline[4]["dialog_direction"] == "responder_to_initiator"
    assert call_timeline[5]["dialog_direction"] == "initiator_to_responder"
    assert [event["dialog_direction"] for event in dialog["timeline"] if event["message"] in {"INVITE", "SIP/180 Ringing", "SIP/183 Session Progress", "PRACK", "ACK"}] == [
        "initiator_to_responder", "responder_to_initiator", "responder_to_initiator",
        "initiator_to_responder", "initiator_to_responder",
    ]


def test_sip_cancel_200_and_invite_487_are_separate_transactions():
    call_id = "cancel-invite-separation"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"

    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-cancelled-invite",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    cancel = _sip("CANCEL sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-cancelled-invite",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 CANCEL",
    ])
    cancel_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-cancelled-invite",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 CANCEL",
    ])
    invite_487 = _sip("SIP/2.0 487 Request Terminated", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-cancelled-invite",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    non_2xx_ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-cancelled-invite",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, cancel),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, cancel_ok),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, invite_487),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, non_2xx_ack),
    ]))
    communication = report["communication_analysis"]
    call = communication["calls"]["groups"][0]
    assert call["state"] == "cancelled_observed"
    assert call["dialogs"][0]["state"] == "cancelled_observed"
    txs = {(item["method"], item["cseq_number"]): item for item in communication["sip"]["transactions"]}
    assert txs[("CANCEL", 1)]["response_codes"] == [200]
    assert txs[("INVITE", 1)]["response_codes"] == [487]
    assert txs[("INVITE", 1)]["state"] == "final_response_observed"
    diagnostic_codes = {item["code"] for item in communication["diagnostics"]}
    assert "IMS_CALL_CANCELLED_OBSERVED" in diagnostic_codes
    cancelled_finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_CALL_CANCELLED_OBSERVED"
    )
    assert cancelled_finding["rule_id"] == "SIP-REL-001"
    assert "IMS_CALL_SETUP_REJECTED" not in diagnostic_codes
    assert "IMS_CALL_RELEASE_NOT_OBSERVED" not in diagnostic_codes


def test_required_100rel_without_matching_prack_is_reported_not_treated_as_media_success():
    call_id = "reliable-183-no-prack"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_header = "To: <sip:callee@example.invalid>;tag=callee"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-no-prack",
        from_header, "To: <sip:callee@example.invalid>",
        f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    reliable_progress = _sip("SIP/2.0 183 Session Progress", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-no-prack",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 78",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reliable_progress),
    ]))
    communication = report["communication_analysis"]
    call = communication["calls"]["groups"][0]
    assert call["dialogs"][0]["state"] == "session_progress_observed"
    assert call["dialogs"][0]["reliable_provisional_responses"][0]["state"] == "prack_not_observed_in_capture"
    diagnostics = {item["code"] for item in communication["diagnostics"]}
    assert "IMS_CALL_PRACK_NOT_OBSERVED" in diagnostics
    prack_finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_CALL_PRACK_NOT_OBSERVED"
    )
    assert prack_finding["rule_id"] == "SIP-PRACK-001"
    assert prack_finding["knowledge"]["validation_status"] == "synthetic_regression_only"
    assert "IMS_MEDIA_RTP_NOT_OBSERVED" not in diagnostics
    assert communication["sdp"]["revision_count"] == 0
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 0
    assert "IMS_CALL_SETUP_REJECTED" not in diagnostics


def test_100rel_require_comma_list_and_invalid_rseq_are_explicit():
    call_id = "reliable-183-invalid-rseq"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_header = "To: <sip:callee@example.invalid>;tag=callee"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-invalid-rseq",
        from_header, "To: <sip:callee@example.invalid>",
        f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    reliable_progress = _sip("SIP/2.0 183 Session Progress", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-invalid-rseq",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: timer, 100rel", "RSeq: not-a-number",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reliable_progress),
    ]))
    communication = report["communication_analysis"]
    dialog = communication["calls"]["groups"][0]["dialogs"][0]
    assert dialog["reliable_provisional_responses"][0]["state"] == "rseq_missing_or_invalid"
    diagnostics = {item["code"] for item in communication["diagnostics"]}
    assert "IMS_CALL_100REL_RSEQ_INVALID" in diagnostics
    assert "IMS_CALL_PRACK_NOT_OBSERVED" not in diagnostics
    invalid_rseq_finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_CALL_100REL_RSEQ_INVALID"
    )
    assert invalid_rseq_finding["knowledge"]["rule_id"] == "SIP-PRACK-001"
    assert invalid_rseq_finding["knowledge"]["validation_status"] == "synthetic_regression_only"


def test_ims_knowledge_catalog_has_twenty_two_unique_versioned_rules_and_clear_active_scope():
    from netparse.knowledge import get_ims_rule_catalog

    catalog = get_ims_rule_catalog()
    rules = catalog["rules"]
    identifiers = [rule["id"] for rule in rules]
    assert catalog["catalog_id"] == "wired_dispatch_ims"
    assert catalog["catalog_version"] == "1.10.0"
    assert len(rules) == 22
    assert len(set(identifiers)) == len(identifiers)
    assert all(isinstance(rule["version"], int) and rule["version"] >= 1 for rule in rules)
    versions = {rule["id"]: rule["version"] for rule in rules}
    assert versions["SDP-OA-001"] == 2
    assert versions["SDP-MEDIA-001"] == 2
    assert versions["RTP-FLOW-001"] == 2
    assert versions["SCTP-DIA-001"] == 2
    assert all(
        rule["version"] == 1
        for rule in rules
        if rule["id"] not in {"SDP-OA-001", "SDP-MEDIA-001", "RTP-FLOW-001", "SCTP-DIA-001"}
    )
    active = {rule["id"] for rule in rules if rule["status"] == "active"}
    assert {
        "TCP-STREAM-001",
        "SIP-REG-001",
        "SIP-CALL-001",
        "SIP-PRACK-001",
        "SIP-REL-001",
        "SIP-SESSION-001",
        "RTP-FLOW-001",
        "RTP-MATCH-001",
        "SCTP-DIA-001",
        "SCTP-REASS-001",
    } <= active
    assert active == {
        "TCP-STREAM-001", "SIP-REG-001", "SIP-CALL-001", "SIP-PRACK-001",
        "SIP-REL-001", "SIP-SESSION-001", "SDP-OA-001", "SDP-MEDIA-001",
        "RTP-FLOW-001", "RTP-SEQ-001", "RTCP-RPT-001", "SCTP-DIA-001",
        "SCTP-REASS-001", "RTP-MATCH-001",
    }
    planned = {rule["id"]: rule for rule in rules if rule["status"] == "planned"}
    assert len(active) == 14
    assert len(planned) == 8
    assert {"SIP-RESP-001", "SDP-PORT0-001", "DIA-AVP-001", "RTP-EPOCH-001"} <= set(planned)
    rules_by_id = {rule["id"]: rule for rule in rules}
    assert rules_by_id["SCTP-REASS-001"]["code_prefixes"] == ["IMS_SCTP_DATA_"]
    assert "code_prefixes" not in rules_by_id["SCTP-DIA-001"]
    assert rules_by_id["SCTP-DIA-001"]["protocols"] == ["Diameter"]
    assert all(planned[rid]["validation_status"] == "draft" for rid in (
        "SIP-RESP-001", "SDP-PORT0-001", "DIA-AVP-001", "RTP-EPOCH-001"
    ))
    assert catalog["impact_model"]["default_business_severity"] == "unknown"
    assert catalog["impact_model"]["default_evidence_completeness"] == "unknown"


def test_sdp_reinvite_effective_interval_maps_rtp_before_and_after_revision():
    call_id = "sdp-effective-reinvite"
    from_header = "From: <sip:caller@example.invalid>;tag=caller-tag"
    to_header = "To: <sip:callee@example.invalid>;tag=callee-tag"

    invite_v1 = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-invite-v1",
        from_header, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    answer_v1 = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-invite-v1",
        from_header, to_header, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    ack_v1 = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-ack-v1",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])

    reinvite_v2 = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reinvite-v2",
        from_header, to_header, f"Call-ID: {call_id}",
        "CSeq: 2 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 41000, 10, 2))
    answer_v2 = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reinvite-v2",
        from_header, to_header, f"Call-ID: {call_id}",
        "CSeq: 2 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 51000, 20, 2))
    ack_v2 = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-ack-v2",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 2 ACK",
    ])

    def rtp(seq: int, ssrc: int) -> bytes:
        return bytes([0x80, 0x00]) + struct.pack("!HII", seq, seq * 160, ssrc) + (b"\x00" * 40)

    frames = [
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite_v1),       # 1
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer_v1),       # 2
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack_v1),          # 3
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp(100, 0x11111111)),  # 4 old active
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, reinvite_v2),     # 5 offer only
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp(101, 0x11111111)),  # 6 old still active
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer_v2),       # 7 new contract effective
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp(102, 0x11111111)),  # 8 stale endpoint
        _udp_frame("10.0.0.1", "10.0.0.2", 41000, 51000, rtp(200, 0x22222222)),  # 9 new endpoint
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack_v2),          # 10
    ]
    report = analyze_capture(_pcap(frames), filename="sdp-effective-reinvite.pcap")
    communication = report["communication_analysis"]
    sdp = communication["sdp"]

    assert sdp["revision_count"] == 4
    assert sdp["negotiation_count"] == 2
    assert sdp["effective_media_contract_count"] == 2
    assert sdp["pending_negotiation_count"] == 0

    first, second = sdp["effective_media_contracts"]
    assert first["offer_frame"] == 1 and first["answer_frame"] == 2
    assert first["offer_origin_session_id"] == "10"
    assert first["offer_origin_version"] == "1"
    assert first["answer_origin_session_id"] == "20"
    assert first["answer_origin_version"] == "1"
    assert first["effective_from"] == 1.02
    assert first["effective_until"] == 1.12
    assert first["rtp_endpoints"] == [("10.0.0.1", 40000), ("10.0.0.2", 50000)]

    assert second["offer_frame"] == 5 and second["answer_frame"] == 7
    assert second["offer_origin_version"] == "2"
    assert second["answer_origin_version"] == "2"
    assert second["effective_from"] == 1.12
    assert second["effective_until"] is None
    assert second["rtp_endpoints"] == [("10.0.0.1", 41000), ("10.0.0.2", 51000)]

    assert communication["media"]["rtp_candidate_packets"] == 4
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 3
    assert communication["media"]["rtp_flow_count"] == 2
    flow_by_negotiation = {flow["negotiation_id"]: flow for flow in communication["media"]["rtp_flows"]}
    assert len(flow_by_negotiation) == 2
    old_flow = flow_by_negotiation[first["negotiation_id"]]
    new_flow = flow_by_negotiation[second["negotiation_id"]]
    assert old_flow["evidence_frames"] == [4, 6]
    assert new_flow["evidence_frames"] == [9]
    assert old_flow["media_match"]["effective_until"] == 1.12
    assert new_flow["media_match"]["effective_from"] == 1.12

    # B3-2 keeps a distinct observation-scoped MediaLeg/epoch for each
    # accepted SDP negotiation; re-INVITE never silently merges old/new media.
    legs_by_offer_frame = {
        leg["negotiation"]["offer_frame"]: leg
        for leg in communication["media"]["media_legs"]
    }
    assert communication["media"]["media_leg_count"] == 2
    assert set(legs_by_offer_frame) == {1, 5}
    old_leg, new_leg = legs_by_offer_frame[1], legs_by_offer_frame[5]
    assert old_leg["media_epoch_id"] != new_leg["media_epoch_id"]
    assert old_leg["media_leg_id"] != new_leg["media_leg_id"]
    assert old_leg["packet_count"] == 2
    assert new_leg["packet_count"] == 1
    assert old_leg["negotiation"]["effective_until"] == 1.12
    assert new_leg["negotiation"]["effective_from"] == 1.12


def test_media_only_rtp_candidates_are_visible_without_fabricating_sdp_association():
    def rtp(sequence: int) -> bytes:
        return bytes([0x80, 0x00]) + struct.pack(
            "!HII", sequence, sequence * 160, 0xAABBCCDD
        ) + (b"\x00" * 40)

    report = analyze_capture(_pcap([
        _udp_frame("192.0.2.10", "192.0.2.20", 41000, 51000, rtp(100)),
        _udp_frame("192.0.2.10", "192.0.2.20", 41000, 51000, rtp(102)),
        _udp_frame("192.0.2.10", "192.0.2.20", 41000, 51000, rtp(104)),
    ]), filename="rtp-media-only-no-sip.pcap")
    media = report["communication_analysis"]["media"]

    assert media["rtp_candidate_packets"] == 3
    assert media["rtp_confirmed_by_sdp_packets"] == 0
    assert media["rtp_flow_count"] == 0
    assert media["rtp_unlinked_candidate_flow_count"] == 1
    flow = media["rtp_unlinked_candidate_flows"][0]
    assert flow["classification"] == "unlinked_rtp_candidate"
    assert flow["sdp_match_status"] == "no_effective_sdp_contract_at_packet_time"
    assert flow["src_ip"] == "192.0.2.10"
    assert flow["dst_ip"] == "192.0.2.20"
    assert flow["ssrc"] == 0xAABBCCDD
    assert flow["payload_type"] == 0
    assert flow["codec"] is None
    assert "call_id" not in flow
    assert flow["packet_count"] == 3
    assert flow["sequence_gap_candidates"] == 2
    assert flow["evidence_frames"] == [1, 2, 3]
    assert any("not confirmed as call media" in item for item in media["quality_limitations"])
    unlinked_finding = next(
        item for item in report["communication_analysis"]["diagnostics"]
        if item["code"] == "IMS_MEDIA_RTP_UNLINKED_CANDIDATE"
    )
    assert unlinked_finding["knowledge"]["rule_id"] == "RTP-FLOW-001"
    assert unlinked_finding["knowledge"]["validation_status"] == "synthetic_regression_only"


def test_rtcp_reporter_and_target_ssrc_are_separate_and_unobserved_target_is_not_loss():
    call_id = "rtcp-target-not-in-capture"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-rtcp-target",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 40000))
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-rtcp-target",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.2", 50000))

    rtp_ssrc = 0x11111111
    rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, rtp_ssrc) + (b"\x00" * 40)
    reporter_ssrc = 0x22222222
    target_ssrc = 0x33333333  # Deliberately not observed as an RTP source.
    report_block = (
        target_ssrc.to_bytes(4, "big")
        + bytes([128])
        + bytes([0, 0, 3])
        + (100).to_bytes(4, "big")
        + (80).to_bytes(4, "big")
        + (1).to_bytes(4, "big")
        + (2).to_bytes(4, "big")
    )
    rr = bytes([0x81, 201, 0, 7]) + reporter_ssrc.to_bytes(4, "big") + report_block

    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp),
        _udp_frame("10.0.0.2", "10.0.0.1", 50001, 40001, rr),
    ]))
    communication = report["communication_analysis"]
    media = communication["media"]

    assert media["rtp_confirmed_by_sdp_packets"] == 1
    assert media["rtcp_confirmed_by_sdp_datagrams"] == 1
    rr_block = media["confirmed_receiver_report_blocks"][0]
    assert rr_block["reporter_ssrc"] == reporter_ssrc
    assert rr_block["report_target_ssrc"] == target_ssrc
    assert rr_block["reporter_side"] == "answerer"
    assert rr_block["reported_stream_count"] == 0
    assert rr_block["reported_stream_direction"] == "target_stream_not_observed"
    assert rr_block["interarrival_jitter_ticks"] == 80
    assert rr_block["interarrival_jitter_ms"] == 10.0

    finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_MEDIA_RTCP_REPORT_TARGET_NOT_OBSERVED"
    )
    assert finding["severity"] == "info"
    assert finding["confidence"] == "low"
    assert finding["knowledge"]["rule_id"] == "RTCP-RPT-001"
    assert finding["knowledge"]["validation_status"] == "synthetic_regression_only"
    assert "not proof" in " ".join(finding["caveats"]).lower()


def test_sdp_answer_without_common_payload_type_does_not_activate_media():
    offer_sdp = _sdp_revision("10.0.0.1", 40000, 10, 1)
    answer_sdp = _sdp_revision("10.0.0.2", 50000, 20, 1).replace(
        "RTP/AVP 0", "RTP/AVP 8"
    ).replace("a=rtpmap:0 PCMU/8000", "a=rtpmap:8 PCMA/8000")
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-no-codec",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:callee@example.invalid>",
        "Call-ID: no-common-codec", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], offer_sdp)
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-no-codec",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:callee@example.invalid>;tag=callee",
        "Call-ID: no-common-codec", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], answer_sdp)
    rtp = bytes([0x80, 0x08]) + struct.pack("!HII", 10, 160, 0x01020304) + b"\x00" * 32
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp),
    ]))
    communication = report["communication_analysis"]
    contracts = communication["sdp"]["effective_media_contracts"]
    assert len(contracts) == 1
    assert contracts[0]["state"] == "no_common_payload_type"
    assert contracts[0]["active"] is False
    assert contracts[0]["payload_types"] == []
    incompatible = [
        finding for finding in communication["diagnostics"]
        if finding["code"] == "IMS_SDP_OFFER_ANSWER_INCOMPATIBLE"
    ]
    assert len(incompatible) == 1
    assert incompatible[0]["rule_id"] == "SDP-OA-001"
    assert incompatible[0]["knowledge"]["status"] == "active"
    assert communication["media"]["rtp_candidate_packets"] == 1
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 0
    assert communication["media"]["rtp_flow_count"] == 0


def test_non_2xx_invite_ack_uses_original_branch_and_is_distinct_from_2xx_ack():
    call_id = "non-2xx-ack-lifecycle"
    branch = "z9hG4bK-non2xx"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 7 INVITE",
    ])
    busy = _sip("SIP/2.0 486 Busy Here", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 7 INVITE",
    ])
    non_2xx_ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 7 ACK",
    ])

    def analyze(include_ack: bool):
        frames = [
            _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
            _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, busy),
        ]
        if include_ack:
            frames.append(_udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, non_2xx_ack))
        return analyze_capture(_pcap(frames))

    with_ack = analyze(include_ack=True)["communication_analysis"]
    dialog = with_ack["calls"]["groups"][0]["dialogs"][0]
    assert dialog["state"] == "failed_or_rejected_observed"
    assert dialog["non_2xx_ack"]["status"] == "ack_observed"
    assert dialog["non_2xx_ack"]["final_response_frames"] == [2]
    assert dialog["non_2xx_ack"]["ack_frames"] == [3]
    assert "IMS_CALL_NON_2XX_ACK_NOT_OBSERVED" not in {
        item["code"] for item in with_ack["diagnostics"]
    }

    without_ack = analyze(include_ack=False)["communication_analysis"]
    dialog_missing = without_ack["calls"]["groups"][0]["dialogs"][0]
    assert dialog_missing["non_2xx_ack"]["status"] == "ack_not_observed"
    assert dialog_missing["non_2xx_ack"]["missing_response_frames"] == [2]
    finding = next(
        item for item in without_ack["diagnostics"]
        if item["code"] == "IMS_CALL_NON_2XX_ACK_NOT_OBSERVED"
    )
    assert finding["severity"] == "warning"
    assert finding["confidence"] == "medium"
    assert finding["knowledge"]["rule_id"] == "SIP-CALL-001"
    assert finding["knowledge"]["validation_status"] == "synthetic_regression_only"


def test_2xx_style_new_branch_ack_does_not_satisfy_non_2xx_invite_ack():
    call_id = "non-2xx-ack-wrong-branch"
    invite_branch = "z9hG4bK-original-invite"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_tagged = "To: <sip:callee@example.invalid>;tag=callee"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        from_header, "To: <sip:callee@example.invalid>",
        f"Call-ID: {call_id}", "CSeq: 9 INVITE",
    ])
    rejected = _sip("SIP/2.0 486 Busy Here", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 9 INVITE",
    ])
    # This resembles an ACK generated with a fresh 2xx Dialog transaction branch.
    wrong_ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-new-dialog-ack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 9 ACK",
    ])
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, rejected),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, wrong_ack),
    ]))
    communication = report["communication_analysis"]
    dialog = communication["calls"]["groups"][0]["dialogs"][0]
    assert dialog["non_2xx_ack"]["status"] == "ack_not_observed"
    assert dialog["non_2xx_ack"]["missing_response_frames"] == [2]
    assert "IMS_CALL_NON_2XX_ACK_NOT_OBSERVED" in {
        item["code"] for item in communication["diagnostics"]
    }


def test_rtp_sequence_anomaly_rule_uses_per_flow_threshold_and_capture_caveats():
    def build_report(call_id: str, sequences: list[int]):
        from_header = "From: <sip:caller@example.invalid>;tag=caller"
        to_base = "To: <sip:callee@example.invalid>"
        to_tagged = to_base + ";tag=callee"
        branch = "z9hG4bK-rtp-sequence-" + call_id
        invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
            f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
            from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
            "Content-Type: application/sdp",
        ], _sdp("10.0.0.1", 40000))
        answer = _sip("SIP/2.0 200 OK", [
            f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
            from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
            "Content-Type: application/sdp",
        ], _sdp("10.0.0.2", 50000))
        frames = [
            _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
            _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        ]
        for sequence in sequences:
            payload = bytes([0x80, 0x00]) + struct.pack(
                "!HII", sequence, sequence * 160, 0xAABBCCDD
            ) + (b"\x00" * 40)
            frames.append(_udp_frame(
                "10.0.0.1", "10.0.0.2", 40000, 50000, payload
            ))
        return analyze_capture(_pcap(frames))

    anomalous = build_report(
        "rtp-seq-anomaly",
        [100, 103, 104, 102, 106, 106, 109, 110, 107, 111, 112],
    )
    communication = anomalous["communication_analysis"]
    flow = next(
        flow for flow in communication["media"]["rtp_flows"]
        if flow["ssrc"] == 0xAABBCCDD
    )
    assert flow["packet_count"] == 11
    assert flow["sequence_gap_candidates"] == 3
    assert flow["duplicate_sequence_candidates"] == 1
    assert flow["out_of_order_candidates"] == 2
    finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_MEDIA_RTP_SEQUENCE_ANOMALY_CANDIDATE"
    )
    assert finding["severity"] == "info"
    assert finding["confidence"] == "low"
    assert finding["metrics"]["ssrc"] == 0xAABBCCDD
    assert finding["metrics"]["payload_type"] == 0
    assert finding["knowledge"]["rule_id"] == "RTP-SEQ-001"
    assert finding["knowledge"]["validation_status"] == "synthetic_regression_only"
    assert "not proof" in " ".join(finding["caveats"]).lower()

    clean = build_report("rtp-seq-clean", list(range(200, 211)))
    assert "IMS_MEDIA_RTP_SEQUENCE_ANOMALY_CANDIDATE" not in {
        item["code"] for item in clean["communication_analysis"]["diagnostics"]
    }


def test_sdp_media_rule_reports_rtp_not_observed_with_evidence_and_capture_caveat():
    call_id = "sdp-media-no-rtp"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"
    branch = "z9hG4bK-sdp-media-no-rtp"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 40000))
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.2", 50000))
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
    ]))
    communication = report["communication_analysis"]
    media = communication["media"]
    assert media["rtp_confirmed_by_sdp_packets"] == 0
    finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_MEDIA_RTP_NOT_OBSERVED"
    )
    assert finding["severity"] == "warning"
    assert finding["knowledge"]["rule_id"] == "SDP-MEDIA-001"
    assert finding["knowledge"]["validation_status"] == "synthetic_regression_only"
    assert finding["evidence"] == [1, 2]
    assert any("does not prove" in caveat.lower() for caveat in finding["caveats"])


def test_ims_rule_catalog_diagnostic_codes_have_one_owner():
    catalog = get_ims_rule_catalog()
    owners = {}
    duplicates = {}
    for rule in catalog.get("rules", []):
        for code in rule.get("diagnostic_codes", []):
            if code in owners:
                duplicates.setdefault(code, [owners[code]]).append(rule["id"])
            else:
                owners[code] = rule["id"]
    assert not duplicates, f"diagnostic codes must have exactly one owning rule: {duplicates}"

    prefix_owners = {}
    duplicate_prefixes = {}
    for rule in catalog.get("rules", []):
        for prefix in rule.get("code_prefixes", []):
            if prefix in prefix_owners:
                duplicate_prefixes.setdefault(prefix, [prefix_owners[prefix]]).append(rule["id"])
            else:
                prefix_owners[prefix] = rule["id"]
    assert not duplicate_prefixes, f"diagnostic prefixes must have one owner: {duplicate_prefixes}"
    for code, owner in owners.items():
        for prefix, prefix_owner in prefix_owners.items():
            if code.startswith(prefix):
                assert owner == prefix_owner, f"{code} overlaps prefix {prefix} owned by {prefix_owner}"
    assert prefix_owners["IMS_SCTP_DATA_"] == "SCTP-REASS-001"
    assert owners["IMS_DIAMETER_MESSAGE_INVALID_DIAMETER_USER_MESSAGE"] == "SCTP-DIA-001"


def test_sdp_delayed_offer_in_invite_2xx_is_answered_in_ack_and_activates_at_ack():
    call_id = "delayed-offer-200-ack"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"

    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-delayed-200",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    late_offer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-delayed-200",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    ack_answer = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-delayed-200-ack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 ACK",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, 0x11111111) + (b"\x00" * 40)

    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, late_offer),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack_answer),
        _udp_frame("10.0.0.2", "10.0.0.1", 50000, 40000, rtp),
    ]))
    communication = report["communication_analysis"]
    sdp = communication["sdp"]

    assert sdp["revision_count"] == 2
    assert sdp["negotiation_count"] == 1
    assert sdp["pending_negotiation_count"] == 0
    assert sdp["effective_media_contract_count"] == 1
    negotiation = sdp["negotiations"][0]
    contract = sdp["effective_media_contracts"][0]
    assert negotiation["exchange_type"] == "delayed_offer_2xx_ack"
    assert negotiation["offer_message_type"] == "response"
    assert negotiation["answer_message_type"] == "request"
    assert negotiation["offer_frame"] == 2
    assert negotiation["answer_frame"] == 3
    assert negotiation["offerer_tag"] == "callee"
    assert negotiation["answerer_tag"] == "caller"
    assert negotiation["early_media"] is False
    assert contract["effective_from"] == 1.04
    assert contract["active"] is True
    assert contract["offerer_tag"] == "callee"
    assert contract["answerer_tag"] == "caller"
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 1
    dialog = communication["calls"]["groups"][0]["dialogs"][0]
    assert dialog["early_media"]["state"] == "not_observed"


def test_sdp_delayed_offer_in_reliable_183_is_answered_in_prack_and_marks_early_media():
    call_id = "delayed-offer-183-prack"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"

    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-delayed-183",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    early_offer = _sip("SIP/2.0 183 Session Progress", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-delayed-183",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 77", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    prack_answer = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-delayed-183-prack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "RAck: 77 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    prack_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-delayed-183-prack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
    ])
    rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, 0x22222222) + (b"\x00" * 40)

    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, early_offer),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, prack_answer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, prack_ok),
        _udp_frame("10.0.0.2", "10.0.0.1", 50000, 40000, rtp),
    ]))
    communication = report["communication_analysis"]
    sdp = communication["sdp"]

    assert sdp["revision_count"] == 2
    assert sdp["negotiation_count"] == 1
    assert sdp["pending_negotiation_count"] == 0
    assert sdp["effective_media_contract_count"] == 1
    negotiation = sdp["negotiations"][0]
    contract = sdp["effective_media_contracts"][0]
    assert negotiation["exchange_type"] == "delayed_offer_reliable_provisional_prack"
    assert negotiation["offer_frame"] == 2
    assert negotiation["answer_frame"] == 3
    assert negotiation["offerer_tag"] == "callee"
    assert negotiation["answerer_tag"] == "caller"
    assert negotiation["early_media"] is True
    assert contract["effective_from"] == 1.04
    assert contract["active"] is True
    assert contract["early_media"] is True
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 1

    dialog = communication["calls"]["groups"][0]["dialogs"][0]
    assert dialog["early_media"]["state"] == "early_media_active"
    assert dialog["early_media"]["offer_frames"] == [2]
    assert dialog["early_media"]["answer_frames"] == [3]
    reliable = dialog["reliable_provisional_responses"][0]
    assert reliable["state"] == "prack_2xx_observed"
    assert reliable["sdp_offer_frame"] == 2
    assert reliable["sdp_answer_frame"] == 3
    assert reliable["sdp_answer_state"] == "answer_in_prack_observed"


def test_sdp_delayed_offer_in_reliable_183_rejects_wrong_rack_without_media_activation():
    call_id = "delayed-offer-wrong-rack"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_tagged = "To: <sip:callee@example.invalid>;tag=callee"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-wrong-rack",
        from_header, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE",
    ])
    early_offer = _sip("SIP/2.0 183 Session Progress", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-wrong-rack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 77", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    wrong_prack = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-wrong-rack-prack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "RAck: 78 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))

    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, early_offer),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, wrong_prack),
    ]))
    communication = report["communication_analysis"]

    assert communication["sdp"]["effective_media_contract_count"] == 0
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 0
    assert any(item["status"] == "late_offer_answer_pending_prack"
               for item in communication["sdp"]["pending_negotiations"])
    diagnostic_codes = {item["code"] for item in communication["diagnostics"]}
    assert "IMS_CALL_PRACK_RACK_UNMATCHED" in diagnostic_codes
    assert "IMS_SDP_OFFER_ANSWER_NOT_OBSERVED" in diagnostic_codes


def test_sdp_delayed_offer_2xx_ack_requires_exact_dialog_tags():
    call_id = "delayed-offer-wrong-ack-dialog"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_offer = "To: <sip:callee@example.invalid>;tag=callee-a"
    to_wrong_ack = "To: <sip:callee@example.invalid>;tag=callee-b"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-wrong-ack-dialog",
        from_header, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE",
    ])
    late_offer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-wrong-ack-dialog",
        from_header, to_offer, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    wrong_ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-wrong-ack-dialog-ack",
        from_header, to_wrong_ack, f"Call-ID: {call_id}", "CSeq: 1 ACK",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))

    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, late_offer),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, wrong_ack),
    ]))
    communication = report["communication_analysis"]

    assert communication["sdp"]["effective_media_contract_count"] == 0
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 0
    pending = communication["sdp"]["pending_negotiations"]
    assert any(item["status"] == "late_offer_answer_pending_ack" for item in pending)
    assert any(item["status"] == "answer_without_matching_delayed_offer" for item in pending)


def test_sdp_delayed_offer_retransmitted_reliable_183_reuses_one_prack_negotiation():
    call_id = "delayed-offer-183-retransmit"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-delayed-183-retransmit",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    reliable_offer = _sip("SIP/2.0 183 Session Progress", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-delayed-183-retransmit",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 88", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    prack_answer = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-delayed-183-retransmit-prack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "RAck: 88 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    prack_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-delayed-183-retransmit-prack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
    ])

    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reliable_offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reliable_offer),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, prack_answer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, prack_ok),
    ]))
    communication = report["communication_analysis"]
    sdp = communication["sdp"]

    assert sdp["revision_count"] == 3
    assert sdp["negotiation_count"] == 1
    assert sdp["pending_negotiation_count"] == 0
    assert sdp["effective_media_contract_count"] == 1
    negotiation = sdp["negotiations"][0]
    assert negotiation["offer_frame"] == 2
    assert negotiation["answer_frame"] == 4
    assert negotiation["offer_rseq"] == 88

    dialog = communication["calls"]["groups"][0]["dialogs"][0]
    assert dialog["early_media"]["state"] == "early_media_active"
    assert dialog["early_media"]["offer_frames"] == [2]
    assert dialog["early_media"]["answer_frames"] == [4]
    reliable = dialog["reliable_provisional_responses"]
    assert len(reliable) == 2
    assert all(item["state"] == "prack_2xx_observed" for item in reliable)
    assert all(item["sdp_answer_state"] == "answer_in_prack_observed" for item in reliable)
    assert {item["sdp_negotiation_id"] for item in reliable} == {negotiation["negotiation_id"]}
    assert {item["sdp_offer_frame"] for item in reliable} == {2}
    assert {item["sdp_answer_frame"] for item in reliable} == {4}


def test_sdp_delayed_offer_rejects_ack_and_prack_with_reversed_dialog_tag_roles():
    # 2xx INVITE response is From=caller / To=callee, so the 2xx ACK must
    # preserve those roles. A reversed pair is not the same Dialog direction.
    ack_call = "delayed-offer-reversed-ack-tags"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    invite_ack = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reversed-ack",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {ack_call}",
        "CSeq: 1 INVITE",
    ])
    offer_200 = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reversed-ack",
        caller, callee, f"Call-ID: {ack_call}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    reversed_ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bK-reversed-ack-ack",
        "From: <sip:callee@example.invalid>;tag=callee",
        "To: <sip:caller@example.invalid>;tag=caller",
        f"Call-ID: {ack_call}", "CSeq: 1 ACK", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    ack_report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite_ack),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, offer_200),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reversed_ack),
    ]))["communication_analysis"]
    assert ack_report["sdp"]["effective_media_contract_count"] == 0
    assert ack_report["media"]["rtp_confirmed_by_sdp_packets"] == 0
    assert any(item["status"] == "late_offer_answer_pending_ack"
               for item in ack_report["sdp"]["pending_negotiations"])

    # A reliable provisional response and its PRACK must preserve the same
    # From/To tag roles, even when RAck itself is otherwise valid.
    prack_call = "delayed-offer-reversed-prack-tags"
    invite_prack = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reversed-prack",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {prack_call}",
        "CSeq: 1 INVITE",
    ])
    offer_183 = _sip("SIP/2.0 183 Session Progress", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reversed-prack",
        caller, callee, f"Call-ID: {prack_call}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 91", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    reversed_prack = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bK-reversed-prack-prack",
        "From: <sip:callee@example.invalid>;tag=callee",
        "To: <sip:caller@example.invalid>;tag=caller",
        f"Call-ID: {prack_call}", "CSeq: 2 PRACK", "RAck: 91 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    prack_report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite_prack),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, offer_183),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reversed_prack),
    ]))["communication_analysis"]
    assert prack_report["sdp"]["effective_media_contract_count"] == 0
    assert prack_report["media"]["rtp_confirmed_by_sdp_packets"] == 0
    assert any(item["status"] == "late_offer_answer_pending_prack"
               for item in prack_report["sdp"]["pending_negotiations"])


def test_rfc6337_pattern5_prack_offer_is_answered_in_200_prack_and_updates_early_media():
    call_id = "rfc6337-pattern5-prack-offer"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    invite_branch = "z9hG4bK-pattern5-invite"
    prack_branch = "z9hG4bK-pattern5-prack"

    invite_offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    reliable_answer = _sip("SIP/2.0 183 Session Progress", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 77", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    prack_offer = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={prack_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "RAck: 77 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 41000, 30, 2))
    prack_answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={prack_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 51000, 40, 2))
    invite_ok = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-pattern5-ack",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, 0x55555555) + (b"\x00" * 40)

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite_offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reliable_answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, prack_offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, prack_answer),
        _udp_frame("10.0.0.2", "10.0.0.1", 51000, 41000, rtp),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, invite_ok),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack),
    ]))["communication_analysis"]
    negotiations = communication["sdp"]["negotiations"]
    invite_exchange = next(item for item in negotiations
                           if item["exchange_type"] == "invite_offer_reliable_provisional_answer")
    pattern5 = next(item for item in negotiations
                    if item["exchange_type"] == "pattern_5_prack_offer_200_prack_answer")

    assert invite_exchange["offer_frame"] == 1
    assert invite_exchange["answer_frame"] == 2
    assert invite_exchange["early_media"] is True
    assert pattern5["offer_frame"] == 3
    assert pattern5["answer_frame"] == 4
    assert pattern5["early_media"] is True
    assert pattern5["triggering_reliable_response_frame"] == 2
    assert pattern5["triggering_rseq"] == 77
    assert pattern5["prior_invite_negotiation_id"] == invite_exchange["negotiation_id"]

    contracts = communication["sdp"]["effective_media_contracts"]
    assert len(contracts) == 2
    assert contracts[0]["effective_from"] == 1.02
    assert contracts[0]["effective_until"] == 1.06
    assert contracts[1]["effective_from"] == 1.06
    assert contracts[1]["active"] is True
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 1

    dialog = communication["calls"]["groups"][0]["dialogs"][0]
    reliable = dialog["reliable_provisional_responses"][0]
    assert reliable["sdp_message_role"] == "answer"
    assert reliable["sdp_answer_observed"] is True
    assert reliable["sdp_offer_observed"] is False
    assert reliable["prack_offer_frame"] == 3
    assert reliable["prack_offer_answer_frame"] == 4
    assert reliable["prack_offer_state"] == "answer_observed"


def test_rfc6337_pattern5_rejects_prack_offer_if_reliable_response_has_no_invite_answer():
    call_id = "rfc6337-pattern5-no-prior-answer"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    invite_branch = "z9hG4bK-pattern5-no-answer"
    prack_branch = "z9hG4bK-pattern5-no-answer-prack"

    invite_offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    reliable_without_answer = _sip("SIP/2.0 183 Session Progress", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 78",
    ])
    prack_offer = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={prack_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "RAck: 78 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 41000, 30, 2))
    prack_answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={prack_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 51000, 40, 2))

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite_offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reliable_without_answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, prack_offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, prack_answer),
    ]))["communication_analysis"]

    assert not any(item["exchange_type"] == "pattern_5_prack_offer_200_prack_answer"
                   for item in communication["sdp"]["negotiations"])
    assert communication["sdp"]["effective_media_contract_count"] == 0
    assert any(item["status"] == "prack_offer_requires_reliable_invite_answer"
               for item in communication["sdp"]["pending_negotiations"])
    finding = next(item for item in communication["diagnostics"]
                   if item["code"] == "IMS_CALL_PRACK_PATTERN5_NOT_ESTABLISHED")
    assert finding["knowledge"]["rule_id"] == "SIP-PRACK-001"


def test_rfc6337_pattern5_rejects_mismatched_rack_even_when_200_prack_has_sdp():
    call_id = "rfc6337-pattern5-wrong-rack"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    invite_branch = "z9hG4bK-pattern5-wrong-rack"
    prack_branch = "z9hG4bK-pattern5-wrong-rack-prack"

    invite_offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    reliable_answer = _sip("SIP/2.0 183 Session Progress", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 79", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    wrong_prack = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={prack_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "RAck: 80 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 41000, 30, 2))
    wrong_prack_answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={prack_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 51000, 40, 2))

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite_offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reliable_answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, wrong_prack),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, wrong_prack_answer),
    ]))["communication_analysis"]

    assert not any(item["exchange_type"] == "pattern_5_prack_offer_200_prack_answer"
                   for item in communication["sdp"]["negotiations"])
    assert communication["sdp"]["effective_media_contract_count"] == 1
    assert any(item["status"] == "prack_offer_rack_unmatched"
               for item in communication["sdp"]["pending_negotiations"])
    assert "IMS_CALL_PRACK_PATTERN5_NOT_ESTABLISHED" in {
        item["code"] for item in communication["diagnostics"]
    }


def test_invite_unreliable_sdp_preview_does_not_activate_media_until_reliable_answer():
    call_id = "invite-sdp-preview-then-reliable-answer"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-invite-sdp-preview"

    invite_offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    preview = _sip("SIP/2.0 183 Session Progress", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    early_rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, 0x66666666) + (b"\x00" * 40)
    reliable_answer = _sip("SIP/2.0 183 Session Progress", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 81", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    prack = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-preview-prack",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "RAck: 81 1 INVITE",
    ])
    prack_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-preview-prack",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
    ])
    ignored_final_sdp = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 51000, 21, 1))
    ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-preview-ack",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    final_rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 101, 320, 0x66666666) + (b"\x00" * 40)

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite_offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, preview),
        _udp_frame("10.0.0.2", "10.0.0.1", 50000, 40000, early_rtp),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reliable_answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, prack),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, prack_ok),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, ignored_final_sdp),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack),
        _udp_frame("10.0.0.2", "10.0.0.1", 50000, 40000, final_rtp),
    ]))["communication_analysis"]

    assert communication["sdp"]["negotiation_count"] == 1
    assert communication["sdp"]["effective_media_contract_count"] == 1
    contract = communication["sdp"]["effective_media_contracts"][0]
    assert contract["answer_frame"] == 4
    assert contract["effective_from"] == 1.06
    assert contract["offer_rtp_endpoint"] == ("10.0.0.1", 40000)
    assert contract["answer_rtp_endpoint"] == ("10.0.0.2", 50000)
    assert communication["sdp"]["preview_records"][0]["preview_frame"] == 2
    assert communication["sdp"]["preview_records"][0]["consistent_with_reliable_answer"] is True
    assert communication["sdp"]["ignored_response_records"][0]["frame"] == 7
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 1


def test_invite_sdp_preview_mismatch_warns_but_reliable_answer_remains_effective():
    call_id = "invite-sdp-preview-mismatch"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-invite-preview-mismatch"

    invite_offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    preview = _sip("SIP/2.0 183 Session Progress", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    reliable_answer = _sip("SIP/2.0 183 Session Progress", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 82", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 51000, 21, 1))

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite_offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, preview),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reliable_answer),
    ]))["communication_analysis"]

    assert communication["sdp"]["negotiation_count"] == 1
    assert communication["sdp"]["effective_media_contract_count"] == 1
    assert communication["sdp"]["effective_media_contracts"][0]["answer_frame"] == 3
    assert communication["sdp"]["effective_media_contracts"][0]["answer_rtp_endpoint"] == ("10.0.0.2", 51000)
    assert communication["sdp"]["preview_records"][0]["consistent_with_reliable_answer"] is False
    mismatch = next(item for item in communication["diagnostics"]
                    if item["code"] == "IMS_SDP_PREVIEW_FINAL_MISMATCH")
    assert mismatch["evidence"] == [1, 2, 3]


def test_invite_sdp_preview_and_reliable_answer_are_scoped_per_forked_dialog():
    call_id = "invite-sdp-forked-early-media"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>"
    invite_branch = "z9hG4bK-forked-invite"

    invite_offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))

    preview_a = _sip("SIP/2.0 183 Session Progress", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, callee + ";tag=callee-a", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    preview_b = _sip("SIP/2.0 183 Session Progress", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, callee + ";tag=callee-b", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.3", 51000, 21, 1))

    reliable_a = _sip("SIP/2.0 183 Session Progress", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, callee + ";tag=callee-a", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Require: 100rel", "RSeq: 101",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    reliable_b = _sip("SIP/2.0 183 Session Progress", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, callee + ";tag=callee-b", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Require: 100rel", "RSeq: 202",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.3", 51000, 21, 1))

    prack_a_branch = "z9hG4bK-forked-prack-a"
    prack_b_branch = "z9hG4bK-forked-prack-b"
    prack_a = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={prack_a_branch}",
        caller, callee + ";tag=callee-a", f"Call-ID: {call_id}",
        "CSeq: 2 PRACK", "RAck: 101 1 INVITE",
    ])
    prack_b = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={prack_b_branch}",
        caller, callee + ";tag=callee-b", f"Call-ID: {call_id}",
        "CSeq: 2 PRACK", "RAck: 202 1 INVITE",
    ])
    prack_a_ok = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={prack_a_branch}",
        caller, callee + ";tag=callee-a", f"Call-ID: {call_id}",
        "CSeq: 2 PRACK",
    ])
    prack_b_ok = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={prack_b_branch}",
        caller, callee + ";tag=callee-b", f"Call-ID: {call_id}",
        "CSeq: 2 PRACK",
    ])

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite_offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, preview_a),
        _udp_frame("10.0.0.3", "10.0.0.1", 5060, 5060, preview_b),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reliable_a),
        _udp_frame("10.0.0.3", "10.0.0.1", 5060, 5060, reliable_b),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, prack_a),
        _udp_frame("10.0.0.1", "10.0.0.3", 5060, 5060, prack_b),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, prack_a_ok),
        _udp_frame("10.0.0.3", "10.0.0.1", 5060, 5060, prack_b_ok),
    ]))["communication_analysis"]

    sdp = communication["sdp"]
    assert sdp["negotiation_count"] == 2
    assert sdp["effective_media_contract_count"] == 2
    assert sdp["pending_negotiation_count"] == 0
    negotiations = {
        tuple(item["dialog_tags"]): item for item in sdp["negotiations"]
    }
    a = negotiations[("callee-a", "caller")]
    b = negotiations[("callee-b", "caller")]
    assert a["answer_frame"] == 4
    assert b["answer_frame"] == 5
    assert a["early_media"] is True
    assert b["early_media"] is True

    previews = {
        tuple(item["dialog_tags"]): item for item in sdp["preview_records"]
    }
    assert previews[("callee-a", "caller")]["preview_frame"] == 2
    assert previews[("callee-a", "caller")]["reliable_answer_frame"] == 4
    assert previews[("callee-a", "caller")]["consistent_with_reliable_answer"] is True
    assert previews[("callee-b", "caller")]["preview_frame"] == 3
    assert previews[("callee-b", "caller")]["reliable_answer_frame"] == 5
    assert previews[("callee-b", "caller")]["consistent_with_reliable_answer"] is True

    contracts = {
        tuple(item["dialog_tags"]): item for item in sdp["effective_media_contracts"]
    }
    assert contracts[("callee-a", "caller")]["answer_rtp_endpoint"] == ("10.0.0.2", 50000)
    assert contracts[("callee-b", "caller")]["answer_rtp_endpoint"] == ("10.0.0.3", 51000)

    dialogs = communication["calls"]["groups"][0]["dialogs"]
    assert len(dialogs) == 2
    reliable_states = {
        dialog["responding_tag"]: dialog["reliable_provisional_responses"][0]["state"]
        for dialog in dialogs
    }
    assert reliable_states == {
        "callee-a": "prack_2xx_observed",
        "callee-b": "prack_2xx_observed",
    }

    # B4-3-A characterization: the SDP negotiation tag set, the source
    # Dialog facts and the B4-2 lifecycle projection must agree on a unique
    # fork and on the answer frame. No IP/port/time-nearness fallback is used.
    lifecycle = communication["communication_lifecycle"]
    assert lifecycle["schema_version"] == "communication_lifecycle.v1"
    assert lifecycle["dialog_count"] == 2
    lifecycle_dialogs = lifecycle["dialogs"]
    assert len({item["dialog_ref"] for item in lifecycle_dialogs}) == 2
    assert len({item["call_ref"] for item in lifecycle_dialogs}) == 1

    lifecycle_by_answer_frame = {}
    for contract in contracts.values():
        dialog_tags = tuple(contract["dialog_tags"])
        source_matches = [
            dialog for dialog in dialogs
            if tuple(sorted(dialog.get("local_or_remote_tags") or [])) == dialog_tags
        ]
        assert len(source_matches) == 1
        source_frames = {
            item["frame"] for item in source_matches[0].get("timeline", [])
            if item.get("frame") is not None
        }
        answer_frame = contract["answer_frame"]
        assert answer_frame in source_frames

        projection_matches = [
            dialog for dialog in lifecycle_dialogs
            if any(
                event["dialog_ref"] == dialog["dialog_ref"]
                and event["frame"] == answer_frame
                for event in lifecycle["events"]
            )
        ]
        assert len(projection_matches) == 1
        lifecycle_by_answer_frame[answer_frame] = projection_matches[0]["dialog_ref"]

    assert lifecycle_by_answer_frame[4] != lifecycle_by_answer_frame[5]
    assert call_id not in repr(lifecycle)
    assert "callee-a" not in repr(lifecycle)
    assert "callee-b" not in repr(lifecycle)


def test_in_dialog_reinvite_reliable_183_is_not_classified_as_early_media():
    call_id = "reinvite-183-not-early-media"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"

    initial_invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reinvite-initial",
        caller, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    initial_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reinvite-initial",
        caller, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    initial_ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reinvite-initial-ack",
        caller, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])

    reinvite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reinvite-update",
        caller, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 41000, 10, 2))
    reinvite_183 = _sip("SIP/2.0 183 Session Progress", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reinvite-update",
        caller, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 INVITE",
        "Require: 100rel", "RSeq: 901", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 51000, 20, 2))
    prack = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reinvite-prack",
        caller, to_tagged, f"Call-ID: {call_id}", "CSeq: 3 PRACK",
        "RAck: 901 2 INVITE",
    ])
    prack_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reinvite-prack",
        caller, to_tagged, f"Call-ID: {call_id}", "CSeq: 3 PRACK",
    ])
    reinvite_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reinvite-update",
        caller, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 INVITE",
    ])
    reinvite_ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-reinvite-update-ack",
        caller, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 ACK",
    ])

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, initial_invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, initial_ok),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, initial_ack),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, reinvite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reinvite_183),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, prack),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, prack_ok),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reinvite_ok),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, reinvite_ack),
    ]))["communication_analysis"]

    negotiations = communication["sdp"]["negotiations"]
    initial = next(item for item in negotiations if item["cseq_number"] == 1)
    update = next(item for item in negotiations if item["cseq_number"] == 2)
    assert initial["early_media"] is False
    assert update["exchange_type"] == "invite_offer_reliable_provisional_answer"
    assert update["answer_frame"] == 5
    assert update["early_media"] is False

    contracts = communication["sdp"]["effective_media_contracts"]
    update_contract = next(item for item in contracts if item["cseq_number"] == 2)
    assert update_contract["early_media"] is False

    dialog = communication["calls"]["groups"][0]["dialogs"][0]
    assert dialog["reliable_provisional_responses"][0]["state"] == "prack_2xx_observed"
    assert dialog["early_media"]["state"] == "not_observed"


def test_in_dialog_update_offer_answer_is_a_separate_non_early_media_negotiation():
    call_id = "in-dialog-update-offer-answer"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-update-initial",
        caller, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    invite_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-update-initial",
        caller, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-update-initial-ack",
        caller, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    update_offer = _sip("UPDATE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-update-request",
        caller, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 UPDATE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 42000, 10, 2))
    update_answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-update-request",
        caller, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 UPDATE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 52000, 20, 2))

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, invite_ok),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, update_offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, update_answer),
    ]))["communication_analysis"]

    update = next(item for item in communication["sdp"]["negotiations"]
                  if item["offer_method"] == "UPDATE")
    assert update["exchange_type"] == "same_transaction"
    assert update["offer_frame"] == 4
    assert update["answer_frame"] == 5
    assert update["early_media"] is False
    update_contract = next(item for item in communication["sdp"]["effective_media_contracts"]
                            if item["method"] == "UPDATE")
    assert update_contract["active"] is True
    assert update_contract["early_media"] is False


def test_reinvite_491_glare_does_not_replace_the_last_accepted_sdp_contract():
    call_id = "reinvite-491-glare"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>"
    invite_branch = "z9hG4bK-glare-initial"
    reinvite_branch = "z9hG4bK-glare-reinvite"

    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    invite_ok = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, callee + ";tag=callee-tag", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    initial_ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-glare-initial-ack",
        caller, callee + ";tag=callee-tag", f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    reinvite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={reinvite_branch}",
        caller, callee + ";tag=callee-tag", f"Call-ID: {call_id}",
        "CSeq: 2 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 41000, 10, 2))
    glare = _sip("SIP/2.0 491 Request Pending", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={reinvite_branch}",
        caller, callee + ";tag=callee-tag", f"Call-ID: {call_id}",
        "CSeq: 2 INVITE",
    ])
    non_2xx_ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={reinvite_branch}",
        caller, callee + ";tag=callee-tag", f"Call-ID: {call_id}", "CSeq: 2 ACK",
    ])
    old_media = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, 0x11111111) + (b"\x00" * 40)

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, invite_ok),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, initial_ack),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, reinvite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, glare),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, non_2xx_ack),
        _udp_frame("10.0.0.2", "10.0.0.1", 50000, 40000, old_media),
    ]))["communication_analysis"]

    sdp = communication["sdp"]
    assert sdp["negotiation_count"] == 1
    assert sdp["effective_media_contract_count"] == 1
    assert sdp["pending_negotiation_count"] == 1
    contract = sdp["effective_media_contracts"][0]
    assert contract["offer_frame"] == 1
    assert contract["answer_frame"] == 2
    assert contract["effective_from"] == 1.02
    assert contract["effective_until"] is None
    assert contract["offer_rtp_endpoint"] == ("10.0.0.1", 40000)
    assert contract["answer_rtp_endpoint"] == ("10.0.0.2", 50000)

    pending = sdp["pending_negotiations"][0]
    assert pending["method"] == "INVITE"
    assert pending["frame"] == 4
    assert pending["response_frame"] == 5
    assert pending["response_status_code"] == 491
    assert pending["status"] == "offer_answer_rejected_491_glare"
    assert pending["dialog_from_tag"] == "caller"
    assert pending["dialog_to_tag"] == "callee-tag"

    transaction = next(item for item in communication["sip"]["transactions"]
                       if item["method"] == "INVITE" and item["cseq_number"] == 2)
    assert transaction["final_response_code"] == 491
    assert transaction["completed_2xx"] is False
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 1

    finding = next(item for item in communication["diagnostics"]
                   if item["code"] == "IMS_SDP_OFFER_REJECTED_491_GLARE")
    assert finding["severity"] == "info"
    assert finding["evidence"] == [4, 5]
    assert finding["knowledge"]["rule_id"] == "SDP-OA-001"
    assert finding["knowledge"]["catalog_version"] == "1.10.0"


def test_update_491_glare_is_correlated_to_its_own_cseq_and_dialog_without_creating_media():
    call_id = "update-491-glare"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>"
    initial_branch = "z9hG4bK-update-glare-initial"
    update_branch = "z9hG4bK-update-glare"

    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={initial_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    invite_ok = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={initial_branch}",
        caller, callee + ";tag=callee-tag", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    initial_ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-update-glare-ack",
        caller, callee + ";tag=callee-tag", f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    update = _sip("UPDATE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={update_branch}",
        caller, callee + ";tag=callee-tag", f"Call-ID: {call_id}",
        "CSeq: 2 UPDATE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 41000, 10, 2))
    glare = _sip("SIP/2.0 491 Request Pending", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={update_branch}",
        caller, callee + ";tag=callee-tag", f"Call-ID: {call_id}",
        "CSeq: 2 UPDATE",
    ])

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, invite_ok),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, initial_ack),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, update),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, glare),
    ]))["communication_analysis"]

    assert communication["sdp"]["negotiation_count"] == 1
    assert communication["sdp"]["effective_media_contract_count"] == 1
    pending = next(item for item in communication["sdp"]["pending_negotiations"]
                   if item["status"] == "offer_answer_rejected_491_glare")
    assert pending["method"] == "UPDATE"
    assert pending["cseq_number"] == 2
    assert pending["frame"] == 4
    assert pending["response_frame"] == 5
    transaction = next(item for item in communication["sip"]["transactions"]
                       if item["method"] == "UPDATE" and item["cseq_number"] == 2)
    assert transaction["response_codes"] == [491]
    assert "IMS_SDP_OFFER_REJECTED_491_GLARE" in {
        item["code"] for item in communication["diagnostics"]
    }


def test_491_glare_finding_has_chinese_and_english_operator_copy_in_the_ui():
    from pathlib import Path

    html = (Path(__file__).resolve().parents[1] / "web" / "index.html").read_text(encoding="utf-8")
    assert "function communicationFindingText(finding)" in html
    assert "IMS_SDP_OFFER_REJECTED_491_GLARE" in html
    assert "会话媒体更新遇到并发冲突（SIP 491）" in html
    assert "Session media update encountered offer glare (SIP 491)" in html
    assert "The 491 is the final response to this update request, not an SDP Answer." in html
    assert "不要把 491 直接当作编解码或 RTP 路径故障。" in html
    assert "code==='IMS_SDP_OFFER_REJECTED_491_GLARE'" in html


def test_sip_session_timer_422_min_se_retry_is_linked_by_call_id_method_cseq_and_dialog():
    call_id = "sip-session-timer-422-retry"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"
    initial_branch = "z9hG4bK-session-422-initial"
    retry_branch = "z9hG4bK-session-422-retry"

    initial = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={initial_branch}",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 10 INVITE",
        "Supported: timer", "Session-Expires: 60;refresher=uac",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    rejected = _sip("SIP/2.0 422 Session Interval Too Small", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={initial_branch}",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 10 INVITE",
        "Min-SE: 120",
    ])
    retry = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={retry_branch}",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 11 INVITE",
        "Supported: timer", "Min-SE: 120", "Session-Expires: 180;refresher=uac",
        "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 41000, 10, 2))
    accepted = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={retry_branch}",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 11 INVITE",
        "Session-Expires: 180;refresher=uac", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 51000, 20, 2))
    ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-session-422-ack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 11 ACK",
    ])

    parsed = parse_sip_datagram(_sip("INVITE sip:callee@example.invalid SIP/2.0", [
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Session-Expires: 1800;refresher=uas", "Min-SE: 120",
    ]))
    assert parsed["session_expires_seconds"] == 1800
    assert parsed["session_expires_refresher"] == "uas"
    assert parsed["min_se_seconds"] == 120

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, initial),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, rejected),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, retry),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, accepted),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack),
    ]))["communication_analysis"]

    assert communication["sdp"]["effective_media_contract_count"] == 1
    assert communication["sdp"]["effective_media_contracts"][0]["offer_frame"] == 3
    assert communication["sdp"]["effective_media_contracts"][0]["answer_frame"] == 4
    record_finding = next(item for item in communication["diagnostics"]
                          if item["code"] == "IMS_SIP_SESSION_TIMER_422_OBSERVED")
    assert record_finding["severity"] == "info"
    assert record_finding["evidence"] == [1, 2, 3, 4]
    assert record_finding["knowledge"]["rule_id"] == "SIP-SESSION-001"
    assert record_finding["knowledge"]["catalog_version"] == "1.10.0"
    assert "Session-Expires" in record_finding["detail"]
    assert communication["sip"]["transactions"][0]["final_response_code"] == 422


def test_sip_session_timer_422_without_required_min_se_is_reported_without_inventing_retry():
    call_id = "sip-session-timer-422-missing-min-se"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_header = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-session-422-missing"

    request = _sip("UPDATE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 8 UPDATE",
        "Session-Expires: 300;refresher=uas",
    ])
    response = _sip("SIP/2.0 422 Session Interval Too Small", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 8 UPDATE",
    ])
    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, request),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, response),
    ]))["communication_analysis"]

    finding = next(item for item in communication["diagnostics"]
                   if item["code"] == "IMS_SIP_SESSION_TIMER_422_MIN_SE_MISSING")
    assert finding["severity"] == "warning"
    assert finding["evidence"] == [1, 2]
    assert finding["knowledge"]["rule_id"] == "SIP-SESSION-001"
    assert "required Min-SE" in finding["detail"]


def test_sip_session_timer_retry_below_422_min_se_is_flagged_but_not_called_media_failure():
    call_id = "sip-session-timer-422-below-min-se"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_header = "To: <sip:callee@example.invalid>;tag=callee"
    first_branch = "z9hG4bK-session-422-low-1"
    retry_branch = "z9hG4bK-session-422-low-2"

    initial = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={first_branch}",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Session-Expires: 60",
    ])
    rejected = _sip("SIP/2.0 422 Session Interval Too Small", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={first_branch}",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Min-SE: 120",
    ])
    retry = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={retry_branch}",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 2 INVITE",
        "Min-SE: 90", "Session-Expires: 90",
    ])
    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, initial),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, rejected),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, retry),
    ]))["communication_analysis"]

    finding = next(item for item in communication["diagnostics"]
                   if item["code"] == "IMS_SIP_SESSION_TIMER_RETRY_BELOW_MINIMUM")
    assert finding["severity"] == "warning"
    assert finding["evidence"] == [1, 2, 3]
    assert "Min-SE 90 seconds" in finding["detail"]
    assert "minimum known before this 422 retry was 120 seconds" in finding["detail"]
    assert "IMS_MEDIA_RTP_NOT_OBSERVED" not in {
        item["code"] for item in communication["diagnostics"]
    }


def test_sip_422_session_timer_guidance_has_chinese_and_english_operator_copy():
    from pathlib import Path

    html = (Path(__file__).resolve().parents[1] / "web" / "index.html").read_text(encoding="utf-8")
    assert "IMS_SIP_SESSION_TIMER_422_OBSERVED" in html
    assert "会话定时器协商收到 422，需核对 Min-SE" in html
    assert "Session timer negotiation received 422; inspect Min-SE" in html
    assert "A 422 is a valid session-timer response, not by itself proof that a call failed" in html
    assert "code.indexOf('IMS_SIP_SESSION_TIMER')===0" in html
    assert "code.indexOf('IMS_SDP')===0" in html


def test_491_glare_response_with_reversed_dialog_tags_is_not_correlated():
    call_id = "update-491-wrong-dialog"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>"
    branch = "z9hG4bK-update-491-wrong-dialog"

    offer = _sip("UPDATE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee + ";tag=callee", f"Call-ID: {call_id}",
        "CSeq: 9 UPDATE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 43000, 10, 9))
    wrong_dialog_491 = _sip("SIP/2.0 491 Request Pending", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        "From: <sip:callee@example.invalid>;tag=callee",
        "To: <sip:caller@example.invalid>;tag=caller",
        f"Call-ID: {call_id}", "CSeq: 9 UPDATE",
    ])

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, wrong_dialog_491),
    ]))["communication_analysis"]

    assert not any(item["status"] == "offer_answer_rejected_491_glare"
                   for item in communication["sdp"]["pending_negotiations"])
    assert "IMS_SDP_OFFER_REJECTED_491_GLARE" not in {
        item["code"] for item in communication["diagnostics"]
    }
    assert communication["sdp"]["effective_media_contract_count"] == 0


def test_sip_session_timer_retry_uses_largest_prior_422_min_se_for_initial_call_id():
    call_id = "sip-session-timer-multiple-422"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_header = "To: <sip:callee@example.invalid>"

    invite_1 = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-multi-422-1",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Supported: timer", "Session-Expires: 60",
    ])
    response_422_120 = _sip("SIP/2.0 422 Session Interval Too Small", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-multi-422-1",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 INVITE", "Min-SE: 120",
    ])
    invite_2 = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-multi-422-2",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 2 INVITE",
        "Supported: timer", "Min-SE: 120", "Session-Expires: 180",
    ])
    response_422_180 = _sip("SIP/2.0 422 Session Interval Too Small", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-multi-422-2",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 2 INVITE", "Min-SE: 180",
    ])
    invite_3_too_low = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-multi-422-3",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 3 INVITE",
        "Supported: timer", "Min-SE: 150", "Session-Expires: 180",
    ])

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite_1),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, response_422_120),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite_2),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, response_422_180),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite_3_too_low),
    ]))["communication_analysis"]

    finding = next(item for item in communication["diagnostics"]
                   if item["code"] == "IMS_SIP_SESSION_TIMER_RETRY_BELOW_MINIMUM")
    assert finding["severity"] == "warning"
    # Include the CSeq 2 request that established the 180-second threshold,
    # the matching 422 response, and the below-minimum CSeq 3 retry.
    assert finding["evidence"] == [3, 4, 5]
    assert finding["metrics"]["response_min_se_seconds"] == 180
    assert finding["metrics"]["required_min_se_seconds"] == 180
    assert finding["metrics"]["retry_min_se_seconds"] == 150
    assert finding["knowledge"]["rule_id"] == "SIP-SESSION-001"
    assert finding["knowledge"]["catalog_version"] == "1.10.0"


def test_sip_session_timer_retry_after_422_must_include_min_se_header():
    call_id = "sip-session-timer-retry-missing-min-se"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_header = "To: <sip:callee@example.invalid>;tag=callee"
    first_branch = "z9hG4bK-retry-missing-min-se-1"
    retry_branch = "z9hG4bK-retry-missing-min-se-2"

    request = _sip("UPDATE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={first_branch}",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 UPDATE",
        "Session-Expires: 300;refresher=uac",
    ])
    rejected = _sip("SIP/2.0 422 Session Interval Too Small", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={first_branch}",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 UPDATE", "Min-SE: 120",
    ])
    retry_without_min_se = _sip("UPDATE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={retry_branch}",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 2 UPDATE",
        "Session-Expires: 300;refresher=uac",
    ])

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, request),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, rejected),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, retry_without_min_se),
    ]))["communication_analysis"]

    finding = next(item for item in communication["diagnostics"]
                   if item["code"] == "IMS_SIP_SESSION_TIMER_RETRY_MIN_SE_MISSING")
    assert finding["severity"] == "warning"
    assert finding["evidence"] == [1, 2, 3]
    assert finding["knowledge"]["rule_id"] == "SIP-SESSION-001"


def test_sip_422_min_se_below_rfc_4028_floor_is_reported():
    call_id = "sip-session-timer-min-se-below-90"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_header = "To: <sip:callee@example.invalid>"
    branch = "z9hG4bK-min-se-below-90"

    request = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Session-Expires: 60",
    ])
    rejected = _sip("SIP/2.0 422 Session Interval Too Small", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Min-SE: 60",
    ])

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, request),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, rejected),
    ]))["communication_analysis"]

    finding = next(item for item in communication["diagnostics"]
                   if item["code"] == "IMS_SIP_SESSION_TIMER_MIN_SE_BELOW_90")
    assert finding["severity"] == "warning"
    assert finding["evidence"] == [1, 2]
    assert finding["metrics"]["response_min_se_seconds"] == 60
    assert finding["metrics"]["required_min_se_seconds"] == 90



def test_sip_session_timer_pre_dialog_422_to_tag_does_not_leak_min_se_into_established_dialog():
    call_id = "sip-session-timer-pre-dialog-min-se-reset"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"

    initial = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-pre-dialog-422",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Supported: timer", "Session-Expires: 60",
    ])
    initial_422_with_tag = _sip("SIP/2.0 422 Session Interval Too Small", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-pre-dialog-422",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE", "Min-SE: 200",
    ])
    retry_initial = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-pre-dialog-retry",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 2 INVITE",
        "Supported: timer", "Min-SE: 200", "Session-Expires: 240",
    ])
    accepted_initial = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-pre-dialog-retry",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 INVITE",
        "Session-Expires: 240;refresher=uac",
    ])
    ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-pre-dialog-ack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 ACK",
    ])
    update = _sip("UPDATE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-dialog-update-422",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 3 UPDATE",
        "Session-Expires: 240;refresher=uac",
    ])
    update_422 = _sip("SIP/2.0 422 Session Interval Too Small", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-dialog-update-422",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 3 UPDATE",
        "Min-SE: 120",
    ])
    retry_update = _sip("UPDATE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-dialog-update-retry",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 4 UPDATE",
        "Min-SE: 120", "Session-Expires: 240;refresher=uac",
    ])
    accepted_update = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-dialog-update-retry",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 4 UPDATE",
        "Session-Expires: 240;refresher=uac",
    ])

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, initial),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, initial_422_with_tag),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, retry_initial),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, accepted_initial),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, update),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, update_422),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, retry_update),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, accepted_update),
    ]))["communication_analysis"]

    warnings = [
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_SIP_SESSION_TIMER_RETRY_BELOW_MINIMUM"
    ]
    assert not warnings
    observed = [
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_SIP_SESSION_TIMER_422_OBSERVED"
    ]
    assert any(item["evidence"] == [6, 7, 8, 9] for item in observed)


def test_forked_early_dialogs_reuse_same_rseq_without_cross_associating_prack_or_sdp():
    """A proxy fork can reuse RSeq in separate Dialogs; RAck remains Dialog-scoped."""
    call_id = "forked-same-rseq-prack-isolation"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-forked-same-rseq",
        caller, "To: <sip:callee@example.invalid>",
        f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])

    # Each forked UAS branch has its own To-tag and media endpoint. RSeq is
    # scoped to the reliable provisional response sequence in each Dialog;
    # the same numeric value must not merge the two branches.
    progress_a = _sip("SIP/2.0 183 Session Progress", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-forked-same-rseq",
        caller, "To: <sip:callee@example.invalid>;tag=callee-a",
        f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 77", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 100, 1))
    progress_b = _sip("SIP/2.0 183 Session Progress", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-forked-same-rseq",
        caller, "To: <sip:callee@example.invalid>;tag=callee-b",
        f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 77", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.3", 51000, 200, 1))

    prack_a = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-fork-prack-a",
        caller, "To: <sip:callee@example.invalid>;tag=callee-a",
        f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "RAck: 77 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 100, 2))
    prack_b = _sip("PRACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-fork-prack-b",
        caller, "To: <sip:callee@example.invalid>;tag=callee-b",
        f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "RAck: 77 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 41000, 200, 2))

    prack_a_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-fork-prack-a",
        caller, "To: <sip:callee@example.invalid>;tag=callee-a",
        f"Call-ID: {call_id}", "CSeq: 2 PRACK",
    ])
    prack_b_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-fork-prack-b",
        caller, "To: <sip:callee@example.invalid>;tag=callee-b",
        f"Call-ID: {call_id}", "CSeq: 2 PRACK",
    ])

    def rtp_header(sequence: int, timestamp: int, ssrc: int) -> bytes:
        return b"\x80\x00" + struct.pack("!HII", sequence, timestamp, ssrc) + (b"\x00" * 40)

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, progress_a),
        _udp_frame("10.0.0.3", "10.0.0.1", 5060, 5060, progress_b),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, prack_a),
        _udp_frame("10.0.0.1", "10.0.0.3", 5060, 5060, prack_b),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, prack_a_ok),
        _udp_frame("10.0.0.3", "10.0.0.1", 5060, 5060, prack_b_ok),
        _udp_frame("10.0.0.2", "10.0.0.1", 50000, 40000, rtp_header(1, 160, 0xA0A0A0A0)),
        _udp_frame("10.0.0.3", "10.0.0.1", 51000, 41000, rtp_header(1, 160, 0xB0B0B0B0)),
    ]))["communication_analysis"]

    negotiations = communication["sdp"]["negotiations"]
    assert len(negotiations) == 2
    assert all(
        item["exchange_type"] == "delayed_offer_reliable_provisional_prack"
        for item in negotiations
    )
    by_offer_frame = {item["offer_frame"]: item for item in negotiations}
    assert set(by_offer_frame) == {2, 3}
    assert by_offer_frame[2]["answer_frame"] == 4
    assert by_offer_frame[3]["answer_frame"] == 5
    assert by_offer_frame[2]["dialog_tags"] == ["callee-a", "caller"]
    assert by_offer_frame[3]["dialog_tags"] == ["callee-b", "caller"]
    assert by_offer_frame[2]["offerer_tag"] == "callee-a"
    assert by_offer_frame[3]["offerer_tag"] == "callee-b"
    assert by_offer_frame[2]["answerer_tag"] == "caller"
    assert by_offer_frame[3]["answerer_tag"] == "caller"
    assert all(item["early_media"] is True for item in negotiations)

    contracts = communication["sdp"]["effective_media_contracts"]
    assert len(contracts) == 2
    assert {item["offer_frame"] for item in contracts} == {2, 3}
    assert {item["answer_frame"] for item in contracts} == {4, 5}
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 2


def test_diameter_zero_length_3gpp_grouped_avp_is_kept_as_safe_structural_metadata():
    # Kamailio IMS issue #5027 reported a zero-length 3GPP Server-Capabilities AVP.
    message = _diameter(16777216, 300, True, 0x10203040, [_avp(603, b"", vendor_id=10415)])
    parsed = parse_diameter_message(message)
    assert parsed is not None and parsed["status"] == "ok"
    avp = parsed["avps"][0]
    assert avp["name"] == "Server-Capabilities"
    assert avp["vendor_id"] == 10415
    assert avp["length"] == 12
    assert avp["value_length"] == 0
    assert "value" not in avp
    assert "payload" not in avp


def test_rtcp_xr_block_length_cannot_exceed_enclosing_packet_boundary():
    malformed_xr = (
        bytes([0x80, 207, 0, 3])
        + struct.pack("!I", 0x01020304)
        + bytes([1, 0, 0, 3])
        + bytes(4)
    )
    parsed = parse_rtcp_compound(malformed_xr)
    assert parsed is not None
    assert parsed["status"] == "malformed"
    assert parsed["error"] == "RTCP XR block length exceeds packet boundary"


def test_sip_invite_2xx_contact_header_is_preserved_as_structural_evidence():
    response = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bK-contact",
        "From: <sip:1001@ims.example>;tag=caller",
        "To: <sip:1002@ims.example>;tag=callee",
        "Call-ID: contact-target",
        "CSeq: 1 INVITE",
        "Contact: <sip:1002@10.0.0.2:5060>",
    ])
    parsed = parse_sip_datagram(response)
    assert parsed is not None and parsed["status"] == "ok"
    assert parsed["message_type"] == "response"
    assert parsed["cseq"] == {"number": 1, "method": "INVITE"}
    assert parsed["headers"]["contact"] == "<sip:1002@10.0.0.2:5060>"

def test_sll2_metadata_fields_and_on_demand_summary_preserve_capture_interface_provenance():
    frame = _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, b"SIP test")
    parsed_capture = read_capture(_pcap([frame]))[0]
    parsed = decode_packet(parsed_capture)

    sll2 = parsed.link_metadata["sll2"]
    assert sll2 == {
        "protocol": 0x0800,
        "reserved": 0,
        "interface_index": 4,
        "hardware_type": 1,
        "hardware_type_name": "ARPHRD_ETHER",
        "packet_type": 0,
        "packet_type_name": "host",
        "address_length": 6,
        "address_hex": "00 11 22 33 44 55",
        "link_address": "00:11:22:33:44:55",
    }

    fields = {field.name: field for field in parsed.fields}
    expected_offsets = {
        "SLL2 Protocol": (0, 16),
        "SLL2 Reserved": (2, 16),
        "SLL2 Interface Index": (4, 32),
        "SLL2 Hardware Type": (8, 16),
        "SLL2 Packet Type": (10, 8),
        "SLL2 Address Length": (11, 8),
        "SLL2 Address": (12, 64),
    }
    for name, (offset, bit_length) in expected_offsets.items():
        assert fields[name].byte_offset == offset
        assert fields[name].bit_length == bit_length
    assert fields["SLL2 Interface Index"].value == 4
    assert fields["SLL2 Packet Type"].description == "host"

    # PCAPNG interface IDs and the SLL2 kernel ifindex are different namespaces.
    pcapng_capture_packet = CapturePacket(
        1, 1.0, len(frame), len(frame), 276, frame, interface_id=7
    )
    pcapng_parsed = decode_packet(pcapng_capture_packet)
    assert pcapng_parsed.interface_id == 7
    assert pcapng_parsed.link_metadata["sll2"]["interface_index"] == 4

    # Loopback is a separate hardware type; do not render its empty address as a MAC.
    loopback_header = struct.pack("!HHIHBB8s", 0x0800, 0, 1, 772, 4, 0, b"\x00" * 8)
    loopback_frame = loopback_header + frame[20:]
    loopback = decode_packet(CapturePacket(
        1, 1.0, len(loopback_frame), len(loopback_frame), 276, loopback_frame
    ))
    loopback_meta = loopback.link_metadata["sll2"]
    assert loopback_meta["interface_index"] == 1
    assert loopback_meta["hardware_type_name"] == "ARPHRD_LOOPBACK"
    assert loopback_meta["packet_type_name"] == "outgoing"
    assert loopback_meta["link_address"] is None
    loopback_fields = {field.name: field for field in loopback.fields}
    assert loopback_fields["SLL2 Interface Index"].value == 1
    assert loopback_fields["SLL2 Interface Index"].to_dict()["name_zh"] == "SLL2 接口索引"

    # Compact server-side packet summaries must preserve the same provenance.
    report = analyze_capture(_pcap([frame]), packet_detail_mode="on_demand")
    packet_summary = report["packets"][0]
    assert packet_summary["link_metadata"]["sll2"]["interface_index"] == 4
    assert packet_summary["link_metadata"]["sll2"]["packet_type_name"] == "host"
    assert packet_summary["interface_id"] is None

def test_truncated_sll2_header_is_reported_without_guessing_link_metadata():
    raw = bytes((0x08, 0x00)) + bytes(17)
    packet = CapturePacket(1, 1.0, len(raw), len(raw), 276, raw)
    parsed = decode_packet(packet)

    assert parsed.link_metadata is None
    assert "SLL2_HEADER_TRUNCATED" in {item.code for item in parsed.diagnostics}
    assert not any(field.name == "SLL2 Interface Index" for field in parsed.fields)


def test_sll2_unknown_types_and_oversize_address_length_are_preserved_without_guessing():
    base = _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, b"SIP test")
    header = struct.pack("!HHIHBB8s", 0x0800, 0, 9, 0xFFFF, 0xFE, 9, bytes(range(8)))
    raw = header + base[20:]
    packet = CapturePacket(1, 1.0, len(raw), len(raw), 276, raw)
    parsed = decode_packet(packet)

    sll2 = parsed.link_metadata["sll2"]
    assert sll2["interface_index"] == 9
    assert sll2["hardware_type"] == 0xFFFF
    assert sll2["hardware_type_name"] is None
    assert sll2["packet_type"] == 0xFE
    assert sll2["packet_type_name"] is None
    assert sll2["address_length"] == 9
    assert sll2["address_hex"] == "00 01 02 03 04 05 06 07"
    assert sll2["link_address"] is None
    assert "SLL2_ADDRESS_LENGTH_EXCEEDS_FIELD" in {
        item.code for item in parsed.diagnostics
    }
    fields = {field.name: field for field in parsed.fields}
    assert fields["SLL2 Hardware Type"].value == 0xFFFF
    assert fields["SLL2 Packet Type"].value == 0xFE
    assert fields["SLL2 Address Length"].value == 9



def _sip_transaction_batch_capture(
    source_ip: str,
    destination_ip: str,
    *,
    call_id: str = "batch-sip-candidate",
    branch: str = "z9hG4bK-batch-candidate",
    sent_by: str = "10.20.0.1:5060",
    cseq_method: str = "OPTIONS",
):
    via = f"Via: SIP/2.0/UDP {sent_by};branch={branch}"
    from_header = "From: <sip:operator@example.invalid>;tag=operator"
    to_header = "To: <sip:dispatch@example.invalid>"
    request = _sip("OPTIONS sip:dispatch@example.invalid SIP/2.0", [
        via, from_header, to_header, f"Call-ID: {call_id}", f"CSeq: 7 {cseq_method}",
    ])
    response = _sip("SIP/2.0 200 OK", [
        via, from_header, "To: <sip:dispatch@example.invalid>;tag=dispatch",
        f"Call-ID: {call_id}", f"CSeq: 7 {cseq_method}",
    ])
    return _pcap([
        _udp_frame(source_ip, destination_ip, 5060, 5060, request),
        _udp_frame(destination_ip, source_ip, 5060, 5060, response),
    ])


def test_batch_sip_transaction_candidate_is_opt_in_and_keeps_two_sided_frame_scope():
    capture_a = _sip_transaction_batch_capture("10.20.0.1", "10.20.0.2")
    capture_b = _sip_transaction_batch_capture("10.20.1.1", "10.20.1.2")
    captures = [
        {
            "filename": "client-side.pcap",
            "data": capture_a,
            "capture_point": "Client TAP",
            "capture_role": "client",
            "capture_context": {"sensor_id": "sensor-client", "observation_id": "obs-client"},
        },
        {
            "filename": "sbc-side.pcap",
            "data": capture_b,
            "capture_point": "SBC TAP",
            "capture_role": "sbc",
            "capture_context": {"sensor_id": "sensor-sbc", "observation_id": "obs-sbc"},
        },
    ]

    legacy = analyze_capture_batch(captures)
    assert "sip_transaction_correlations" not in legacy
    assert all(
        "evidence_locations" not in message
        for report in legacy["captures"]
        for message in (report.get("communication_analysis", {}).get("sip", {}).get("messages", []))
    )

    report = analyze_capture_batch(captures, include_sip_correlations=True)
    correlations = report["sip_transaction_correlations"]
    assert correlations["status"] == "candidate_edges_only"
    assert correlations["edge_count"] == 1
    edge = correlations["edges"][0]
    assert edge["status"] == "candidate"
    assert edge["method"] == "sip_transaction_exact_identity"
    assert edge["confidence"] == "medium"
    assert edge["left"]["observation_index"] == 0
    assert edge["right"]["observation_index"] == 1
    assert edge["left"]["capture_point"] == "Client TAP"
    assert edge["right"]["capture_point"] == "SBC TAP"
    assert edge["left"]["sensor_id"] == "sensor-client"
    assert edge["right"]["sensor_id"] == "sensor-sbc"
    assert edge["left"]["request_frames"] == [1]
    assert edge["left"]["response_frames"] == [2]
    assert edge["right"]["request_frames"] == [1]
    assert edge["right"]["response_frames"] == [2]
    assert all(
        {"frame", "section_index", "interface_id", "transport", "source_ip", "destination_ip"}
        <= set(ref)
        for side in (edge["left"], edge["right"])
        for ref in side["evidence_refs"]
    )
    assert edge["time_comparability"]["status"] == "NOT_COMPARABLE"
    assert edge["time_comparability"]["delay_seconds"] is None
    assert "batch-sip-candidate" not in repr(edge["identity_basis"])
    assert "10.20.0.1:5060" not in repr(edge["identity_basis"])

    on_demand = analyze_capture_batch(
        captures, packet_detail_mode="on_demand", include_sip_correlations=True,
    )
    assert on_demand["sip_transaction_correlations"] == correlations


def test_batch_sip_candidate_rejects_cseq_method_conflicts():
    capture_a = _sip_transaction_batch_capture("10.21.0.1", "10.21.0.2", cseq_method="OPTIONS")
    capture_b = _sip_transaction_batch_capture("10.21.1.1", "10.21.1.2", cseq_method="INVITE")
    report = analyze_capture_batch([
        {"data": capture_a, "capture_context": {"sensor_id": "sensor-a"}},
        {"data": capture_b, "capture_context": {"sensor_id": "sensor-b"}},
    ], include_sip_correlations=True)
    assert report["sip_transaction_correlations"]["edge_count"] == 0


def test_batch_sip_candidate_rejects_via_sent_by_conflicts():
    capture_a = _sip_transaction_batch_capture(
        "10.22.0.1", "10.22.0.2", sent_by="10.22.0.1:5060",
    )
    capture_b = _sip_transaction_batch_capture(
        "10.22.1.1", "10.22.1.2", sent_by="10.22.1.1:5060",
    )
    report = analyze_capture_batch([
        {"data": capture_a, "capture_context": {"sensor_id": "sensor-a"}},
        {"data": capture_b, "capture_context": {"sensor_id": "sensor-b"}},
    ], include_sip_correlations=True)
    assert report["sip_transaction_correlations"]["edge_count"] == 0


def test_batch_sip_candidate_rejects_identical_uploads_without_distinct_scope_metadata():
    data = _sip_transaction_batch_capture("10.23.0.1", "10.23.0.2")
    report = analyze_capture_batch([
        {"data": data, "capture_context": {"sensor_id": "same-sensor", "observation_id": "obs-1"}},
        {"data": data, "capture_context": {"sensor_id": "same-sensor", "observation_id": "obs-1"}},
    ], include_sip_correlations=True)
    correlations = report["sip_transaction_correlations"]
    assert correlations["edge_count"] == 0
    assert correlations["skipped_counts"]["same_content_without_distinct_sensor_or_observation_id"] == 1


def test_batch_sip_candidate_allows_identical_uploads_with_explicit_distinct_sensor_ids():
    data = _sip_transaction_batch_capture("10.24.0.1", "10.24.0.2")
    report = analyze_capture_batch([
        {"data": data, "capture_context": {"sensor_id": "sensor-a", "observation_id": "obs-a"}},
        {"data": data, "capture_context": {"sensor_id": "sensor-b", "observation_id": "obs-b"}},
    ], include_sip_correlations=True)
    correlations = report["sip_transaction_correlations"]
    assert correlations["edge_count"] == 1
    edge = correlations["edges"][0]
    assert edge["left"]["capture_id"] == edge["right"]["capture_id"]
    assert edge["left"]["sensor_id"] != edge["right"]["sensor_id"]


def _correlation_pcapng_block(block_type: int, body: bytes) -> bytes:
    length = 12 + len(body)
    return struct.pack("<II", block_type, length) + body + struct.pack("<I", length)


def _correlation_sip_frames(
    source_ip: str,
    destination_ip: str,
    call_id: str,
    branch: str,
    *,
    sent_by: str = "dispatch-edge.example.invalid:5060",
) -> list[bytes]:
    via = f"Via: SIP/2.0/UDP {sent_by};branch={branch}"
    from_header = "From: <sip:operator@example.invalid>;tag=operator"
    to_header = "To: <sip:dispatch@example.invalid>"
    request = _sip("OPTIONS sip:dispatch@example.invalid SIP/2.0", [
        via, from_header, to_header, f"Call-ID: {call_id}", "CSeq: 7 OPTIONS",
    ])
    response = _sip("SIP/2.0 200 OK", [
        via, from_header, to_header + ";tag=dispatch",
        f"Call-ID: {call_id}", "CSeq: 7 OPTIONS",
    ])
    return [
        _udp_frame(source_ip, destination_ip, 5060, 5060, request),
        _udp_frame(destination_ip, source_ip, 5060, 5060, response),
    ]


def _correlation_pcapng_capture(section_interfaces: list[list[list[bytes]]]) -> bytes:
    """Build little-endian PCAPNG with independently scoped Sections/interfaces."""
    blocks = []
    timestamp = 1_000_000
    for interfaces in section_interfaces:
        # Each Section starts a fresh interface-ID namespace.
        shb = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        blocks.append(_correlation_pcapng_block(0x0A0D0D0A, shb))
        for _ in interfaces:
            idb = struct.pack("<HHI", 276, 0, 65535) + struct.pack("<HH", 0, 0)
            blocks.append(_correlation_pcapng_block(1, idb))
        for interface_id, frames in enumerate(interfaces):
            for frame in frames:
                padded = frame + (b"\x00" * ((-len(frame)) % 4))
                epb = (
                    struct.pack("<IIIII", interface_id, 0, timestamp, len(frame), len(frame))
                    + padded
                    + struct.pack("<HH", 0, 0)
                )
                blocks.append(_correlation_pcapng_block(6, epb))
                timestamp += 1_000_000
    return b"".join(blocks)


def _sip_tcp_transaction_batch_capture(source_ip: str, destination_ip: str) -> bytes:
    call_id = "tcp-correlation-candidate"
    branch = "z9hG4bK-tcp-correlation-candidate"
    via = f"Via: SIP/2.0/TCP dispatch-edge.example.invalid:5060;branch={branch}"
    from_header = "From: <sip:operator@example.invalid>;tag=operator"
    to_header = "To: <sip:dispatch@example.invalid>"
    request = _sip("OPTIONS sip:dispatch@example.invalid SIP/2.0", [
        via, from_header, to_header, f"Call-ID: {call_id}", "CSeq: 7 OPTIONS",
    ])
    response = _sip("SIP/2.0 200 OK", [
        via, from_header, to_header + ";tag=dispatch",
        f"Call-ID: {call_id}", "CSeq: 7 OPTIONS",
    ])
    request_cut, response_cut = 96, 88
    client_seq, server_seq = 101, 901
    return _pcap([
        _tcp_frame(source_ip, destination_ip, 5060, 5060, 100, 0, flags=0x02),
        _tcp_frame(destination_ip, source_ip, 5060, 5060, 900, 101, flags=0x12),
        _tcp_frame(source_ip, destination_ip, 5060, 5060, client_seq, server_seq + 1, flags=0x10),
        _tcp_frame(source_ip, destination_ip, 5060, 5060, client_seq, server_seq + 1, request[:request_cut]),
        _tcp_frame(source_ip, destination_ip, 5060, 5060, client_seq + request_cut, server_seq + 1, request[request_cut:]),
        _tcp_frame(destination_ip, source_ip, 5060, 5060, server_seq + 1, client_seq + len(request), response[:response_cut]),
        _tcp_frame(destination_ip, source_ip, 5060, 5060, server_seq + 1 + response_cut, client_seq + len(request), response[response_cut:]),
    ])


def test_batch_sip_candidate_preserves_pcapng_section_and_interface_scope():
    transactions = [
        ("pcapng-section0-interface0", "z9hG4bK-png-s0-i0"),
        ("pcapng-section0-interface1", "z9hG4bK-png-s0-i1"),
        ("pcapng-section1-interface0", "z9hG4bK-png-s1-i0"),
    ]

    def capture(prefix: str) -> bytes:
        source_group = 0 if prefix == "a" else 1
        section_zero_interfaces = [
            _correlation_sip_frames(
                f"10.40.{source_group}.1", f"10.40.{source_group}.2",
                transactions[0][0], transactions[0][1],
            ),
            _correlation_sip_frames(
                f"10.41.{source_group}.1", f"10.41.{source_group}.2",
                transactions[1][0], transactions[1][1],
            ),
        ]
        section_one_interfaces = [[
            *_correlation_sip_frames(
                f"10.42.{source_group}.1", f"10.42.{source_group}.2",
                transactions[2][0], transactions[2][1],
            )
        ]]
        return _correlation_pcapng_capture([section_zero_interfaces, section_one_interfaces])

    report = analyze_capture_batch([
        {"data": capture("a"), "capture_point": "Client TAP", "capture_context": {"sensor_id": "png-client"}},
        {"data": capture("b"), "capture_point": "SBC TAP", "capture_context": {"sensor_id": "png-sbc"}},
    ], include_sip_correlations=True)

    correlations = report["sip_transaction_correlations"]
    assert correlations["edge_count"] == 3
    left_scopes = {
        (edge["left"]["section_index"], edge["left"]["interface_id"])
        for edge in correlations["edges"]
    }
    assert left_scopes == {(0, 0), (0, 1), (1, 0)}
    for edge in correlations["edges"]:
        expected_scope = (edge["left"]["section_index"], edge["left"]["interface_id"])
        assert {
            (item["section_index"], item["interface_id"])
            for item in edge["left"]["evidence_refs"]
        } == {expected_scope}
        assert {
            (item["section_index"], item["interface_id"])
            for item in edge["right"]["evidence_refs"]
        } == {expected_scope}
        assert {item["message_type"] for item in edge["left"]["evidence_refs"]} == {"request", "response"}


def test_batch_sip_candidate_preserves_sip_tcp_contributing_frame_provenance():
    captures = [
        {"data": _sip_tcp_transaction_batch_capture("10.43.0.1", "10.43.0.2"), "capture_context": {"sensor_id": "tcp-client"}},
        {"data": _sip_tcp_transaction_batch_capture("10.43.1.1", "10.43.1.2"), "capture_context": {"sensor_id": "tcp-sbc"}},
    ]
    report = analyze_capture_batch(captures, include_sip_correlations=True)
    correlations = report["sip_transaction_correlations"]
    assert correlations["edge_count"] == 1
    edge = correlations["edges"][0]
    for side in (edge["left"], edge["right"]):
        request_frames = {
            item["frame"] for item in side["evidence_refs"]
            if item["message_type"] == "request"
        }
        response_frames = {
            item["frame"] for item in side["evidence_refs"]
            if item["message_type"] == "response"
        }
        assert request_frames == {4, 5}
        assert response_frames == {6, 7}
        assert {item["message_type"] for item in side["evidence_refs"]} == {"request", "response"}
        assert all(item["transport"] == "TCP" for item in side["evidence_refs"])


def test_batch_sip_candidate_rejects_missing_via_sent_by_and_weak_identity():
    weak = _sip_transaction_batch_capture(
        "10.44.0.1", "10.44.0.2", call_id="weak-via-sent-by",
        branch="z9hG4bK-weak-via-sent-by", sent_by="",
    )
    strong = _sip_transaction_batch_capture(
        "10.44.1.1", "10.44.1.2", call_id="weak-via-sent-by",
        branch="z9hG4bK-weak-via-sent-by", sent_by="dispatch-edge.example.invalid:5060",
    )
    result = analyze_capture_batch([
        {"data": weak, "capture_context": {"sensor_id": "weak"}},
        {"data": strong, "capture_context": {"sensor_id": "strong"}},
    ], include_sip_correlations=True)
    assert result["sip_transaction_correlations"]["edge_count"] == 0
    assert result["sip_transaction_correlations"]["skipped_counts"]["identity_incomplete_or_not_strong"] >= 1


def test_batch_sip_candidate_rejects_duplicate_identity_across_scopes_in_one_capture():
    frames = _correlation_sip_frames(
        "10.45.0.1", "10.45.0.2",
        "same-key-two-scopes", "z9hG4bK-same-key-two-scopes",
    )
    repeated = _correlation_pcapng_capture([[[*frames], [*frames]]])
    other = _correlation_pcapng_capture([[[*frames], [*frames]]])
    result = analyze_capture_batch([
        {"data": repeated, "capture_context": {"sensor_id": "sensor-a"}},
        {"data": other, "capture_context": {"sensor_id": "sensor-b"}},
    ], include_sip_correlations=True)
    correlations = result["sip_transaction_correlations"]
    assert correlations["edge_count"] == 0
    assert correlations["ambiguous_identity_group_count"] == 1
    assert correlations["skipped_counts"]["ambiguous_identity_within_capture_observation"] == 2


def _synthetic_sip_correlation_report(observation_index: int, evidence_count: int = 1):
    evidence = [{
        "frame": index + 1,
        "section_index": 0,
        "interface_id": 0,
        "transport": "UDP",
        "source_ip": "192.0.2.1",
        "destination_ip": "192.0.2.2",
    } for index in range(evidence_count)]
    return {
        "capture_point": f"Observation {observation_index}",
        "capture_role": "test",
        "capture_sha256": f"{observation_index + 1:064x}",
        "capture_observation": {
            "capture_id": f"{observation_index + 1:016x}",
            "input_sha256": f"{observation_index + 1:064x}",
            "observation_context": {},
        },
        "communication_analysis": {
            "observation_scope": {"section_index": 0, "interface_id": 0},
            "sip": {
                "transactions": [{
                    "call_id": "synthetic-bounded-key",
                    "via_branch": "z9hG4bK-synthetic-bounded",
                    "via_sent_by": "dispatch-edge.example.invalid:5060",
                    "cseq_number": 1,
                    "method": "OPTIONS",
                    "request_frames": [1],
                    "response_frames": [],
                    "state": "request_without_response_observed",
                    "correlation_quality": "strong",
                }],
                "messages": [{
                    "frame": 1,
                    "message_type": "request",
                    "transport": "UDP",
                    "evidence_locations": evidence,
                }],
            },
        },
    }


def test_sip_candidate_output_enforces_edge_and_evidence_reference_budgets(monkeypatch):
    from netparse import communication_correlations

    monkeypatch.setattr(communication_correlations, "_MAX_CANDIDATE_EDGES", 1)
    reports = [_synthetic_sip_correlation_report(i) for i in range(3)]
    result = communication_correlations.build_sip_transaction_correlations(reports)
    assert result["edge_count"] == 1
    assert result["skipped_counts"]["candidate_edge_output_limit"] == 2

    monkeypatch.setattr(communication_correlations, "_MAX_CANDIDATE_EDGES", 2000)
    monkeypatch.setattr(communication_correlations, "_MAX_TOTAL_CANDIDATE_EVIDENCE_REFS", 1)
    result = communication_correlations.build_sip_transaction_correlations(reports[:2])
    assert result["edge_count"] == 0
    assert result["skipped_counts"]["candidate_evidence_output_limit"] == 1
    assert result["emitted_evidence_ref_count"] == 0


def test_sip_candidate_bounds_retransmission_frame_and_evidence_previews():
    from netparse.communication_correlations import build_sip_transaction_correlations

    reports = [
        _synthetic_sip_correlation_report(0, evidence_count=80),
        _synthetic_sip_correlation_report(1, evidence_count=80),
    ]
    result = build_sip_transaction_correlations(reports)
    edge = result["edges"][0]
    assert len(edge["left"]["evidence_refs"]) == 16
    assert edge["left"]["evidence_refs_truncated"] is True
    assert edge["left"]["evidence_refs_observed"] == 80
    assert result["output_limits"]["total_candidate_evidence_refs"] == 40000


def test_bundle_shared_tuple_and_reused_payload_type_stays_ambiguous_without_mid_extension():
    call_id = "bundle-shared-transport-ambiguous"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"

    def bundle_sdp(address: str, rtp_port: int, rtcp_port: int, session_id: int) -> str:
        return (
            "v=0\r\n"
            f"o=- {session_id} 1 IN IP4 {address}\r\n"
            "s=bundle-shared-transport\r\n"
            f"c=IN IP4 {address}\r\n"
            "t=0 0\r\n"
            "a=group:BUNDLE audio-main audio-aux\r\n"
            f"m=audio {rtp_port} RTP/AVP 0\r\n"
            "a=mid:audio-main\r\n"
            "a=rtpmap:0 PCMU/8000\r\n"
            f"a=rtcp:{rtcp_port}\r\n"
            "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n"
            f"m=audio {rtp_port} RTP/AVP 0\r\n"
            "a=mid:audio-aux\r\n"
            "a=rtpmap:0 PCMU/8000\r\n"
            f"a=rtcp:{rtcp_port}\r\n"
            "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n"
        )

    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-bundle-ambiguous",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], bundle_sdp("10.0.0.1", 40000, 40001, 10))
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-bundle-ambiguous",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], bundle_sdp("10.0.0.2", 50000, 50001, 20))

    # No RTP MID extension element is present. Both bundled m-sections use
    # the same endpoint and PT, with an identical codec configuration.
    rtp_ssrc = 0x11111111
    rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, rtp_ssrc) + b"\x00" * 40

    # The RTCP RR shares the bundled RTCP endpoint and targets the same SSRC.
    reporter_ssrc = 0x22222222
    report_block = (
        rtp_ssrc.to_bytes(4, "big")
        + bytes([32])
        + bytes([0, 0, 1])
        + (100).to_bytes(4, "big")
        + (80).to_bytes(4, "big")
        + (0).to_bytes(4, "big")
        + (0).to_bytes(4, "big")
    )
    rr = bytes([0x81, 201, 0, 7]) + reporter_ssrc.to_bytes(4, "big") + report_block

    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp),
        _udp_frame("10.0.0.2", "10.0.0.1", 50001, 40001, rr),
    ]))
    communication = report["communication_analysis"]
    media = communication["media"]
    sdp = communication["sdp"]

    assert len(sdp["effective_media_contracts"]) == 2
    assert {item["mid"] for item in sdp["effective_media_contracts"]} == {"audio-main", "audio-aux"}
    assert media["rtp_candidate_packets"] >= 1
    assert media["rtp_confirmed_by_sdp_packets"] == 0
    assert report["packets"][2]["application"]["rtp_confirmed_by_sdp"] is False
    assert report["packets"][2]["application"]["sdp_match_status"] == "ambiguous_effective_sdp_contract"
    assert media["rtcp_candidate_datagrams"] == 1
    assert media["rtcp_confirmed_by_sdp_datagrams"] == 0
    assert report["packets"][3]["application"]["rtcp_confirmed_by_sdp"] is False
    assert report["packets"][3]["application"]["sdp_match_status"] == "ambiguous_effective_sdp_contract"
    assert media["confirmed_receiver_report_blocks"] == []
    assert media["media_leg_count"] == 0
    assert media["media_legs"] == []


def test_rtcp_report_target_is_scoped_to_media_section_when_ssrc_repeats():
    call_id = "rtcp-report-target-media-section-scope"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"

    def two_section_sdp(address: str, first_port: int, second_port: int, session_id: int) -> str:
        return (
            "v=0\r\n"
            f"o=- {session_id} 1 IN IP4 {address}\r\n"
            "s=rtcp-target-scope\r\n"
            f"c=IN IP4 {address}\r\n"
            "t=0 0\r\n"
            f"m=audio {first_port} RTP/AVP 0\r\n"
            "a=mid:audio-main\r\n"
            "a=rtpmap:0 PCMU/8000\r\n"
            f"a=rtcp:{first_port + 1}\r\n"
            f"m=audio {second_port} RTP/AVP 0\r\n"
            "a=mid:audio-aux\r\n"
            "a=rtpmap:0 PCMU/8000\r\n"
            f"a=rtcp:{second_port + 1}\r\n"
        )

    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-rtcp-target-scope",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], two_section_sdp("10.0.0.1", 40000, 41000, 10))
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-rtcp-target-scope",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], two_section_sdp("10.0.0.2", 50000, 51000, 20))

    target_ssrc = 0x11111111
    reporter_ssrc = 0x22222222
    first_rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, target_ssrc) + b"\x00" * 40
    second_rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 200, 320, target_ssrc) + b"\x00" * 40
    report_block = (
        target_ssrc.to_bytes(4, "big")
        + bytes([32])
        + bytes([0, 0, 1])
        + (100).to_bytes(4, "big")
        + (80).to_bytes(4, "big")
        + (0).to_bytes(4, "big")
        + (0).to_bytes(4, "big")
    )
    rr = bytes([0x81, 201, 0, 7]) + reporter_ssrc.to_bytes(4, "big") + report_block

    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, first_rtp),
        _udp_frame("10.0.0.1", "10.0.0.2", 41000, 51000, second_rtp),
        _udp_frame("10.0.0.2", "10.0.0.1", 50001, 40001, rr),
    ]))
    communication = report["communication_analysis"]
    media = communication["media"]

    assert media["rtp_confirmed_by_sdp_packets"] == 2
    assert media["rtcp_confirmed_by_sdp_datagrams"] == 1
    flows = media["rtp_flows"]
    assert len(flows) == 2
    assert {flow["ssrc"] for flow in flows} == {target_ssrc}
    assert {flow["media_index"] for flow in flows} == {0, 1}

    rr_block = media["confirmed_receiver_report_blocks"][0]
    assert rr_block["report_target_ssrc"] == target_ssrc
    assert rr_block["media_match"]["media_index"] == 0
    assert rr_block["media_match"]["mid"] == "audio-main"
    assert rr_block["reported_stream_count"] == 1
    scoped_flow = next(flow for flow in flows if flow["media_index"] == 0)
    assert rr_block["reported_stream_evidence_frames"] == scoped_flow["evidence_frames"]


def _sdp_with_group_test_sections(
    sections: list[tuple[str, int, list[str]]],
    group_lines: list[str] | None = None,
) -> str:
    lines = [
        "v=0",
        "o=- 1 1 IN IP4 192.0.2.10",
        "s=dispatch-test",
        "t=0 0",
    ]
    lines.extend(group_lines or [])
    for media, port, attributes in sections:
        lines.append(f"m={media} {port} RTP/AVP 0")
        lines.extend(attributes)
    return "\r\n".join(lines) + "\r\n"


def test_sdp_missing_mid_is_allowed_when_no_grouping_is_requested():
    parsed = parse_sdp(_sdp_with_group_test_sections([
        ("audio", 40000, []),
        ("video", 40002, []),
    ]))

    assert parsed["media_count"] == 2
    assert [section["mid"] for section in parsed["media"]] == [None, None]
    assert [section["mid_status"] for section in parsed["media"]] == ["missing", "missing"]
    assert parsed["group_analysis"]["status"] == "not_requested"
    assert parsed["group_analysis"]["groups"] == []


def test_sdp_grouping_is_disabled_when_any_media_section_lacks_mid():
    parsed = parse_sdp(_sdp_with_group_test_sections([
        ("audio", 40000, ["a=mid:audio"]),
        ("video", 40002, []),
    ], ["a=group:BUNDLE audio video"]))

    assert parsed["group_analysis"]["status"] == "disabled_missing_mid"
    assert parsed["group_analysis"]["groups"][0]["status"] == "disabled_missing_mid"
    assert all(section["mid"] is None or section["mid_status"] == "valid" for section in parsed["media"])


def test_sdp_duplicate_mid_attribute_in_one_section_is_not_silently_overwritten():
    parsed = parse_sdp(_sdp_with_group_test_sections([
        ("audio", 40000, ["a=mid:audio-first", "a=mid:audio-second"]),
        ("video", 40002, ["a=mid:video"]),
    ], ["a=group:BUNDLE audio-first video"]))

    assert parsed["media"][0]["mid"] is None
    assert parsed["media"][0]["mid_status"] == "duplicate_attribute"
    assert parsed["media"][0]["mid_attribute_count"] == 2
    assert parsed["group_analysis"]["status"] == "disabled_invalid_mid"


def test_sdp_mid_values_must_be_unique_across_media_sections():
    parsed = parse_sdp(_sdp_with_group_test_sections([
        ("audio", 40000, ["a=mid:shared"]),
        ("video", 40002, ["a=mid:shared"]),
    ], ["a=group:BUNDLE shared"]))

    assert [section["mid"] for section in parsed["media"]] == [None, None]
    assert [section["mid_status"] for section in parsed["media"]] == [
        "duplicate_session", "duplicate_session"
    ]
    assert parsed["group_analysis"]["status"] == "disabled_invalid_mid"


def test_sdp_mid_token_validation_rejects_empty_invalid_and_overlong_values():
    overlong = "x" * 129
    parsed = parse_sdp(_sdp_with_group_test_sections([
        ("audio", 40000, ["a=mid:"]),
        ("video", 40002, ["a=mid:has space"]),
        ("text", 40004, [f"a=mid:{overlong}"]),
    ]))

    assert [section["mid"] for section in parsed["media"]] == [None, None, None]
    assert [section["mid_status"] for section in parsed["media"]] == [
        "empty", "invalid_token", "too_long"
    ]


def test_sdp_group_line_with_unknown_mid_is_ignored_not_partially_applied():
    parsed = parse_sdp(_sdp_with_group_test_sections([
        ("audio", 40000, ["a=mid:audio"]),
        ("video", 40002, ["a=mid:video"]),
    ], [
        "a=group:BUNDLE audio missing-video",
        "a=group:BUNDLE audio video",
    ]))

    groups = parsed["group_analysis"]["groups"]
    assert [group["status"] for group in groups] == ["ignored_unknown_mid", "valid"]
    assert parsed["group_analysis"]["status"] == "partial"


def test_sdp_mid_may_appear_in_multiple_group_lines():
    parsed = parse_sdp(_sdp_with_group_test_sections([
        ("audio", 40000, ["a=mid:audio"]),
        ("video", 40002, ["a=mid:video"]),
        ("text", 40004, ["a=mid:text"]),
    ], [
        "a=group:BUNDLE audio video",
        "a=group:LS audio text",
    ]))

    groups = parsed["group_analysis"]["groups"]
    assert [group["status"] for group in groups] == ["valid", "valid"]
    assert parsed["group_analysis"]["status"] == "valid"


def test_sdp_bundle_group_cannot_include_rejected_zero_port_media():
    parsed = parse_sdp(_sdp_with_group_test_sections([
        ("audio", 40000, ["a=mid:audio"]),
        ("video", 0, ["a=mid:video"]),
    ], ["a=group:BUNDLE audio video"]))

    group = parsed["group_analysis"]["groups"][0]
    assert group["status"] == "invalid_rejected_media"
    assert parsed["media"][1]["active"] is False
    assert parsed["media"][1]["mid"] == "video"


def test_sdp_bundle_only_port_zero_is_valid_bundle_membership():
    parsed = parse_sdp(_sdp_with_group_test_sections([
        ("audio", 40000, ["a=mid:audio"]),
        ("video", 0, ["a=mid:video", "a=bundle-only"]),
    ], ["a=group:BUNDLE audio video"]))

    group = parsed["group_analysis"]["groups"][0]
    assert group["status"] == "valid"
    assert parsed["group_analysis"]["negotiation_state"] == "not_evaluated"
    assert parsed["media"][1]["active"] is False
    assert parsed["media"][1]["bundle_only"] is True
    assert parsed["media"][1]["mid"] == "video"


def test_sdp_mid_token_whitespace_is_not_trimmed_before_validation():
    parsed = parse_sdp(_sdp_with_group_test_sections([
        ("audio", 40000, ["a=mid: padded "]),
    ]))

    assert parsed["media"][0]["mid"] is None
    assert parsed["media"][0]["mid_status"] == "invalid_token"


def test_sdp_bundle_only_attribute_must_be_valueless():
    for bundle_only_attribute in ("a=bundle-only:yes", "a=bundle-only:"):
        parsed = parse_sdp(_sdp_with_group_test_sections([
            ("audio", 40000, ["a=mid:audio"]),
            ("video", 0, ["a=mid:video", bundle_only_attribute]),
        ], ["a=group:BUNDLE audio video"]))

        assert parsed["media"][1]["bundle_only"] is False
        assert parsed["group_analysis"]["groups"][0]["status"] == "invalid_rejected_media"


def test_sdp_media_section_cannot_belong_to_two_bundle_groups():
    parsed = parse_sdp(_sdp_with_group_test_sections([
        ("audio", 40000, ["a=mid:audio"]),
        ("video", 40002, ["a=mid:video"]),
        ("text", 40004, ["a=mid:text"]),
    ], [
        "a=group:BUNDLE audio video",
        "a=group:BUNDLE video text",
    ]))

    groups = parsed["group_analysis"]["groups"]
    assert [group["status"] for group in groups] == [
        "invalid_multiple_bundle_groups", "invalid_multiple_bundle_groups"
    ]
    assert parsed["group_analysis"]["status"] == "partial"


def test_sdp_retains_rejected_inactive_non_rtp_and_missing_connection_sections():
    payload = "\r\n".join([
        "v=0",
        "o=- 1 1 IN IP4 192.0.2.10",
        "s=dispatch-retention",
        "t=0 0",
        "m=audio 0 RTP/AVP 0",
        "a=mid:rejected-audio",
        "m=video 41002 RTP/AVP 96",
        "a=mid:inactive-video",
        "a=inactive",
        "m=application 41004 UDP/DTLS/SCTP webrtc-datachannel",
        "a=mid:data-channel",
    ]) + "\r\n"

    parsed = parse_sdp(payload)

    assert parsed["media_count"] == 3
    rejected, inactive, non_rtp = parsed["media"]
    assert (rejected["media"], rejected["port"], rejected["mid"]) == (
        "audio", 0, "rejected-audio"
    )
    assert rejected["active"] is False
    assert rejected["connection"] is None
    assert (inactive["media"], inactive["port"], inactive["mid"]) == (
        "video", 41002, "inactive-video"
    )
    assert inactive["direction"] == "inactive"
    assert inactive["connection"] is None
    assert (non_rtp["media"], non_rtp["protocol"], non_rtp["mid"]) == (
        "application", "UDP/DTLS/SCTP", "data-channel"
    )
    assert non_rtp["rtp_media"] is False
    assert non_rtp["connection"] is None


def test_sdp_oversized_attribute_line_does_not_drop_its_media_section():
    payload = "\r\n".join([
        "v=0",
        "o=- 1 1 IN IP4 192.0.2.10",
        "s=dispatch-truncation",
        "t=0 0",
        "m=audio 40000 RTP/AVP 0",
        "a=mid:" + ("x" * 4200),
    ]) + "\r\n"

    parsed = parse_sdp(payload)

    assert parsed["media_count"] == 1
    assert parsed["media"][0]["media"] == "audio"
    assert parsed["media"][0]["mid"] is None
    assert parsed["media"][0]["mid_status"] == "missing"
    assert any("4096-byte line limit" in item for item in parsed["diagnostics"])


def test_sdp_diagnostics_and_field_spans_are_bounded_without_losing_media_count():
    lines = [
        "v=0",
        "o=- 1 1 IN IP4 192.0.2.10",
        "s=dispatch-bounds",
        "t=0 0",
    ]
    lines.extend(["m=audio 40000 RTP/AVP 0"] * 520)
    lines.extend(["m=audio"] * 70)

    parsed = parse_sdp("\r\n".join(lines) + "\r\n")

    assert parsed["media_count"] == 520
    assert len(parsed["field_spans"]) == 512
    assert len(parsed["diagnostics"]) == 64


def test_sdp_payload_and_line_count_limits_reject_without_partial_parse():
    oversized_payload = (
        "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=dispatch-limit\r\nt=0 0\r\n"
        + "a=x:" + ("x" * (256 * 1024))
    )
    rejected_bytes = parse_sdp(oversized_payload)
    assert rejected_bytes["status"] == "rejected"
    assert rejected_bytes["media"] == []

    overlong_lines = "\r\n".join(
        ["v=0"] + [f"a=x:{index}" for index in range(2048)]
    )
    rejected_lines = parse_sdp(overlong_lines)
    assert rejected_lines["status"] == "rejected"
    assert rejected_lines["media"] == []



def test_rfc3264_sdp_offer_answer_direction_matrix():
    cases = [
        ("sendonly", "recvonly", True, ["offerer_to_answerer"]),
        ("sendonly", "inactive", True, []),
        ("sendonly", "sendonly", False, []),
        ("recvonly", "sendonly", True, ["answerer_to_offerer"]),
        ("recvonly", "inactive", True, []),
        ("recvonly", "recvonly", False, []),
        ("sendrecv", "sendrecv", True, ["offerer_to_answerer", "answerer_to_offerer"]),
        ("sendrecv", "sendonly", True, ["answerer_to_offerer"]),
        ("sendrecv", "recvonly", True, ["offerer_to_answerer"]),
        ("sendrecv", "inactive", True, []),
        ("inactive", "inactive", True, []),
        ("inactive", "sendonly", False, []),
    ]
    for offer_direction, answer_direction, compatible, allowed in cases:
        result = _sdp_media_direction_contract(offer_direction, answer_direction)
        assert result["compatible"] is compatible, (offer_direction, answer_direction, result)
        assert result["rtp_allowed_directions"] == allowed, (
            offer_direction, answer_direction, result
        )
        assert result["state"] == (
            "valid" if compatible else "offer_answer_direction_mismatch"
        )


def test_sdp_inactive_offer_answer_keeps_rtcp_but_never_confirms_rtp():
    call_id = "inactive-media-rtcp-remains"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-inactive-media"
    offer_sdp = _sdp_revision("10.0.0.1", 40000, 10, 1)
    answer_sdp = _sdp_revision("10.0.0.2", 50000, 20, 1).replace(
        "a=mid:audio\r\n", "a=mid:audio\r\na=inactive\r\n"
    )
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], offer_sdp)
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], answer_sdp)
    rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, 0x11111111) + b"\x00" * 40
    rr = bytes([0x80, 201, 0, 1]) + (0x22222222).to_bytes(4, "big")

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp),
        _udp_frame("10.0.0.2", "10.0.0.1", 50001, 40001, rr),
    ]))["communication_analysis"]

    contract = communication["sdp"]["effective_media_contracts"][0]
    assert contract["negotiated"] is True
    assert contract["active"] is False
    assert contract["state"] == "inactive"
    assert contract["direction_negotiation_state"] == "valid"
    assert contract["rtp_allowed_directions"] == []
    assert contract["rtcp_eligible"] is True
    # A muxed/ambiguous RTCP datagram may also remain an unconfirmed RTP candidate.
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 0
    assert communication["media"]["rtp_flow_count"] == 0
    assert communication["media"]["rtcp_candidate_datagrams"] == 1
    assert communication["media"]["rtcp_confirmed_by_sdp_datagrams"] == 1


def test_sdp_rtp_matching_obeys_the_negotiated_one_way_direction():
    call_id = "one-way-sdp-direction"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-one-way-direction"
    offer_sdp = _sdp_revision("10.0.0.1", 40000, 10, 1).replace(
        "a=mid:audio\r\n", "a=mid:audio\r\na=sendonly\r\n"
    )
    answer_sdp = _sdp_revision("10.0.0.2", 50000, 20, 1).replace(
        "a=mid:audio\r\n", "a=mid:audio\r\na=recvonly\r\n"
    )
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], offer_sdp)
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], answer_sdp)
    allowed_packets = [
        bytes([0x80, 0x00]) + struct.pack("!HII", sequence, sequence * 160, 0x11111111) + b"\x00" * 40
        for sequence in (100, 101, 102)
    ]
    forbidden = bytes([0x80, 0x00]) + struct.pack("!HII", 200, 320, 0x22222222) + b"\x00" * 40
    frames = [
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        *[_udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, payload) for payload in allowed_packets],
        _udp_frame("10.0.0.2", "10.0.0.1", 50000, 40000, forbidden),
    ]

    report = analyze_capture(_pcap(frames))
    communication = report["communication_analysis"]
    assert communication["sdp"]["effective_media_contracts"][0]["rtp_allowed_directions"] == [
        "offerer_to_answerer"
    ]
    assert communication["media"]["rtp_candidate_packets"] == 4
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 3
    assert "IMS_MEDIA_ONE_DIRECTION_VISIBLE" not in {
        item["code"] for item in communication["diagnostics"]
    }
    confirmed_packets = [
        packet for packet in report["packets"]
        if (packet.get("application") or {}).get("rtp_confirmed_by_sdp")
    ]
    assert len(confirmed_packets) == 3
    assert all(
        packet["application"]["media_match"]["rtp_direction"] == "offerer_to_answerer"
        for packet in confirmed_packets
    )


def test_one_direction_rtp_finding_requires_bidirectional_sdp_negotiation():
    call_id = "bidirectional-sdp-one-way-visible"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-bidirectional-one-way-visible"
    offer_sdp = _sdp_revision("10.0.0.1", 40000, 10, 1)
    answer_sdp = _sdp_revision("10.0.0.2", 50000, 20, 1)
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], offer_sdp)
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], answer_sdp)
    rtp_packets = [
        bytes([0x80, 0x00]) + struct.pack("!HII", sequence, sequence * 160, 0x11111111) + b"\x00" * 40
        for sequence in (100, 101, 102)
    ]
    frames = [
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        *[_udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, payload) for payload in rtp_packets],
    ]

    communication = analyze_capture(_pcap(frames))["communication_analysis"]
    contract = communication["sdp"]["effective_media_contracts"][0]
    assert contract["rtp_allowed_directions"] == [
        "offerer_to_answerer", "answerer_to_offerer",
    ]
    finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_MEDIA_ONE_DIRECTION_VISIBLE"
    )
    assert finding["severity"] == "warning"
    assert finding["confidence"] == "low"
    assert finding["evidence"] == [3, 4, 5]
    assert finding["knowledge"]["rule_id"] == "SDP-MEDIA-001"
    assert finding["knowledge"]["validation_status"] == "synthetic_regression_only"
    assert "not proof" in " ".join(finding["caveats"]).lower()

def test_sdp_incompatible_offer_answer_direction_does_not_activate_rtp_or_rtcp():
    call_id = "invalid-sdp-direction-pair"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-invalid-direction"
    offer_sdp = _sdp_revision("10.0.0.1", 40000, 10, 1).replace(
        "a=mid:audio\r\n", "a=mid:audio\r\na=sendonly\r\n"
    )
    answer_sdp = _sdp_revision("10.0.0.2", 50000, 20, 1).replace(
        "a=mid:audio\r\n", "a=mid:audio\r\na=sendonly\r\n"
    )
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], offer_sdp)
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], answer_sdp)
    rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, 0x11111111) + b"\x00" * 40
    rr = bytes([0x80, 201, 0, 1]) + (0x22222222).to_bytes(4, "big")

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp),
        _udp_frame("10.0.0.2", "10.0.0.1", 50001, 40001, rr),
    ]))["communication_analysis"]

    contract = communication["sdp"]["effective_media_contracts"][0]
    assert contract["negotiated"] is False
    assert contract["active"] is False
    assert contract["state"] == "offer_answer_direction_mismatch"
    assert contract["direction_negotiation_state"] == "offer_answer_direction_mismatch"
    assert contract["rtp_allowed_directions"] == []
    assert contract["rtcp_eligible"] is False
    assert communication["media"]["rtp_confirmed_by_sdp_packets"] == 0
    assert communication["media"]["rtcp_confirmed_by_sdp_datagrams"] == 0

    finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_SDP_OFFER_ANSWER_INCOMPATIBLE"
    )
    assert finding["severity"] == "warning"
    assert "direction" in finding["detail"].lower()
    assert set(finding["evidence"]) == {
        contract["offer_frame"], contract["answer_frame"]
    }
    assert finding["knowledge"]["rule_id"] == "SDP-OA-001"


def test_sdp_direction_inherits_session_level_attribute_and_defaults_to_sendrecv():
    session_level = _sdp_revision("10.0.0.1", 40000, 10, 1).replace(
        "t=0 0\r\n", "t=0 0\r\na=sendonly\r\n"
    )
    parsed_session_level = parse_sdp(session_level)
    assert parsed_session_level["direction"] == "sendonly"
    assert parsed_session_level["media"][0]["direction"] == "sendonly"

    default_sdp = _sdp_revision("10.0.0.1", 40000, 11, 1)
    parsed_default = parse_sdp(default_sdp)
    assert parsed_default["direction"] == "sendrecv"
    assert parsed_default["media"][0]["direction"] == "sendrecv"
    default_contract = _sdp_media_direction_contract(None, None)
    assert default_contract["compatible"] is True
    assert default_contract["rtp_allowed_directions"] == [
        "offerer_to_answerer", "answerer_to_offerer"
    ]


def test_b3_2_rtp_media_legs_are_observation_scoped_and_privacy_safe():
    call_id = "b3-2-media-leg-private-call-id"
    caller = "From: <sip:caller@example.invalid>;tag=caller-secret-tag"
    callee = "To: <sip:callee@example.invalid>;tag=callee-secret-tag"
    offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-b32-offer",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-b32-offer",
        caller, callee, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-b32-ack",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    rtp_a = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, 0x11111111) + b"\x00" * 40
    rtp_b = bytes([0x80, 0x00]) + struct.pack("!HII", 200, 320, 0x22222222) + b"\x00" * 40
    frames = [
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack),
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp_a),
        _udp_frame("10.0.0.2", "10.0.0.1", 50000, 40000, rtp_b),
    ]
    report = analyze_capture(_pcap(frames), filename="b3-2-media-leg.pcap")
    communication = report["communication_analysis"]
    media = communication["media"]
    legs = media["media_legs"]

    assert media["rtp_flow_count"] == 2
    assert media["media_leg_count"] == 2
    assert len(legs) == 2
    assert len({leg["media_leg_id"] for leg in legs}) == 2
    assert len({leg["media_epoch_id"] for leg in legs}) == 1
    assert {leg["rtp_direction"] for leg in legs} == {
        "offerer_to_answerer", "answerer_to_offerer",
    }
    assert all(leg["relation_state"] == "matched_local_sdp" for leg in legs)
    assert all(leg["observation_scope"] == communication["observation_scope"] for leg in legs)
    assert all(leg["observation_scope"]["capture_id"] == f'{report["capture_sha256"]}:0' for leg in legs)
    # Classic PCAP does not provide a PCAPNG interface ID; SLL2 ifindex stays link metadata.
    assert all(leg["observation_scope"]["interface_id"] is None for leg in legs)
    assert all(leg["media_section"] == {"media_index": 0, "mid": "audio"} for leg in legs)
    assert all(leg["evidence"]["frame_count"] == 1 for leg in legs)
    assert all(leg["evidence"]["preview_frames"] and not leg["evidence"]["truncated"] for leg in legs)
    assert all("call_id" not in leg and "dialog_tags" not in leg for leg in legs)
    assert all(call_id not in leg["media_leg_id"] for leg in legs)
    assert all("10.0.0.1" not in leg["media_leg_id"] for leg in legs)
    for leg in legs:
        flow = media["rtp_flows"][leg["rtp_flow_index"]]
        assert flow["media_leg_id"] == leg["media_leg_id"]
        assert flow["media_epoch_id"] == leg["media_epoch_id"]
        assert flow["evidence_frame_count"] == flow["packet_count"]
        assert flow["evidence_frames_truncated"] is False
        assert leg["rtp_datagram_byte_count"] == 52
        assert leg["rtp_payload_byte_count"] == 40


def test_b3_2_rtp_media_leg_evidence_preview_is_bounded_and_deterministic():
    call_id = "b3-2-media-leg-preview"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-b32-preview",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-b32-preview",
        caller, callee, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    frames = [
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
    ]
    for sequence in range(34):
        payload = bytes([0x80, 0x00]) + struct.pack(
            "!HII", 100 + sequence, (100 + sequence) * 160, 0xAABBCCDD,
        ) + (b"\x00" * 40)
        frames.append(_udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, payload))

    capture = _pcap(frames)
    report = analyze_capture(capture, filename="b3-2-evidence-preview.pcap")
    communication = report["communication_analysis"]
    media = communication["media"]
    assert media["rtp_flow_count"] == 1
    assert media["media_leg_count"] == 1
    leg = media["media_legs"][0]
    flow = media["rtp_flows"][0]
    assert leg["packet_count"] == 34
    assert leg["rtp_datagram_byte_count"] == 34 * 52
    assert leg["rtp_payload_byte_count"] == 34 * 40
    assert leg["evidence"]["frame_count"] == 34
    assert len(leg["evidence"]["preview_frames"]) == 32
    assert leg["evidence"]["truncated"] is True
    assert flow["evidence_frame_count"] == 34
    assert len(flow["evidence_frames"]) == 32
    assert flow["evidence_frames_truncated"] is True

    repeated = analyze_capture(capture, filename="same-bytes-different-name.pcap")
    repeated_leg = repeated["communication_analysis"]["media"]["media_legs"][0]
    assert repeated_leg["media_leg_id"] == leg["media_leg_id"]
    assert repeated_leg["media_epoch_id"] == leg["media_epoch_id"]


def test_b3_2_unmatched_rtp_candidates_do_not_become_media_legs():
    rtp = bytes([0x80, 0x00]) + struct.pack("!HII", 7, 1120, 0xAABBCCDD) + b"\x00" * 40
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp),
    ]), filename="b3-2-unmatched-candidate.pcap")
    media = report["communication_analysis"]["media"]
    assert media["rtp_unlinked_candidate_flow_count"] == 1
    candidate = media["rtp_unlinked_candidate_flows"][0]
    assert candidate["sdp_candidate_reason"] == "no_active_sdp_contract"
    assert candidate["sdp_candidate_counts"]["active_sdp_contract_count"] == 0
    finding = next(
        item for item in report["communication_analysis"]["diagnostics"]
        if item["code"] == "IMS_MEDIA_RTP_UNLINKED_CANDIDATE"
    )
    assert "No effective SDP media contract" in finding["detail"]
    assert finding["severity"] == "info"
    assert finding["confidence"] == "low"
    assert finding["finding_basis"] == "DERIVED"
    assert finding["metrics"]["candidate_reason"] == "no_active_sdp_contract"
    assert media["media_leg_count"] == 0
    assert media["media_legs"] == []



def test_rtp_endpoint_mismatch_candidate_requires_one_pt_compatible_active_section():
    call_id = "rtp-endpoint-mismatch-candidate"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-rtp-endpoint-mismatch"
    offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 40000))
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp("10.0.0.2", 50000))
    frames = [
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
    ]
    for sequence in (100, 101):
        rtp = bytes([0x80, 0x00]) + struct.pack(
            "!HII", sequence, sequence * 160, 0xAABBCCDD
        ) + b"\x00" * 40
        frames.append(_udp_frame("10.0.0.1", "10.0.0.2", 41000, 51000, rtp))

    report = analyze_capture(_pcap(frames))
    communication = report["communication_analysis"]
    media = communication["media"]
    assert media["rtp_flow_count"] == 0
    assert media["rtp_unlinked_candidate_flow_count"] == 0
    assert media["rtp_match_mismatch_candidate_flow_count"] == 1
    candidate = media["rtp_match_mismatch_candidate_flows"][0]
    assert candidate["mismatch_type"] == "endpoint_mismatch_candidate"
    assert candidate["packet_count"] == 2
    assert candidate["src_port"] == 41000
    assert candidate["dst_port"] == 51000
    assert candidate["accepted_payload_types"] == [0, 101]
    assert candidate["expected_rtp_endpoints"] == [
        {"ip": "10.0.0.1", "port": 40000},
        {"ip": "10.0.0.2", "port": 50000},
    ]

    finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_MEDIA_RTP_ENDPOINT_MISMATCH_CANDIDATE"
    )
    assert finding["severity"] == "info"
    assert finding["confidence"] == "low"
    assert finding["finding_basis"] == "DERIVED"
    assert finding["evidence"] == [1, 2, 3, 4]
    assert finding["knowledge"]["rule_id"] == "RTP-MATCH-001"
    assert finding["knowledge"]["validation_status"] == "synthetic_regression_only"
    assert any("NAT" in caveat or "relay" in caveat for caveat in finding["caveats"])
    assert "IMS_MEDIA_RTP_ENDPOINT_MISMATCH_CANDIDATE" not in {
        item["code"] for item in communication["diagnostics"]
        if item["confidence"] == "high"
    }


def test_rtp_payload_type_mismatch_candidate_requires_unique_endpoint_overlap():
    call_id = "rtp-payload-type-mismatch-candidate"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-rtp-payload-mismatch"
    offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 40000))
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp("10.0.0.2", 50000))
    frames = [
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
    ]
    for sequence in (200, 201):
        rtp = bytes([0x80, 0x08]) + struct.pack(
            "!HII", sequence, sequence * 160, 0x11223344
        ) + b"\x00" * 40
        frames.append(_udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp))

    report = analyze_capture(_pcap(frames))
    communication = report["communication_analysis"]
    media = communication["media"]
    assert media["rtp_flow_count"] == 0
    assert media["rtp_match_mismatch_candidate_flow_count"] == 1
    candidate = media["rtp_match_mismatch_candidate_flows"][0]
    assert candidate["mismatch_type"] == "payload_type_mismatch_candidate"
    assert candidate["payload_type"] == 8
    assert candidate["accepted_payload_types"] == [0, 101]
    finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_MEDIA_RTP_PAYLOAD_TYPE_MISMATCH_CANDIDATE"
    )
    assert finding["severity"] == "info"
    assert finding["confidence"] == "low"
    assert finding["finding_basis"] == "DERIVED"
    assert finding["evidence"] == [1, 2, 3, 4]
    assert finding["knowledge"]["rule_id"] == "RTP-MATCH-001"
    assert finding["knowledge"]["validation_status"] == "synthetic_regression_only"
    assert "codec-negotiation fault" in finding["recommendation"]


def test_rtp_mismatch_candidate_stays_generic_when_multiple_media_sections_match_payload_type():
    call_id = "rtp-mismatch-ambiguous-media-sections"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-rtp-mismatch-ambiguous"
    offer_sdp = _sdp("10.0.0.1", 40000) + (
        "m=audio 40002 RTP/AVP 0 101\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=rtpmap:101 telephone-event/8000\r\n"
    )
    answer_sdp = _sdp("10.0.0.2", 50000) + (
        "m=audio 50002 RTP/AVP 0 101\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=rtpmap:101 telephone-event/8000\r\n"
    )
    offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], offer_sdp)
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], answer_sdp)
    rtp = bytes([0x80, 0x00]) + struct.pack(
        "!HII", 300, 48000, 0x55667788
    ) + b"\x00" * 40
    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 41000, 51000, rtp),
    ]))
    communication = report["communication_analysis"]
    media = communication["media"]
    assert media["rtp_match_mismatch_candidate_flow_count"] == 0
    assert media["rtp_unlinked_candidate_flow_count"] == 1
    codes = {item["code"] for item in communication["diagnostics"]}
    assert "IMS_MEDIA_RTP_UNLINKED_CANDIDATE" in codes
    assert "IMS_MEDIA_RTP_ENDPOINT_MISMATCH_CANDIDATE" not in codes
    assert "IMS_MEDIA_RTP_PAYLOAD_TYPE_MISMATCH_CANDIDATE" not in codes



def test_rtp_payload_type_mismatch_requires_exact_endpoint_pair_and_permitted_direction():
    call_id = "rtp-pt-mismatch-boundary"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-rtp-pt-mismatch-boundary"
    offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 81, 1).replace(
        "a=mid:audio\r\n", "a=mid:audio\r\na=sendonly\r\n"
    ))
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 82, 1).replace(
        "a=mid:audio\r\n", "a=mid:audio\r\na=recvonly\r\n"
    ))
    rtp_pt8_wrong_port = bytes([0x80, 0x08]) + struct.pack(
        "!HII", 101, 320, 0x22222222
    ) + b"\x00" * 40
    rtp_pt8_disallowed_reverse = bytes([0x80, 0x08]) + struct.pack(
        "!HII", 102, 480, 0x33333333
    ) + b"\x00" * 40

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 40000, 50001, rtp_pt8_wrong_port),
        _udp_frame("10.0.0.2", "10.0.0.1", 50000, 40000, rtp_pt8_disallowed_reverse),
    ]))["communication_analysis"]

    codes = {item["code"] for item in communication["diagnostics"]}
    assert "IMS_MEDIA_RTP_PAYLOAD_TYPE_MISMATCH_CANDIDATE" not in codes
    assert communication["media"]["rtp_match_mismatch_candidate_flow_count"] == 0
    assert communication["media"]["rtp_unlinked_candidate_flow_count"] == 2
    assert "IMS_MEDIA_RTP_UNLINKED_CANDIDATE" in codes



def test_sdp_rtp_multiport_endpoint_pairs_are_correlated_or_explicitly_unknown():
    def multiport_sdp(
        address: str,
        port_spec: str,
        extra_attributes: str = "",
        extra_connection_lines: str = "",
    ) -> str:
        return (
            "v=0\r\n"
            "o=- 77 1 IN IP4 " + address + "\r\n"
            "s=dispatch-multiport\r\n"
            "c=IN IP4 " + address + "\r\n"
            "t=0 0\r\n"
            "m=audio " + port_spec + " RTP/AVP 0\r\n"
            + extra_connection_lines
            + "a=mid:audio\r\n"
            "a=rtpmap:0 PCMU/8000\r\n"
            + extra_attributes
        )

    def build_report(
        call_id: str,
        offer_port_spec: str,
        answer_port_spec: str,
        offer_attributes: str = "",
        answer_attributes: str = "",
        include_media: bool = False,
        offer_extra_connection_lines: str = "",
        answer_extra_connection_lines: str = "",
    ):
        from_header = "From: <sip:caller@example.invalid>;tag=caller"
        invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
            "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-multiport-" + call_id,
            from_header, "To: <sip:callee@example.invalid>",
            "Call-ID: " + call_id, "CSeq: 1 INVITE",
            "Content-Type: application/sdp",
        ], multiport_sdp(
            "10.0.0.1", offer_port_spec, offer_attributes, offer_extra_connection_lines
        ))
        answer = _sip("SIP/2.0 200 OK", [
            "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-multiport-" + call_id,
            from_header, "To: <sip:callee@example.invalid>;tag=callee",
            "Call-ID: " + call_id, "CSeq: 1 INVITE",
            "Content-Type: application/sdp",
        ], multiport_sdp(
            "10.0.0.2", answer_port_spec, answer_attributes, answer_extra_connection_lines
        ))
        offer_media_ip = (
            "10.0.0.10" if call_id == "multiport-multiple-connection-lines"
            else "10.0.0.9" if call_id == "multiport-connection-address-suffix"
            else "10.0.0.1"
        )
        answer_media_ip = (
            "10.0.0.11" if call_id == "multiport-multiple-connection-lines"
            else "10.0.0.8" if call_id == "multiport-connection-address-suffix"
            else "10.0.0.2"
        )
        frames = [
            _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
            _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        ]
        if include_media:
            def rtp(sequence: int) -> bytes:
                return bytes([0x80, 0x00]) + struct.pack("!HII", sequence, 160, 0x01020304) + b"\x00" * 32
            def rtcp(ssrc: int) -> bytes:
                return bytes([0x80, 200, 0, 6]) + struct.pack(
                    "!IIIIII", ssrc, 1, 2, 3, 4, 5
                )
            frames.extend([
                _udp_frame(offer_media_ip, answer_media_ip, 40000, 50000, rtp(1)),
                _udp_frame(offer_media_ip, answer_media_ip, 40002, 50002, rtp(2)),
                _udp_frame(offer_media_ip, answer_media_ip, 40001, 50001, rtcp(0x11111111)),
                _udp_frame(offer_media_ip, answer_media_ip, 40003, 50003, rtcp(0x22222222)),
            ])
        return analyze_capture(_pcap(frames))

    supported = build_report(
        "multiport-supported", "40000/2", "50000/2", include_media=True,
    )
    supported_communication = supported["communication_analysis"]
    supported_contract = supported_communication["sdp"]["effective_media_contracts"][0]
    assert supported_contract["offer_port_count"] == 2
    assert supported_contract["answer_port_count"] == 2
    assert supported_contract["multiport_endpoint_status"] == "supported_rtp_rtcp_pairs"
    assert supported_contract["offer_rtp_endpoints"] == [
        ("10.0.0.1", 40000), ("10.0.0.1", 40002),
    ]
    assert supported_contract["answer_rtp_endpoints"] == [
        ("10.0.0.2", 50000), ("10.0.0.2", 50002),
    ]
    assert supported_contract["rtcp_endpoints"] == [
        ("10.0.0.1", 40001), ("10.0.0.1", 40003),
        ("10.0.0.2", 50001), ("10.0.0.2", 50003),
    ]
    assert supported_communication["media"]["rtp_confirmed_by_sdp_packets"] == 2
    assert supported_communication["media"]["rtp_flow_count"] == 2
    assert supported_communication["media"]["rtcp_candidate_datagrams"] == 2
    assert supported_communication["media"]["rtcp_confirmed_by_sdp_datagrams"] == 2

    unsupported_cases = [
        ("multiport-explicit-rtcp", "40000/2", "50000/2",
         "a=rtcp:40010\r\n", "a=rtcp:50010\r\n"),
        ("multiport-rtcp-mux", "40000/2", "50000/2",
         "a=rtcp-mux\r\n", "a=rtcp-mux\r\n"),
        ("multiport-count-mismatch", "40000/2", "50000",
         "", ""),
        ("multiport-odd-base", "40001/2", "50000/2",
         "", ""),
        ("multiport-range-overflow", "65534/2", "50000/2",
         "", ""),
        ("multiport-multiple-connection-lines", "40000/2", "50000/2",
         "", ""),
        ("multiport-connection-address-suffix", "40000/2", "50000/2",
         "", ""),
    ]
    for call_id, offer_port, answer_port, offer_attrs, answer_attrs in unsupported_cases:
        report = build_report(
            call_id, offer_port, answer_port, offer_attrs, answer_attrs,
            include_media=True,
            offer_extra_connection_lines=(
                "c=IN IP4 10.0.0.9/127/2\r\n"
                if call_id == "multiport-connection-address-suffix"
                else (
                    "c=IN IP4 10.0.0.9\r\n"
                    "c=IN IP4 10.0.0.10\r\n"
                    if call_id == "multiport-multiple-connection-lines" else ""
                )
            ),
            answer_extra_connection_lines=(
                "c=IN IP4 10.0.0.8/127/2\r\n"
                if call_id == "multiport-connection-address-suffix"
                else (
                    "c=IN IP4 10.0.0.8\r\n"
                    "c=IN IP4 10.0.0.11\r\n"
                    if call_id == "multiport-multiple-connection-lines" else ""
                )
            ),
        )
        contract = report["communication_analysis"]["sdp"]["effective_media_contracts"][0]
        assert contract["multiport_endpoint_status"] == "unknown", call_id
        assert contract["multiport_endpoint_reason"] is not None, call_id
        assert contract["rtp_endpoints"] == [], call_id
        assert contract["rtcp_endpoints"] == [], call_id
        assert contract["state"] == "multiport_endpoint_association_unresolved", call_id
        media = report["communication_analysis"]["media"]
        assert media["rtp_confirmed_by_sdp_packets"] == 0, call_id
        assert media["rtcp_confirmed_by_sdp_datagrams"] == 0, call_id
        unlinked_rtp = media.get("rtp_unlinked_candidate_flows") or []
        assert unlinked_rtp, call_id
        assert unlinked_rtp[0]["sdp_match_status"] == (
            "multiport_endpoint_association_unresolved"
        ), call_id
        rtcp_candidates = [
            packet for packet in report["packets"]
            if packet.get("application", {}).get("rtcp", {}).get("status") == "candidate"
        ]
        assert rtcp_candidates, call_id
        assert all(
            packet.get("application", {}).get("sdp_match_status")
            == "multiport_endpoint_association_unresolved"
            for packet in rtcp_candidates
        ), call_id


def test_unlinked_rtp_candidate_reason_distinguishes_payload_and_direction():
    def build_report(call_id, offer_sdp, answer_sdp, source, destination, payload_type):
        caller = "From: <sip:caller@example.invalid>;tag=caller"
        callee = "To: <sip:callee@example.invalid>;tag=callee"
        branch = "z9hG4bK-unlinked-reason-" + call_id
        offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
            f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
            caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
            "CSeq: 1 INVITE", "Content-Type: application/sdp",
        ], offer_sdp)
        answer = _sip("SIP/2.0 200 OK", [
            f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
            caller, callee, f"Call-ID: {call_id}",
            "CSeq: 1 INVITE", "Content-Type: application/sdp",
        ], answer_sdp)
        rtp = bytes([0x80, payload_type]) + struct.pack(
            "!HII", 500, 80000, 0xAABBCCDD
        ) + b"\x00" * 40
        return analyze_capture(_pcap([
            _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, offer),
            _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
            _udp_frame(source[0], destination[0], source[1], destination[1], rtp),
        ]))["communication_analysis"]

    offer = _sdp_revision("10.0.0.1", 40000, 91, 1)
    answer = _sdp_revision("10.0.0.2", 50000, 92, 1)

    # PT overlaps the SDP endpoint only partially; the unique mismatch
    # finding is intentionally not emitted because the complete tuple differs.
    pt_mismatch = build_report(
        "partial-tuple-pt-mismatch", offer, answer,
        ("10.0.0.1", 40000), ("10.0.0.2", 50001), 8,
    )
    pt_flow = pt_mismatch["media"]["rtp_unlinked_candidate_flows"][0]
    assert pt_flow["sdp_candidate_reason"] == "payload_type_mismatch"
    assert pt_flow["sdp_candidate_counts"]["endpoint_candidate_count"] == 1
    assert pt_flow["sdp_candidate_counts"]["payload_type_candidate_count"] == 0
    pt_finding = next(
        item for item in pt_mismatch["diagnostics"]
        if item["code"] == "IMS_MEDIA_RTP_UNLINKED_CANDIDATE"
    )
    assert "payload type" in pt_finding["detail"].lower()
    assert pt_finding["metrics"]["candidate_reason"] == "payload_type_mismatch"

    # The SDP allows offerer->answerer only; the reverse packet is not allowed.
    one_way_offer = offer.replace("a=mid:audio\r\n", "a=mid:audio\r\na=sendonly\r\n")
    one_way_answer = answer.replace("a=mid:audio\r\n", "a=mid:audio\r\na=recvonly\r\n")
    direction = build_report(
        "direction-not-permitted", one_way_offer, one_way_answer,
        ("10.0.0.2", 50000), ("10.0.0.1", 40000), 0,
    )
    direction_flow = direction["media"]["rtp_unlinked_candidate_flows"][0]
    assert direction_flow["sdp_candidate_reason"] == "direction_not_permitted"
    assert direction_flow["sdp_candidate_counts"]["direction_match_candidate_count"] == 0
    direction_finding = next(
        item for item in direction["diagnostics"]
        if item["code"] == "IMS_MEDIA_RTP_UNLINKED_CANDIDATE"
    )
    assert "direction is not permitted" in direction_finding["detail"].lower()


def test_unlinked_rtp_candidate_reason_endpoint_mismatch_when_multiple_sections_compete():
    call_id = "unlinked-endpoint-mismatch-competing-sections"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-unlinked-endpoint-competition"
    offer_sdp = _sdp("10.0.0.1", 40000) + (
        "m=audio 40002 RTP/AVP 0 101\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=rtpmap:101 telephone-event/8000\r\n"
    )
    answer_sdp = _sdp("10.0.0.2", 50000) + (
        "m=audio 50002 RTP/AVP 0 101\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=rtpmap:101 telephone-event/8000\r\n"
    )
    offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], offer_sdp)
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], answer_sdp)
    rtp = bytes([0x80, 0x00]) + struct.pack(
        "!HII", 600, 96000, 0x11223344
    ) + b"\x00" * 40
    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.2", 41000, 51000, rtp),
    ]))["communication_analysis"]
    flow = communication["media"]["rtp_unlinked_candidate_flows"][0]
    assert flow["sdp_candidate_reason"] == "endpoint_mismatch"
    assert flow["sdp_candidate_counts"]["payload_type_candidate_count"] == 2
    assert flow["sdp_candidate_counts"]["endpoint_candidate_count"] == 0
    finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_MEDIA_RTP_UNLINKED_CANDIDATE"
    )
    assert "endpoint" in finding["detail"].lower()
    assert "NAT" in finding["recommendation"] or "relay" in finding["recommendation"]


def test_unlinked_rtp_candidate_reason_distinguishes_ambiguous_direction():
    call_id = "unlinked-direction-ambiguous"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-unlinked-direction-ambiguous"
    offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 40000))
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 40000))
    rtp = bytes([0x80, 0x00]) + struct.pack(
        "!HII", 700, 112000, 0x55667788
    ) + b"\x00" * 40
    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.1", 40000, 40000, offer),
        _udp_frame("10.0.0.1", "10.0.0.1", 40000, 40000, answer),
        _udp_frame("10.0.0.1", "10.0.0.1", 40000, 40000, rtp),
    ]))["communication_analysis"]
    flow = communication["media"]["rtp_unlinked_candidate_flows"][0]
    assert flow["sdp_candidate_reason"] == "direction_ambiguous"
    assert flow["sdp_candidate_counts"]["direction_ambiguous_candidate_count"] == 1


def test_unlinked_rtp_candidate_reason_preserves_multiport_unknown_and_scopes_it_by_address():
    call_id = "unlinked-multiport-unknown-scope"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    branch = "z9hG4bK-unlinked-multiport-unknown"
    offer_sdp = _sdp_revision("10.0.0.1", 40000, 901, 1).replace(
        "m=audio 40000 RTP/AVP 0", "m=audio 40000/2 RTP/AVP 0"
    ).replace("a=mid:audio\r\n", "a=mid:audio\r\na=rtcp-mux\r\n")
    answer_sdp = _sdp_revision("10.0.0.2", 50000, 902, 1).replace(
        "m=audio 50000 RTP/AVP 0", "m=audio 50000/2 RTP/AVP 0"
    ).replace("a=mid:audio\r\n", "a=mid:audio\r\na=rtcp-mux\r\n")
    offer = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], offer_sdp)
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}",
        caller, callee, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], answer_sdp)
    rtp = bytes([0x80, 0x00]) + struct.pack(
        "!HII", 800, 128000, 0xAABBCCDD
    ) + b"\x00" * 40

    communication = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, offer),
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        # This is a plausible later pair under the SDP address scope, but
        # rtcp-mux + multi-port mapping is deliberately unresolved.
        _udp_frame("10.0.0.1", "10.0.0.2", 40002, 50002, rtp),
        # Same PT, unrelated addresses: must not inherit the multi-port reason.
        _udp_frame("10.0.0.3", "10.0.0.4", 60000, 60001, rtp),
    ]))["communication_analysis"]
    media = communication["media"]
    assert media["rtp_flow_count"] == 0
    assert media["media_leg_count"] == 0
    assert media["rtp_unlinked_candidate_flow_count"] == 2
    flows = {flow["sdp_candidate_reason"]: flow for flow in media["rtp_unlinked_candidate_flows"]}

    unresolved = flows["multiport_endpoint_association_unresolved"]
    assert unresolved["sdp_match_status"] == "multiport_endpoint_association_unresolved"
    assert unresolved["sdp_candidate_counts"]["active_sdp_contract_count"] == 1
    assert unresolved["sdp_candidate_counts"]["unresolved_multiport_candidate_count"] == 1
    assert unresolved["codec"] is None

    unrelated = flows["endpoint_mismatch"]
    assert unrelated["sdp_match_status"] == "no_effective_sdp_contract_at_packet_time"
    assert unrelated["sdp_candidate_counts"]["unresolved_multiport_candidate_count"] == 0

    finding = next(
        item for item in communication["diagnostics"]
        if item["code"] == "IMS_MEDIA_RTP_UNLINKED_CANDIDATE"
        and item["metrics"]["candidate_reason"] == "multiport_endpoint_association_unresolved"
    )
    assert finding["severity"] == "info"
    assert finding["confidence"] == "low"
    assert finding["finding_basis"] == "DERIVED"
    assert "multi-port" in finding["detail"].lower()
    assert "do not associate by the base port" in finding["recommendation"].lower()
    assert finding["metrics"]["candidate_counts"]["unresolved_multiport_candidate_count"] == 1
    assert "Call-ID" in " ".join(finding["caveats"])
    assert "RTP-MATCH-001" in " ".join(finding["caveats"])
    assert "IMS_MEDIA_RTP_ENDPOINT_MISMATCH_CANDIDATE" not in {
        item["code"] for item in communication["diagnostics"]
    }


def test_rtcp_report_direction_uses_exact_sdp_endpoint_pairs_when_media_ips_overlap():
    call_id = "rtcp-direction-overlapping-ips"
    from_header = "From: <sip:caller@example.invalid>;tag=caller"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=callee"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.10:5060;branch=z9hG4bK-rtcp-overlap",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 40000))
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.10:5060;branch=z9hG4bK-rtcp-overlap",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 50000))

    # The same SSRC appears on two distinct negotiated directions. Because
    # both media peers share an IP, reporter-IP-only matching would include
    # both flows as inbound to the answerer.
    target_ssrc = 0x33333333
    rtp_forward = (
        bytes([0x80, 0x00])
        + struct.pack("!HII", 100, 160, target_ssrc)
        + b"\\x00" * 32
    )
    rtp_reverse = (
        bytes([0x80, 0x00])
        + struct.pack("!HII", 200, 320, target_ssrc)
        + b"\\x00" * 32
    )
    reporter_ssrc = 0x22222222
    report_block = (
        target_ssrc.to_bytes(4, "big")
        + bytes([128])
        + bytes([0, 0, 3])
        + (100).to_bytes(4, "big")
        + (80).to_bytes(4, "big")
        + (1).to_bytes(4, "big")
        + (2).to_bytes(4, "big")
    )
    rr = bytes([0x81, 201, 0, 7]) + reporter_ssrc.to_bytes(4, "big") + report_block

    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.10", "10.0.0.20", 5060, 5060, invite),
        _udp_frame("10.0.0.20", "10.0.0.10", 5060, 5060, answer),
        _udp_frame("10.0.0.1", "10.0.0.1", 40000, 50000, rtp_forward),
        _udp_frame("10.0.0.1", "10.0.0.1", 50000, 40000, rtp_reverse),
        _udp_frame("10.0.0.1", "10.0.0.1", 50001, 40001, rr),
    ]))
    media = report["communication_analysis"]["media"]
    rr_blocks = media["confirmed_receiver_report_blocks"]
    assert len(rr_blocks) == 1
    rr_block = rr_blocks[0]
    assert rr_block["reporter_side"] == "answerer"
    assert rr_block["report_target_ssrc"] == target_ssrc
    assert rr_block["reported_stream_count"] == 2
    assert rr_block["reported_stream_direction"] == "inbound_to_reporter"
    # Only the offerer->answerer flow is inbound to the answerer. Do not
    # include the reverse flow simply because both endpoints share an IP.
    assert rr_block["reported_stream_evidence_frames"] == [3]


def test_rtcp_report_cannot_borrow_sdp_contract_across_pcapng_scope():
    call_id = "rtcp-cross-capture-scope-isolation"
    from_header = "From: <sip:caller@example.invalid>;tag=scope-from"
    to_base = "To: <sip:callee@example.invalid>"
    to_tagged = to_base + ";tag=scope-to"
    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.10:5060;branch=z9hG4bK-rtcp-scope",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 40000))
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.10:5060;branch=z9hG4bK-rtcp-scope",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.2", 50000))

    target_ssrc = 0x11111111
    reporter_ssrc = 0x22222222
    rtp = (
        bytes([0x80, 0x00])
        + struct.pack("!HII", 10, 160, target_ssrc)
        + b"\\x00" * 32
    )
    report_block = (
        target_ssrc.to_bytes(4, "big")
        + bytes([0])
        + bytes([0, 0, 0])
        + (10).to_bytes(4, "big")
        + (0).to_bytes(4, "big")
        + (0).to_bytes(4, "big")
        + (0).to_bytes(4, "big")
    )
    rr = bytes([0x81, 201, 0, 7]) + reporter_ssrc.to_bytes(4, "big") + report_block

    frames = [
        (_udp_frame("10.0.0.10", "10.0.0.20", 5060, 5060, invite), 0, 0, True),
        (_udp_frame("10.0.0.20", "10.0.0.10", 5060, 5060, answer), 0, 0, True),
        (_udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp), 0, 0, True),
        # Same negotiated media tuple and SSRC, but a distinct PCAPNG Section.
        (_udp_frame("10.0.0.2", "10.0.0.1", 50001, 40001, rr), 1, 0, True),
        # Same negotiated media tuple and SSRC, but a distinct interface.
        (_udp_frame("10.0.0.2", "10.0.0.1", 50001, 40001, rr), 0, 1, False),
    ]
    parsed = [
        decode_packet(CapturePacket(
            index=index, timestamp=float(index),
            captured_len=len(frame), original_len=len(frame),
            link_type=276, data=frame, interface_id=interface_id,
            section_index=section_index, timestamp_available=timestamp_available,
        ))
        for index, (frame, section_index, interface_id, timestamp_available)
        in enumerate(frames, start=1)
    ]

    report = _build_scoped_communication_analysis(
        parsed, [], capture_id="scope-isolation-test", tcp_mode="full",
    )
    assert report["status"] == "scope_partitioned"
    assert report["observation_count"] == 3
    assert report["cross_scope_correlation"]["status"] == "not_performed"
    by_scope = {
        (item["observation_scope"]["section_index"], item["observation_scope"]["interface_id"]): item["analysis"]
        for item in report["observations"]
    }
    assert set(by_scope) == {(0, 0), (1, 0), (0, 1)}
    local_media = by_scope[(0, 0)]["media"]
    assert local_media["rtp_flow_count"] == 1
    assert local_media["rtcp_candidate_datagrams"] == 0
    for foreign_scope in ((1, 0), (0, 1)):
        media = by_scope[foreign_scope]["media"]
        assert media["rtcp_candidate_datagrams"] == 1
        assert media["rtcp_confirmed_by_sdp_datagrams"] == 0
        assert media["confirmed_receiver_report_blocks"] == []
        assert media["unmatched_receiver_report_packet_count"] == 1
        assert any("could not be uniquely linked" in item for item in media["quality_limitations"])
    # The interface-1 packet has no timestamp; it must not be assigned the
    # wall-clock time of the valid Section-0/interface-0 SDP exchange.
    interface_report = by_scope[(0, 1)]
    assert interface_report["sip"]["message_count"] == 0
    assert interface_report["media"]["confirmed_rtcp_report_blocks"] == []

 

def test_b4_3_characterizes_effective_media_interval_and_matching_bye_release_frame():
    call_id = "b4-3-media-release-boundary"
    caller = "From: <sip:caller@example.invalid>;tag=caller"
    callee = "To: <sip:callee@example.invalid>;tag=callee"
    invite_branch = "z9hG4bK-b4-3-invite"
    reinvite_branch = "z9hG4bK-b4-3-reinvite"
    bye_branch = "z9hG4bK-b4-3-bye"

    invite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, "To: <sip:callee@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 40000, 10, 1))
    answer = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={invite_branch}",
        caller, callee, f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 50000, 20, 1))
    ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-b4-3-ack",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    reinvite = _sip("INVITE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={reinvite_branch}",
        caller, callee, f"Call-ID: {call_id}",
        "CSeq: 2 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.1", 41000, 10, 2))
    reinvite_ok = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={reinvite_branch}",
        caller, callee, f"Call-ID: {call_id}",
        "CSeq: 2 INVITE", "Content-Type: application/sdp",
    ], _sdp_revision("10.0.0.2", 51000, 20, 2))
    reinvite_ack = _sip("ACK sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-b4-3-reinvite-ack",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 2 ACK",
    ])
    bye = _sip("BYE sip:callee@example.invalid SIP/2.0", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={bye_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 3 BYE",
    ])
    bye_ok = _sip("SIP/2.0 200 OK", [
        f"Via: SIP/2.0/UDP 10.0.0.1:5060;branch={bye_branch}",
        caller, callee, f"Call-ID: {call_id}", "CSeq: 3 BYE",
    ])

    report = analyze_capture(_pcap([
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite),       # 1
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, answer),       # 2
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack),          # 3
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, reinvite),     # 4
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, reinvite_ok),  # 5
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, reinvite_ack),# 6
        _udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, bye),         # 7
        _udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, bye_ok),      # 8
    ]), filename="b4-3-media-release-boundary.pcap")
    communication = report["communication_analysis"]

    contracts = communication["sdp"]["effective_media_contracts"]
    assert len(contracts) == 2
    contracts_by_answer = {item["answer_frame"]: item for item in contracts}
    original = contracts_by_answer[2]
    revised = contracts_by_answer[5]
    assert original["effective_until"] == revised["effective_from"]
    assert original["release_frame"] is None
    assert revised["effective_until"] is not None
    assert revised["release_frame"] == 8
    assert revised["release_response_code"] == 200

    dialogs = communication["calls"]["groups"][0]["dialogs"]
    assert len(dialogs) == 1
    dialog = dialogs[0]
    assert set(dialog["local_or_remote_tags"]) == {"caller", "callee"}
    assert dialog["state"] == "released_observed"
    assert 8 in {item["frame"] for item in dialog["timeline"]}

    # Lifecycle and media facts are already emitted inside the same scoped
    # analysis. The next B4-3 projector can join by exact Dialog identity and
    # frame evidence without reconstructing SIP/SDP or copying sensitive ids.
    lifecycle = communication["communication_lifecycle"]
    assert lifecycle["dialog_count"] == 1
    projected_dialog = lifecycle["dialogs"][0]
    assert any(
        event["dialog_ref"] == projected_dialog["dialog_ref"]
        and event["frame"] == 8
        for event in lifecycle["events"]
    )
    assert revised["answer_frame"] in {
        event["frame"] for event in lifecycle["events"]
        if event["dialog_ref"] == projected_dialog["dialog_ref"]
    }
    serialized = repr(lifecycle)
    assert call_id not in serialized
    assert "caller" not in serialized
    assert "callee" not in serialized

    media_lifecycle = lifecycle["media_lifecycle"]
    assert media_lifecycle["schema_version"] == "per_dialog_media_lifecycle.v1"
    assert media_lifecycle["dialog_count"] == 1
    assert media_lifecycle["contract_count"] == 2
    assert media_lifecycle["association_counts"]["DERIVED"] == 2
    media_dialog = media_lifecycle["dialogs"][0]
    assert media_dialog["dialog_ref"] == projected_dialog["dialog_ref"]
    assert media_dialog["contract_count"] == 2
    media_events = media_dialog["events"]
    assert [item["event_type"] for item in media_events] == [
        "media_contract_activated",
        "media_contract_changed",
        "media_contract_released",
    ]
    assert media_events[0]["frame"] == 2
    assert media_events[1]["frame"] == 5
    assert media_events[2]["frame"] == 8
    media_serialized = repr(media_lifecycle)
    assert call_id not in media_serialized
    assert "caller" not in media_serialized
    assert "callee" not in media_serialized
    assert "10.0.0.1" not in media_serialized
    assert "10.0.0.2" not in media_serialized
