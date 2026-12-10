from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import struct
from pathlib import Path
from typing import Any


CLIENT_IP = "192.0.2.10"
SERVER_IP = "192.0.2.20"
SIP_PORT = 5060


def _sip(start_line: str, headers: list[str], body: str = "") -> bytes:
    body_bytes = body.encode("ascii")
    rows = list(headers)
    if not any(row.lower().startswith("content-length:") for row in rows):
        rows.append(f"Content-Length: {len(body_bytes)}")
    return (
        start_line + "\r\n" + "\r\n".join(rows) + "\r\n\r\n"
    ).encode("ascii") + body_bytes


def _udp_frame(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    identification: int,
) -> bytes:
    source = ipaddress.ip_address(src_ip).packed
    destination = ipaddress.ip_address(dst_ip).packed
    udp_length = 8 + len(payload)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_length, 0) + payload
    total_length = 20 + len(udp)
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, identification & 0xFFFF, 0x4000, 64, 17, 0,
        source, destination,
    )
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    return ethernet + ipv4 + udp


def _pcap(frames: list[tuple[str, str, int, int, bytes]]) -> bytes:
    # Classic little-endian PCAP, Ethernet link type, fixed reproducible timestamp.
    output = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
    base_seconds = 1_700_000_000
    for index, (src_ip, dst_ip, src_port, dst_port, payload) in enumerate(frames):
        frame = _udp_frame(
            src_ip, dst_ip, src_port, dst_port, payload, identification=index + 1
        )
        total_microseconds = index * 20_000
        seconds = base_seconds + total_microseconds // 1_000_000
        microseconds = total_microseconds % 1_000_000
        output.extend(struct.pack("<IIII", seconds, microseconds, len(frame), len(frame)))
        output.extend(frame)
    return bytes(output)


def _sip_frame(source: str, destination: str, payload: bytes) -> tuple[str, str, int, int, bytes]:
    return (source, destination, SIP_PORT, SIP_PORT, payload)


def _sdp_offer() -> str:
    return (
        "v=0\r\n"
        "o=- 7001 1 IN IP4 192.0.2.10\r\n"
        "s=synthetic-dispatch-d1b\r\n"
        "c=IN IP4 192.0.2.10\r\n"
        "t=0 0\r\n"
        "m=audio 40000 RTP/AVP 0 101\r\n"
        "a=mid:audio\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=rtpmap:101 telephone-event/8000\r\n"
        "a=fmtp:101 0-15\r\n"
        "a=ptime:40\r\n"
        "a=rtcp:40001 IN IP4 192.0.2.10\r\n"
        "m=video 41000 RTP/AVP 96\r\n"
        "a=mid:video\r\n"
        "a=rtpmap:96 H264/90000\r\n"
    )


def _sdp_answer() -> str:
    return (
        "v=0\r\n"
        "o=- 7001 2 IN IP4 192.0.2.20\r\n"
        "s=synthetic-dispatch-d1b\r\n"
        "c=IN IP4 192.0.2.20\r\n"
        "t=0 0\r\n"
        "m=audio 50000 RTP/AVP 0 101\r\n"
        "a=mid:audio\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=rtpmap:101 telephone-event/8000\r\n"
        "a=fmtp:101 0-15\r\n"
        "a=ptime:40\r\n"
        "a=rtcp:50001 IN IP4 192.0.2.20\r\n"
        "m=video 51000 RTP/AVP 96\r\n"
        "a=mid:video\r\n"
        "a=rtpmap:96 H264/90000\r\n"
    )


def _register_challenge_retry() -> list[tuple[str, str, int, int, bytes]]:
    call_id = "d1b-register@example.invalid"
    from_header = "From: <sip:1001@example.invalid>;tag=ue-reg"
    to_header = "To: <sip:1001@example.invalid>"
    initial = _sip("REGISTER sip:ims.example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-reg-1",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 REGISTER",
        "Expires: 3600",
    ])
    challenge = _sip("SIP/2.0 401 Unauthorized", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-reg-1",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 1 REGISTER",
        'WWW-Authenticate: Digest realm="example.invalid", nonce="synthetic-nonce"',
    ])
    authenticated = _sip("REGISTER sip:ims.example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-reg-2",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 2 REGISTER", "Expires: 3600",
        'Authorization: Digest username="1001", response="00000000000000000000000000000000"',
    ])
    success = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-reg-2",
        from_header, to_header + ";tag=registrar", f"Call-ID: {call_id}",
        "CSeq: 2 REGISTER",
    ])
    return [
        _sip_frame(CLIENT_IP, SERVER_IP, initial),
        _sip_frame(SERVER_IP, CLIENT_IP, challenge),
        _sip_frame(CLIENT_IP, SERVER_IP, authenticated),
        _sip_frame(SERVER_IP, CLIENT_IP, success),
    ]


def _reliable_provisional_and_release() -> list[tuple[str, str, int, int, bytes]]:
    call_id = "d1b-early-media@example.invalid"
    from_header = "From: <sip:1001@example.invalid>;tag=caller"
    to_base = "To: <sip:1002@example.invalid>"
    to_tagged = to_base + ";tag=callee"
    offer = _sip("INVITE sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-early-invite",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_offer())
    trying = _sip("SIP/2.0 100 Trying", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-early-invite",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ringing = _sip("SIP/2.0 180 Ringing", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-early-invite",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    progress = _sip("SIP/2.0 183 Session Progress", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-early-invite",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Require: 100rel", "RSeq: 3456", "Content-Type: application/sdp",
    ], _sdp_answer())
    prack = _sip("PRACK sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-early-prack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
        "RAck: 3456 1 INVITE",
    ])
    prack_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-early-prack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 PRACK",
    ])
    invite_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-early-invite",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ack = _sip("ACK sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-early-ack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    bye = _sip("BYE sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-early-bye",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])
    bye_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-early-bye",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])
    return [
        _sip_frame(CLIENT_IP, SERVER_IP, offer),
        _sip_frame(SERVER_IP, CLIENT_IP, trying),
        _sip_frame(SERVER_IP, CLIENT_IP, ringing),
        _sip_frame(SERVER_IP, CLIENT_IP, progress),
        _sip_frame(CLIENT_IP, SERVER_IP, prack),
        _sip_frame(SERVER_IP, CLIENT_IP, prack_ok),
        _sip_frame(SERVER_IP, CLIENT_IP, invite_ok),
        _sip_frame(CLIENT_IP, SERVER_IP, ack),
        _sip_frame(CLIENT_IP, SERVER_IP, bye),
        _sip_frame(SERVER_IP, CLIENT_IP, bye_ok),
    ]


def _cancel_487() -> list[tuple[str, str, int, int, bytes]]:
    call_id = "d1b-cancel@example.invalid"
    from_header = "From: <sip:1001@example.invalid>;tag=caller"
    to_base = "To: <sip:1002@example.invalid>"
    to_tagged = to_base + ";tag=callee"
    invite = _sip("INVITE sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-cancel-invite",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    cancel = _sip("CANCEL sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-cancel-invite",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 CANCEL",
    ])
    cancel_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-cancel-invite",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 CANCEL",
    ])
    terminated = _sip("SIP/2.0 487 Request Terminated", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-cancel-invite",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ack = _sip("ACK sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-cancel-invite",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    return [
        _sip_frame(CLIENT_IP, SERVER_IP, invite),
        _sip_frame(CLIENT_IP, SERVER_IP, cancel),
        _sip_frame(SERVER_IP, CLIENT_IP, cancel_ok),
        _sip_frame(SERVER_IP, CLIENT_IP, terminated),
        _sip_frame(CLIENT_IP, SERVER_IP, ack),
    ]


def _forked_dialogs() -> list[tuple[str, str, int, int, bytes]]:
    call_id = "d1b-fork@example.invalid"
    from_header = "From: <sip:1001@example.invalid>;tag=caller"
    to_base = "To: <sip:1002@example.invalid>"
    invite = _sip("INVITE sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-fork-invite",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    response_a = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-fork-invite",
        from_header, to_base + ";tag=callee-a", f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ack_a = _sip("ACK sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-fork-ack-a",
        from_header, to_base + ";tag=callee-a", f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    response_b = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-fork-invite",
        from_header, to_base + ";tag=callee-b", f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ack_b = _sip("ACK sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-fork-ack-b",
        from_header, to_base + ";tag=callee-b", f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    bye_a = _sip("BYE sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-fork-bye-a",
        from_header, to_base + ";tag=callee-a", f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])
    bye_ok_a = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-fork-bye-a",
        from_header, to_base + ";tag=callee-a", f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])
    return [
        _sip_frame(CLIENT_IP, SERVER_IP, invite),
        _sip_frame(SERVER_IP, CLIENT_IP, response_a),
        _sip_frame(CLIENT_IP, SERVER_IP, ack_a),
        _sip_frame(SERVER_IP, CLIENT_IP, response_b),
        _sip_frame(CLIENT_IP, SERVER_IP, ack_b),
        _sip_frame(CLIENT_IP, SERVER_IP, bye_a),
        _sip_frame(SERVER_IP, CLIENT_IP, bye_ok_a),
    ]


def _rtp(sequence: int, timestamp: int, ssrc: int, payload_type: int) -> bytes:
    return bytes([0x80, payload_type & 0x7F]) + struct.pack(
        "!HII", sequence, timestamp, ssrc
    ) + (b"\x00" * 160)


def _rtcp_sender_report(ssrc: int) -> bytes:
    return bytes([0x80, 200, 0, 6]) + struct.pack("!IIIIII", ssrc, 1, 2, 3, 4, 5)


def _rtcp_sdes(ssrc: int) -> bytes:
    body = struct.pack("!I", ssrc) + bytes([1, 3]) + b"abc" + bytes([0, 0, 0])
    return bytes([0x81, 202, 0, 3]) + body


def _rtcp_receiver_report(reporter_ssrc: int, target_ssrc: int) -> bytes:
    block = (
        target_ssrc.to_bytes(4, "big")
        + bytes([32, 0, 0, 2])
        + (1234).to_bytes(4, "big")
        + (80).to_bytes(4, "big")
        + (10).to_bytes(4, "big")
        + (20).to_bytes(4, "big")
    )
    return bytes([0x81, 201, 0, 7]) + reporter_ssrc.to_bytes(4, "big") + block


def _multi_media_rtp_rtcp() -> list[tuple[str, str, int, int, bytes]]:
    call_id = "d1b-media@example.invalid"
    from_header = "From: <sip:1001@example.invalid>;tag=caller"
    to_header = "To: <sip:1002@example.invalid>;tag=callee"
    offer = _sip("INVITE sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-media-invite",
        from_header, "To: <sip:1002@example.invalid>", f"Call-ID: {call_id}",
        "CSeq: 1 INVITE", "Content-Type: application/sdp",
    ], _sdp_offer())
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-media-invite",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp_answer())
    ack = _sip("ACK sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-media-ack",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    bye = _sip("BYE sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-media-bye",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])
    bye_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-media-bye",
        from_header, to_header, f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])

    frames = [
        _sip_frame(CLIENT_IP, SERVER_IP, offer),
        _sip_frame(SERVER_IP, CLIENT_IP, answer),
        _sip_frame(CLIENT_IP, SERVER_IP, ack),
        (CLIENT_IP, SERVER_IP, 40000, 50000, _rtp(100, 160, 0x11111111, 0)),
        (SERVER_IP, CLIENT_IP, 50000, 40000, _rtp(200, 320, 0x22222222, 0)),
        (CLIENT_IP, SERVER_IP, 41000, 51000, _rtp(300, 9000, 0x33333333, 96)),
        (SERVER_IP, CLIENT_IP, 51000, 41000, _rtp(400, 18000, 0x44444444, 96)),
        (SERVER_IP, CLIENT_IP, 50001, 40001,
         _rtcp_sender_report(0x22222222) + _rtcp_sdes(0x22222222)),
        (SERVER_IP, CLIENT_IP, 50001, 40001,
         _rtcp_receiver_report(0x22222222, 0x11111111)),
        _sip_frame(CLIENT_IP, SERVER_IP, bye),
        _sip_frame(SERVER_IP, CLIENT_IP, bye_ok),
    ]
    return frames




def _connected_audio_call() -> list[tuple[str, str, int, int, bytes]]:
    """A fully answered call with sustained bidirectional audio and RTCP."""
    call_id = "d1b-connected-audio@example.invalid"
    from_header = "From: <sip:1001@example.invalid>;tag=connected-caller"
    to_base = "To: <sip:1002@example.invalid>"
    to_tagged = to_base + ";tag=connected-callee"

    offer_sdp = (
        "v=0\r\n"
        "o=- 7101 1 IN IP4 192.0.2.10\r\n"
        "s=synthetic-connected-audio\r\n"
        "c=IN IP4 192.0.2.10\r\n"
        "t=0 0\r\n"
        "m=audio 40000 RTP/AVP 0 101\r\n"
        "a=mid:audio\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=rtpmap:101 telephone-event/8000\r\n"
        "a=fmtp:101 0-15\r\n"
        "a=ptime:20\r\n"
        "a=rtcp:40001 IN IP4 192.0.2.10\r\n"
    )
    answer_sdp = (
        "v=0\r\n"
        "o=- 7101 2 IN IP4 192.0.2.20\r\n"
        "s=synthetic-connected-audio\r\n"
        "c=IN IP4 192.0.2.20\r\n"
        "t=0 0\r\n"
        "m=audio 50000 RTP/AVP 0 101\r\n"
        "a=mid:audio\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=rtpmap:101 telephone-event/8000\r\n"
        "a=fmtp:101 0-15\r\n"
        "a=ptime:20\r\n"
        "a=rtcp:50001 IN IP4 192.0.2.20\r\n"
    )
    invite = _sip("INVITE sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-connected-invite",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Contact: <sip:1001@192.0.2.10:5060>",
        "Content-Type: application/sdp",
    ], offer_sdp)
    trying = _sip("SIP/2.0 100 Trying", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-connected-invite",
        from_header, to_base, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    ringing = _sip("SIP/2.0 180 Ringing", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-connected-invite",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
    ])
    answered = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-connected-invite",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 INVITE",
        "Contact: <sip:1002@192.0.2.20:5060>",
        "Content-Type: application/sdp",
    ], answer_sdp)
    ack = _sip("ACK sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-connected-ack",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 1 ACK",
    ])
    bye = _sip("BYE sip:1002@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-connected-bye",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])
    bye_ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-connected-bye",
        from_header, to_tagged, f"Call-ID: {call_id}", "CSeq: 2 BYE",
    ])

    frames = [
        _sip_frame(CLIENT_IP, SERVER_IP, invite),
        _sip_frame(SERVER_IP, CLIENT_IP, trying),
        _sip_frame(SERVER_IP, CLIENT_IP, ringing),
        _sip_frame(SERVER_IP, CLIENT_IP, answered),
        _sip_frame(CLIENT_IP, SERVER_IP, ack),
    ]

    # Each direction has 100 packets at 40 ms intervals. The RTP timestamp
    # step and negotiated ptime both represent 40 ms; wall-clock call duration
    # is >4 s so CDR connected-duration is measurable.
    for index in range(100):
        frames.append((
            CLIENT_IP, SERVER_IP, 40000, 50000,
            _rtp(1000 + index, 160000 + 320 * index, 0x51515151, 0),
        ))
        frames.append((
            SERVER_IP, CLIENT_IP, 50000, 40000,
            _rtp(2000 + index, 320000 + 320 * index, 0x62626262, 0),
        ))

    frames.extend([
        (CLIENT_IP, SERVER_IP, 40001, 50001,
         _rtcp_sender_report(0x51515151) + _rtcp_sdes(0x51515151)),
        (SERVER_IP, CLIENT_IP, 50001, 40001,
         _rtcp_sender_report(0x62626262) + _rtcp_sdes(0x62626262)),
        (CLIENT_IP, SERVER_IP, 40001, 50001,
         _rtcp_receiver_report(0x51515151, 0x62626262)),
        (SERVER_IP, CLIENT_IP, 50001, 40001,
         _rtcp_receiver_report(0x62626262, 0x51515151)),
        _sip_frame(CLIENT_IP, SERVER_IP, bye),
        _sip_frame(SERVER_IP, CLIENT_IP, bye_ok),
    ])
    return frames


def build_corpus() -> tuple[dict[str, bytes], dict[str, Any]]:
    scenarios = [
        ("register-challenge-retry", _register_challenge_retry(),
         "REGISTER 401 challenge, authenticated retry and 200 success",
         ["REGISTER", "401", "authenticated REGISTER", "200 REGISTER"]),
        ("reliable-provisional-release", _reliable_provisional_and_release(),
         "INVITE 100/180/183 with 100rel, PRACK/RAck, 200/ACK and BYE release",
         ["INVITE", "100", "180", "183", "RSeq", "PRACK", "RAck", "200 INVITE", "ACK", "BYE", "200 BYE"]),
        ("cancel-invite-487", _cancel_487(),
         "CANCEL 200 and original INVITE 487 are independent transactions",
         ["INVITE", "CANCEL", "200 CANCEL", "487 INVITE", "non-2xx ACK"]),
        ("forked-dialogs", _forked_dialogs(),
         "One INVITE forks into two To-tag Dialogs; only one Dialog is released",
         ["INVITE", "200 To-tag A", "ACK A", "200 To-tag B", "ACK B", "BYE A", "200 BYE A"]),
        ("multi-media-rtp-rtcp", _multi_media_rtp_rtcp(),
         "Audio/video m-lines, bidirectional RTP, SR/SDES and RR reporter/target",
         ["two SDP m-lines", "audio RTP both directions", "video RTP both directions", "RTCP SR", "RTCP SDES", "RTCP RR"]),
        ("connected-audio-media", _connected_audio_call(),
         "Answered 200/ACK call with sustained bidirectional PCMU RTP, RTCP reports and BYE release",
         ["INVITE", "100 Trying", "180 Ringing", "200 INVITE with SDP answer", "ACK",
          "bidirectional audio RTP over 2 seconds", "RTCP SR/SDES/RR in both directions",
          "BYE", "200 BYE"]),
    ]
    captures: dict[str, bytes] = {}
    manifest_items = []
    combined_frames: list[tuple[str, str, int, int, bytes]] = []
    for name, frames, description, expected in scenarios:
        filename = f"{name}.pcap"
        payload = _pcap(frames)
        captures[filename] = payload
        combined_frames.extend(frames)
        manifest_items.append({
            "scenario": name,
            "filename": filename,
            "description": description,
            "frame_count": len(frames),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "expected_evidence": expected,
        })
    combined = _pcap(combined_frames)
    captures["all-scenarios.pcap"] = combined
    manifest = {
        "schema_version": 1,
        "corpus_id": "netparse-wired-dispatch-d1b-2026-12-11-v2",
        "classification": "synthetic_regression_only",
        "sensitive_data": False,
        "link_type": "Ethernet",
        "timestamp_origin_unix": 1_700_000_000,
        "address_space": "RFC 5737 TEST-NET-1 (192.0.2.0/24)",
        "hostnames": "example.invalid",
        "scenarios": manifest_items,
        "combined": {
            "filename": "all-scenarios.pcap",
            "frame_count": len(combined_frames),
            "sha256": hashlib.sha256(combined).hexdigest(),
            "note": "Concatenation of the deterministic scenarios above; all identifiers and addresses are synthetic.",
        },
    }
    return captures, manifest


def write_corpus(output_dir: Path) -> dict[str, Any]:
    captures, manifest = build_corpus()
    output_dir.mkdir(parents=True, exist_ok=True)
    for filename, payload in captures.items():
        (output_dir / filename).write_bytes(payload)
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate a deterministic, non-sensitive wired-dispatch D1-B PCAP corpus."
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    manifest = write_corpus(args.output_dir)
    print(
        f"D1-B synthetic corpus written: {args.output_dir} "
        f"({len(manifest['scenarios'])} scenarios, "
        f"{manifest['combined']['frame_count']} combined frames)"
    )
    for item in manifest["scenarios"]:
        print(f"{item['filename']}: {item['frame_count']} frames sha256={item['sha256']}")
    print(
        f"{manifest['combined']['filename']}: {manifest['combined']['frame_count']} "
        f"frames sha256={manifest['combined']['sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
