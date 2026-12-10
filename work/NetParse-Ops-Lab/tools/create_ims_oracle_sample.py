from __future__ import annotations

import argparse
import ipaddress
import struct
from pathlib import Path


def _sip(start_line: str, headers: list[str], body: str = "") -> bytes:
    body_bytes = body.encode("ascii")
    rows = list(headers)
    rows.append(f"Content-Length: {len(body_bytes)}")
    return (start_line + "\r\n" + "\r\n".join(rows) + "\r\n\r\n").encode("ascii") + body_bytes


def _ethernet_ipv4_udp(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    src = ipaddress.ip_address(src_ip).packed
    dst = ipaddress.ip_address(dst_ip).packed
    udp_length = 8 + len(payload)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_length, 0) + payload
    ip_length = 20 + len(udp)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, ip_length, 1, 0x4000, 64, 17, 0, src, dst
    ) + udp
    return bytes.fromhex("00112233445566778899aabb0800") + ip


def _ethernet_ipv4_sctp(src_ip: str, dst_ip: str, src_port: int, dst_port: int, data: bytes) -> bytes:
    src = ipaddress.ip_address(src_ip).packed
    dst = ipaddress.ip_address(dst_ip).packed
    data_length = 16 + len(data)
    chunk = (
        bytes([0, 0x03]) + data_length.to_bytes(2, "big")
        + (100).to_bytes(4, "big")
        + (1).to_bytes(2, "big")
        + (1).to_bytes(2, "big")
        + (46).to_bytes(4, "big")
        + data
    )
    chunk += bytes((-len(chunk)) % 4)
    sctp = (
        src_port.to_bytes(2, "big") + dst_port.to_bytes(2, "big")
        + (0x11223344).to_bytes(4, "big") + bytes(4) + chunk
    )
    ip_length = 20 + len(sctp)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, ip_length, 2, 0x4000, 64, 132, 0, src, dst
    ) + sctp
    return bytes.fromhex("00112233445566778899aabb0800") + ip


def _diameter_uar() -> bytes:
    # RFC 6733 base header + a deliberately non-identifying Origin-Host AVP.
    value = b"hss.example"
    avp_length = 8 + len(value)
    avp = (
        (264).to_bytes(4, "big") + bytes([0x40]) + avp_length.to_bytes(3, "big")
        + value
    )
    avp += bytes((-len(avp)) % 4)
    body = avp
    length = 20 + len(body)
    return (
        bytes([1]) + length.to_bytes(3, "big") + bytes([0x80])
        + (300).to_bytes(3, "big")
        + (16777216).to_bytes(4, "big")
        + (0x01020304).to_bytes(4, "big")
        + (0xA1A2A3A4).to_bytes(4, "big")
        + body
    )


def build_sample_capture() -> bytes:
    offer_sdp = (
        "v=0\r\n"
        "o=- 1 1 IN IP4 10.0.0.1\r\n"
        "s=synthetic-ims-oracle\r\n"
        "c=IN IP4 10.0.0.1\r\n"
        "t=0 0\r\n"
        "m=audio 40000 RTP/AVP 0\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=ptime:20\r\n"
        "a=rtcp:40001 IN IP4 10.0.0.1\r\n"
        "m=video 41000 RTP/AVP 96\r\n"
        "a=mid:video\r\n"
        "a=rtpmap:96 H264/90000\r\n"
    )
    answer_sdp = (
        "v=0\r\n"
        "o=- 1 2 IN IP4 10.0.0.2\r\n"
        "s=synthetic-ims-oracle\r\n"
        "c=IN IP4 10.0.0.2\r\n"
        "t=0 0\r\n"
        "m=audio 50000 RTP/AVP 0\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=ptime:20\r\n"
        "a=rtcp:50001 IN IP4 10.0.0.2\r\n"
        "m=video 51000 RTP/AVP 96\r\n"
        "a=mid:video\r\n"
        "a=rtpmap:96 H264/90000\r\n"
    )
    call_id = "synthetic-ims-oracle@example.invalid"
    invite = _sip("INVITE sip:service@example.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-oracle-invite",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:service@example.invalid>",
        f"Call-ID: {call_id}",
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], offer_sdp)
    answer = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-oracle-invite",
        "From: <sip:caller@example.invalid>;tag=caller",
        "To: <sip:service@example.invalid>;tag=callee",
        f"Call-ID: {call_id}",
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], answer_sdp)

    rtp_a = bytes([0x80, 0x00]) + struct.pack("!HII", 100, 160, 0x11111111) + bytes(160)
    rtp_b = bytes([0x80, 0x00]) + struct.pack("!HII", 200, 320, 0x22222222) + bytes(160)
    rtcp_sr = bytes([0x80, 200, 0, 6]) + struct.pack(
        "!IIIIII", 0x11111111, 1, 2, 3, 4, 5
    )

    frames = [
        _ethernet_ipv4_udp("10.0.0.1", "10.0.0.2", 5060, 5060, invite),
        _ethernet_ipv4_udp("10.0.0.2", "10.0.0.1", 5060, 5060, answer),
        _ethernet_ipv4_udp("10.0.0.1", "10.0.0.2", 40000, 50000, rtp_a),
        _ethernet_ipv4_udp("10.0.0.2", "10.0.0.1", 50000, 40000, rtp_b),
        _ethernet_ipv4_udp("10.0.0.1", "10.0.0.2", 40001, 50001, rtcp_sr),
        _ethernet_ipv4_sctp("10.0.0.3", "10.0.0.4", 3868, 3868, _diameter_uar()),
    ]

    output = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
    for index, frame in enumerate(frames):
        output.extend(struct.pack("<IIII", 1, index * 20000, len(frame), len(frame)))
        output.extend(frame)
    return bytes(output)


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a deterministic, non-sensitive IMS/TShark oracle PCAP.")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(build_sample_capture())
    print(f"Synthetic IMS oracle capture written: {args.output} ({args.output.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
