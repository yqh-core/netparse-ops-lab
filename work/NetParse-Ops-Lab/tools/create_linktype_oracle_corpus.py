from __future__ import annotations

import argparse
import ipaddress
import json
import struct
from pathlib import Path


SRC_MAC = bytes.fromhex("001122334455")
DST_MAC = bytes.fromhex("66778899aabb")
SRC_IP = ipaddress.ip_address("192.0.2.10").packed
DST_IP = ipaddress.ip_address("192.0.2.20").packed


def ipv4_udp_payload() -> bytes:
    udp = struct.pack("!HHHH", 5060, 5060, 8, 0)
    total_length = 20 + len(udp)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, 0x1234, 0x4000, 64, 17, 0,
        SRC_IP, DST_IP,
    )
    from netparse.protocols.common import checksum16

    checksum = checksum16(header)
    header = header[:10] + struct.pack("!H", checksum) + header[12:]
    return header + udp


def ipv6_udp_payload() -> bytes:
    udp = struct.pack("!HHHH", 5060, 5060, 8, 0)
    return struct.pack(
        "!IHBB16s16s",
        6 << 28, len(udp), 17, 64,
        ipaddress.ip_address("2001:db8::1").packed,
        ipaddress.ip_address("2001:db8::2").packed,
    ) + udp


def ethernet(ethertype: int, payload: bytes) -> bytes:
    return DST_MAC + SRC_MAC + struct.pack("!H", ethertype) + payload


def sll_v1(payload: bytes, packet_type: int = 4) -> bytes:
    return struct.pack("!HHH8sH", packet_type, 1, 6, SRC_MAC.ljust(8, b"\x00"), 0x0800) + payload


def sll_v2(payload: bytes, interface_index: int = 42, packet_type: int = 0) -> bytes:
    return struct.pack(
        "!HHIHBB8s",
        0x0800, 0, interface_index, 1, packet_type, 6,
        SRC_MAC.ljust(8, b"\x00"),
    ) + payload


def classic_pcap(link_type: int, frames: list[bytes]) -> bytes:
    output = bytearray(
        struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link_type)
    )
    for index, frame in enumerate(frames, start=1):
        output.extend(struct.pack("<IIII", 1, index * 100000, len(frame), len(frame)))
        output.extend(frame)
    return bytes(output)


def pcapng_block(block_type: int, body: bytes) -> bytes:
    total_length = 12 + len(body)
    return (
        struct.pack("<II", block_type, total_length)
        + body
        + struct.pack("<I", total_length)
    )


def multi_interface_pcapng() -> bytes:
    section = pcapng_block(
        0x0A0D0D0A,
        struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1),
    )
    interfaces = b"".join(
        pcapng_block(1, struct.pack("<HHI", link_type, 0, 262144))
        for link_type in (1, 276)
    )
    frames = [
        (0, ethernet(0x0800, ipv4_udp_payload())),
        (1, sll_v2(ipv4_udp_payload(), interface_index=42, packet_type=0)),
    ]
    packet_blocks = bytearray()
    for index, (interface_id, frame) in enumerate(frames, start=1):
        padding = bytes((-len(frame)) % 4)
        body = (
            struct.pack(
                "<IIIII", interface_id, 0, index * 1000000,
                len(frame), len(frame),
            )
            + frame
            + padding
        )
        packet_blocks.extend(pcapng_block(6, body))
    return section + interfaces + bytes(packet_blocks)


def build_corpus(output_dir: Path) -> dict[str, object]:
    output_dir.mkdir(parents=True, exist_ok=True)
    ipv4 = ipv4_udp_payload()
    ipv6 = ipv6_udp_payload()
    outer_tci = (5 << 13) | (1 << 12) | 100
    inner_tci = (3 << 13) | 200
    vlan = ethernet(
        0x8100,
        struct.pack("!HH", outer_tci, 0x0800) + ipv4,
    )
    qinq = ethernet(
        0x88A8,
        struct.pack("!HHHH", outer_tci, 0x8100, inner_tci, 0x0800) + ipv4,
    )
    frames: dict[str, tuple[int, list[bytes]]] = {
        "ethernet_vlan_qinq.pcap": (
            1, [ethernet(0x0800, ipv4), vlan, qinq]
        ),
        "linux_sll_v1.pcap": (113, [sll_v1(ipv4), sll_v1(ipv4, packet_type=0)]),
        "linux_sll_v2.pcap": (276, [sll_v2(ipv4), sll_v2(ipv4, packet_type=4)]),
        "raw_linktype_12.pcap": (12, [ipv4, ipv6]),
        "raw_linktype_101.pcap": (101, [ipv4, ipv6]),
        "raw_linktype_228.pcap": (228, [ipv4]),
        "raw_linktype_229.pcap": (229, [ipv6]),
    }
    manifest: dict[str, object] = {
        "schema_version": 1,
        "description": "Deterministic non-sensitive LinkType/VLAN/PCAPNG regression corpus.",
        "addressing": "RFC 5737 IPv4 and RFC 3849 IPv6 documentation prefixes.",
        "captures": [],
    }
    captures = manifest["captures"]
    assert isinstance(captures, list)
    for filename, (link_type, packets) in frames.items():
        data = classic_pcap(link_type, packets)
        path = output_dir / filename
        path.write_bytes(data)
        captures.append({
            "file": filename,
            "format": "pcap",
            "link_type": link_type,
            "packet_count": len(packets),
            "bytes": len(data),
        })
    multi_path = output_dir / "pcapng_multi_interface.pcapng"
    multi_data = multi_interface_pcapng()
    multi_path.write_bytes(multi_data)
    captures.append({
        "file": multi_path.name,
        "format": "pcapng",
        "interfaces": [
            {"interface_id": 0, "link_type": 1},
            {"interface_id": 1, "link_type": 276, "sll2_interface_index": 42},
        ],
        "packet_count": 2,
        "bytes": len(multi_data),
    })
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate deterministic synthetic LinkType and PCAPNG regression captures."
    )
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    manifest = build_corpus(args.output_dir)
    print(json.dumps(manifest, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
