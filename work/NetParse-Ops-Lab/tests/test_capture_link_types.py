from __future__ import annotations

import ipaddress
import struct

from netparse.decoder import decode_packet
from netparse.models import CapturePacket
from netparse.pcap import read_capture
from netparse.protocols.common import checksum16


SRC_MAC = bytes.fromhex("001122334455")
DST_MAC = bytes.fromhex("66778899aabb")
SRC_IP = bytes([192, 0, 2, 10])
DST_IP = bytes([192, 0, 2, 20])


def _ipv4_udp_payload() -> bytes:
    udp = struct.pack("!HHHH", 5060, 5060, 8, 0)
    total_length = 20 + len(udp)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, 0x1234, 0x4000, 64, 17, 0,
        SRC_IP, DST_IP,
    )
    checksum = checksum16(header)
    header = header[:10] + struct.pack("!H", checksum) + header[12:]
    return header + udp


def _ethernet(frame_type: int, payload: bytes) -> bytes:
    return DST_MAC + SRC_MAC + struct.pack("!H", frame_type) + payload


def _sll_v1(payload: bytes, *, packet_type: int = 4, address_length: int = 6) -> bytes:
    address = SRC_MAC.ljust(8, b"\x00")
    return struct.pack(
        "!HHH8sH",
        packet_type, 1, address_length, address, 0x0800,
    ) + payload


def _sll_v2(
    payload: bytes,
    *,
    interface_index: int = 7,
    packet_type: int = 4,
    hardware_type: int = 1,
    address_length: int = 6,
) -> bytes:
    address = SRC_MAC.ljust(8, b"\x00")
    return struct.pack(
        "!HHIHBB8s",
        0x0800, 0, interface_index, hardware_type, packet_type,
        address_length, address,
    ) + payload


def _classic_pcap(link_type: int, frame: bytes) -> bytes:
    global_header = struct.pack(
        "<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link_type
    )
    packet_header = struct.pack("<IIII", 1, 250000, len(frame), len(frame))
    return global_header + packet_header + frame


def _field_map(packet):
    return {field.name: field for field in packet.fields}


def test_qinq_vlan_stack_decodes_both_tags_and_absolute_offsets():
    inner_ip = _ipv4_udp_payload()
    outer_tci = (5 << 13) | (1 << 12) | 100
    inner_tci = (3 << 13) | 200
    frame = _ethernet(
        0x88A8,
        struct.pack("!HHHH", outer_tci, 0x8100, inner_tci, 0x0800) + inner_ip,
    )

    packet = decode_packet(read_capture(_classic_pcap(1, frame))[0])
    fields = _field_map(packet)

    assert packet.protocol_stack == [
        "Ethernet II", "VLAN", "VLAN", "IPv4", "UDP"
    ]
    assert fields["VLAN 1 VID"].value == 100
    assert fields["VLAN 1 PCP"].value == 5
    assert fields["VLAN 1 DEI"].value == 1
    assert fields["VLAN 1 VID"].byte_offset == 14
    assert fields["VLAN 1 Inner EtherType"].value == "0x8100"
    assert fields["VLAN 2 VID"].value == 200
    assert fields["VLAN 2 PCP"].value == 3
    assert fields["VLAN 2 VID"].byte_offset == 18
    assert fields["VLAN 2 Inner EtherType"].value == "0x0800"
    assert fields["Source Address"].value == "192.0.2.10"
    assert fields["Source Port"].value == 5060
    assert "DECODER_INTERNAL_ERROR" not in [item.code for item in packet.diagnostics]


def test_truncated_vlan_tag_is_reported_as_link_layer_evidence():
    frame = _ethernet(0x8100, b"\x00\x64")
    packet = decode_packet(read_capture(_classic_pcap(1, frame))[0])

    assert "VLAN_HEADER_TRUNCATED" in [item.code for item in packet.diagnostics]
    assert "DECODER_INTERNAL_ERROR" not in [item.code for item in packet.diagnostics]


def test_linux_sll_v1_exposes_packet_type_hardware_address_and_protocol():
    frame = _sll_v1(_ipv4_udp_payload(), packet_type=4)
    capture_packet = read_capture(_classic_pcap(113, frame))[0]
    packet = decode_packet(capture_packet)
    fields = _field_map(packet)

    assert packet.protocol_stack == ["Linux cooked capture (SLL)", "IPv4", "UDP"]
    assert packet.link_metadata["sll"]["packet_type"] == 4
    assert packet.link_metadata["sll"]["packet_type_name"] == "outgoing"
    assert packet.link_metadata["sll"]["hardware_type_name"] == "ARPHRD_ETHER"
    assert packet.link_metadata["sll"]["address_length"] == 6
    assert packet.link_metadata["sll"]["link_address"] == "00:11:22:33:44:55"
    assert fields["SLL Packet Type"].byte_offset == 0
    assert fields["SLL Hardware Type"].byte_offset == 2
    assert fields["SLL Address Length"].byte_offset == 4
    assert fields["SLL Address"].byte_offset == 6
    assert fields["SLL Protocol"].byte_offset == 14
    assert fields["SLL Protocol"].value == "0x0800"
    assert fields["Source Port"].value == 5060


def test_linux_sll_v1_truncated_header_is_not_silently_unclassified():
    capture_packet = CapturePacket(
        1, 1.0, 12, 12, 113, b"\x00" * 12
    )
    packet = decode_packet(capture_packet)

    assert "SLL_HEADER_TRUNCATED" in [item.code for item in packet.diagnostics]
    assert "DECODER_INTERNAL_ERROR" not in [item.code for item in packet.diagnostics]


def test_linux_sll_v1_oversized_address_length_is_a_warning_not_a_mac_guess():
    frame = _sll_v1(_ipv4_udp_payload(), packet_type=0, address_length=9)
    packet = decode_packet(CapturePacket(1, 1.0, len(frame), len(frame), 113, frame))

    assert "SLL_ADDRESS_LENGTH_EXCEEDS_FIELD" in [
        item.code for item in packet.diagnostics
    ]
    assert packet.link_metadata["sll"]["link_address"] is None


def test_linux_sll_v2_metadata_is_distinct_from_pcapng_interface_id():
    frame = _sll_v2(_ipv4_udp_payload(), interface_index=12, packet_type=0)
    capture_packet = CapturePacket(
        1, 1.0, len(frame), len(frame), 276, frame, interface_id=3
    )
    packet = decode_packet(capture_packet)
    fields = _field_map(packet)

    assert packet.interface_id == 3
    assert packet.link_metadata["sll2"]["interface_index"] == 12
    assert packet.link_metadata["sll2"]["packet_type_name"] == "host"
    assert packet.link_metadata["sll2"]["link_address"] == "00:11:22:33:44:55"
    assert fields["SLL2 Protocol"].byte_offset == 0
    assert fields["SLL2 Interface Index"].byte_offset == 4
    assert fields["SLL2 Packet Type"].byte_offset == 10
    assert fields["SLL2 Address"].byte_offset == 12
    assert fields["Source Port"].value == 5060


def test_linux_sll_v2_truncated_header_has_explicit_diagnostic():
    packet = decode_packet(
        CapturePacket(1, 1.0, 19, 19, 276, b"\x00" * 19)
    )
    assert "SLL2_HEADER_TRUNCATED" in [
        item.code for item in packet.diagnostics
    ]
    assert "DECODER_INTERNAL_ERROR" not in [item.code for item in packet.diagnostics]



def _ipv6_udp_payload() -> bytes:
    udp = struct.pack("!HHHH", 5060, 5060, 8, 0)
    header = struct.pack(
        "!IHBB16s16s",
        6 << 28, len(udp), 17, 64,
        ipaddress.ip_address("2001:db8::1").packed,
        ipaddress.ip_address("2001:db8::2").packed,
    )
    return header + udp


def _pcapng_block(block_type: int, body: bytes) -> bytes:
    total_length = 12 + len(body)
    return (
        struct.pack("<II", block_type, total_length)
        + body
        + struct.pack("<I", total_length)
    )


def _pcapng_multi_interface(frames: list[tuple[int, bytes]]) -> bytes:
    section = _pcapng_block(
        0x0A0D0D0A,
        struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1),
    )
    interfaces = b"".join(
        _pcapng_block(1, struct.pack("<HHI", link_type, 0, 65535))
        for link_type in (1, 276)
    )
    packets = bytearray()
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
        packets.extend(_pcapng_block(6, body))
    return section + interfaces + bytes(packets)


def test_raw_ip_linktype_variants_decode_ipv4_and_ipv6():
    cases = [
        (12, _ipv4_udp_payload(), "IPv4", "192.0.2.10"),
        (101, _ipv4_udp_payload(), "IPv4", "192.0.2.10"),
        (228, _ipv4_udp_payload(), "IPv4", "192.0.2.10"),
        (12, _ipv6_udp_payload(), "IPv6", "2001:db8::1"),
        (101, _ipv6_udp_payload(), "IPv6", "2001:db8::1"),
        (229, _ipv6_udp_payload(), "IPv6", "2001:db8::1"),
    ]

    for index, (link_type, frame, network_layer, expected_source) in enumerate(cases, start=1):
        packet = decode_packet(
            CapturePacket(index, 1.0, len(frame), len(frame), link_type, frame)
        )
        fields = _field_map(packet)

        assert packet.protocol_stack[0] == network_layer
        assert fields["Source Address"].value == expected_source
        assert "LINKTYPE_NOT_SUPPORTED" not in {
            item.code for item in packet.diagnostics
        }


def test_pcapng_multiple_interfaces_preserve_linktype_and_sll2_interface_index():
    ethernet_frame = _ethernet(0x0800, _ipv4_udp_payload())
    sll2_frame = _sll_v2(
        _ipv4_udp_payload(), interface_index=42, packet_type=0
    )
    capture = _pcapng_multi_interface([
        (0, ethernet_frame),
        (1, sll2_frame),
    ])

    packets = read_capture(capture)
    assert [packet.interface_id for packet in packets] == [0, 1]
    assert [packet.link_type for packet in packets] == [1, 276]

    decoded = [decode_packet(packet) for packet in packets]
    assert decoded[0].protocol_stack[:2] == ["Ethernet II", "IPv4"]
    assert decoded[1].protocol_stack[:2] == [
        "Linux cooked capture (SLL2)", "IPv4"
    ]
    assert decoded[1].interface_id == 1
    assert decoded[1].link_metadata["sll2"]["interface_index"] == 42
    assert decoded[1].interface_id != decoded[1].link_metadata["sll2"]["interface_index"]
