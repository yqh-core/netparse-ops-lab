from __future__ import annotations

from tools.linktype_tshark_oracle import (
    _field_occurrence,
    _resolve_field,
    normalize_value,
    parse_pdml,
)


def test_linktype_oracle_parses_absolute_pdml_offsets_and_interface_id():
    pdml = """<pdml>
      <packet>
        <proto name="geninfo">
          <field name="frame.number" show="1" value="00000001" pos="0" size="0"/>
        </proto>
        <proto name="sll">
          <field name="sll.pkttype" show="Outgoing" value="0004" pos="0" size="2"/>
          <field name="sll.ifindex" show="42" value="0000002a" pos="4" size="4"/>
          <field name="vlan.priority" show="5" value="a000" pos="14" size="1" bitmask="0xe000"/>
        </proto>
        <proto name="frame">
          <field name="frame.interface_id" show="1" value="00000001" pos="0" size="0"/>
        </proto>
      </packet>
    </pdml>"""
    result = parse_pdml(pdml)

    assert result[1]["interface_id"] == 1
    assert result[1]["fields"]["sll.pkttype"][0]["byte_offset"] == 0
    assert result[1]["fields"]["sll.pkttype"][0]["byte_length"] == 2
    assert result[1]["fields"]["sll.ifindex"][0]["byte_offset"] == 4
    assert result[1]["fields"]["vlan.priority"][0]["bitmask"] == "0xe000"


def test_linktype_oracle_normalizes_numeric_enum_boolean_and_ip_values():
    assert normalize_value("Outgoing") == 4
    assert normalize_value("Ethernet (1)") == 1
    assert normalize_value("0x0800") == 2048
    assert normalize_value("100") == 100
    assert normalize_value("True") == 1
    assert normalize_value("False") == 0
    assert normalize_value("2001:0db8:0:0:0:0:0:1") == "2001:db8::1"


def test_linktype_oracle_resolves_supported_vlan_and_cooked_capture_fields():
    available = {
        "eth.src", "vlan.id", "vlan.priority", "vlan.dei",
        "ieee8021ad.id", "ieee8021ad.svid", "ieee8021ad.cvid",
        "ieee8021ad.priority", "ieee8021ad.dei",
        "sll.pkttype", "sll.hatype", "sll.halen", "sll.ifindex",
        "sll.ltype", "sll.etype",
    }
    assert _resolve_field("Source MAC", available) == "eth.src"
    assert _resolve_field("VLAN 2 VID", available) == "vlan.id"
    assert _resolve_field("VLAN 1 PCP", available) == "vlan.priority"
    assert _resolve_field("SLL Packet Type", available) == "sll.pkttype"
    assert _resolve_field("SLL Protocol", available, present_fields={"sll.etype"}) == "sll.etype"
    assert _resolve_field("SLL2 Protocol", available, present_fields={"sll.etype"}) == "sll.etype"
    assert _resolve_field("SLL2 Interface Index", available) == "sll.ifindex"
    # Full Ethernet frame: outer TPID at byte 12, S-TCI at 14,
    # inner TPID at 16, and C-TCI at 18.
    qinq_8021ad = bytes.fromhex(
        "66778899aabb00112233445588a8"
        "a064810060c8"
    ) + bytes(20)
    assert _resolve_field("VLAN 1 VID", available, frame_bytes=qinq_8021ad, byte_offset=14) == "ieee8021ad.id"
    assert _resolve_field("VLAN 2 VID", available, frame_bytes=qinq_8021ad, byte_offset=18) == "vlan.id"
    assert _resolve_field("VLAN 1 PCP", available, frame_bytes=qinq_8021ad, byte_offset=14) == "ieee8021ad.priority"
    assert _resolve_field("VLAN 2 PCP", available, frame_bytes=qinq_8021ad, byte_offset=18) == "vlan.priority"
    assert _resolve_field("VLAN 1 DEI", available, frame_bytes=qinq_8021ad, byte_offset=14) == "ieee8021ad.dei"
    assert _resolve_field("VLAN 2 DEI", available, frame_bytes=qinq_8021ad, byte_offset=18) == "vlan.dei"
    assert _field_occurrence("VLAN 1 PCP", qinq_8021ad, "ieee8021ad.priority") == 1
    assert _field_occurrence("VLAN 2 PCP", qinq_8021ad, "vlan.priority") == 1
    assert _field_occurrence("VLAN 2 VID", qinq_8021ad, "vlan.id") == 1
    assert _resolve_field("Unknown Field", available) is None



def test_fragment_header_fields_resolve_to_tshark_5_0_fields():
    available = {
        "ip.id", "ip.frag_offset", "ip.flags.mf", "ip.flags.df",
        "ipv6.fraghdr.ident", "ipv6.fraghdr.offset", "ipv6.fraghdr.more",
        "ipv6.fraghdr.nxt", "ipv6.fraghdr.reserved_bits",
        "ipv6.fraghdr.reserved_octet",
    }
    assert _resolve_field("Identification", available, "IPv4") == "ip.id"
    assert _resolve_field("Fragment Offset", available, "IPv4") == "ip.frag_offset"
    assert _resolve_field("More Fragments (MF)", available, "IPv4") == "ip.flags.mf"
    assert _resolve_field("Don't Fragment (DF)", available, "IPv4") == "ip.flags.df"
    assert _resolve_field("Fragment Identification", available, "IPv6 Fragment") == "ipv6.fraghdr.ident"
    assert _resolve_field("Fragment Offset", available, "IPv6 Fragment") == "ipv6.fraghdr.offset"
    assert _resolve_field("More Fragments", available, "IPv6 Fragment") == "ipv6.fraghdr.more"
    assert _resolve_field("Fragment Next Header", available, "IPv6 Fragment") == "ipv6.fraghdr.nxt"
    assert _resolve_field("Fragment Reserved Bits", available, "IPv6 Fragment") == "ipv6.fraghdr.reserved_bits"
    assert _resolve_field("Fragment Reserved Octet", available, "IPv6 Fragment") == "ipv6.fraghdr.reserved_octet"
