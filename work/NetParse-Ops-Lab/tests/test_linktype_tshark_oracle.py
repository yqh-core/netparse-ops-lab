from __future__ import annotations

from tools.linktype_tshark_oracle import (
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
        "ieee8021ad.id", "ieee8021ad.priority", "ieee8021ad.dei",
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
    outer_8021ad = bytes.fromhex("88a8") + bytes(20)
    inner_8021q = bytes.fromhex("8100") + bytes(20)
    assert _resolve_field("VLAN 1 VID", available, frame_bytes=outer_8021ad, byte_offset=2) == "ieee8021ad.id"
    assert _resolve_field("VLAN 2 VID", available, frame_bytes=inner_8021q, byte_offset=2) == "vlan.id"
    assert _resolve_field("Unknown Field", available) is None
