from __future__ import annotations

from netparse.tools.ims_tshark_oracle import (
    compare_field_rows,
    parse_field_catalog,
    parse_field_rows,
)


def test_tshark_field_catalog_uses_tab_delimited_abbreviations():
    output = "\n".join([
        "P\t\tSession Initiation Protocol",
        "F\tMethod\t sip.Method \tFT_STRING\tsip\tSIP method",
        "F\tStatus-Code\tsip.Status-Code\tFT_UINT16\tsip\tResponse status code",
        "F\tCSeq sequence number\tsip.CSeq.seq\tFT_UINT32\tsip\tCSeq number",
    ])
    assert parse_field_catalog(output) == {
        "sip.Method", "sip.Status-Code", "sip.CSeq.seq"
    }


def test_tshark_field_rows_use_tab_delimiter_and_preserve_empty_columns():
    output = "\n".join([
        "1\tREGISTER\t\t7",
        "2\t\t200\t8",
        "3\tINVITE\t180\t9",
    ])
    rows = parse_field_rows(output, ["sip.Method", "sip.Status-Code", "sip.CSeq.seq"])
    assert rows == {
        1: {"sip.Method": "REGISTER", "sip.CSeq.seq": "7"},
        2: {"sip.Status-Code": "200", "sip.CSeq.seq": "8"},
        3: {"sip.Method": "INVITE", "sip.Status-Code": "180", "sip.CSeq.seq": "9"},
    }


def test_field_comparison_includes_netparse_only_and_tshark_only_frames():
    local_packets = {
        1: {"application": {"message": {"method": "INVITE"}}},
        2: {"application": {"message": {"method": "BYE"}}},
        3: {"application": {"message": {}}},
    }
    tshark_rows = {
        1: {"sip.Method": "INVITE"},
        3: {"sip.Method": "OPTIONS"},
        4: {"sip.Method": "REGISTER"},
    }
    result = compare_field_rows(local_packets, tshark_rows, ["sip.Method"])
    item = result["sip.Method"]
    assert item["compared_frames"] == 3
    assert item["netparse_value_frames"] == 2
    assert item["tshark_value_frames"] == 3
    assert item["difference_count"] == 3
    assert item["differences"] == [
        {"frame": 2, "netparse": "bye", "tshark": None, "difference_kind": "netparse_only"},
        {"frame": 3, "netparse": None, "tshark": "options", "difference_kind": "tshark_only"},
        {"frame": 4, "netparse": None, "tshark": "register", "difference_kind": "tshark_only"},
    ]


def test_empty_tshark_field_list_returns_empty_field_comparison():
    assert compare_field_rows({1: {}}, {}, []) == {}
