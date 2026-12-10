from __future__ import annotations

from netparse.service import analyze_capture
from tools.create_ims_oracle_sample import build_sample_capture
from tools.ims_tshark_oracle import (
    _packet_value,
    compare_field_rows,
    local_media_candidate_counts,
    local_protocol_frames,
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
    assert item["compared_frames"] == 4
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



def test_oracle_sdp_projection_uses_first_media_section_and_payload_type():
    packet = {
        "application": {
            "protocol": "SIP",
            "message": {
                "method": "INVITE",
                "sdp": {
                    "connection": {"address": "192.0.2.10", "address_type": "IP4"},
                    "media": [
                        {
                            "media": "audio",
                            "port": 40000,
                            "protocol": "RTP/AVP",
                            "payload_types": [0, 101],
                            "rtpmap": {0: {"encoding": "PCMU"}},
                            "connection": {"address_type": "IP4"},
                        },
                        {
                            "media": "video",
                            "port": 41000,
                            "protocol": "RTP/AVP",
                            "payload_types": [96],
                        },
                    ],
                },
            },
        },
    }
    assert _packet_value(packet, "sdp.media.media") == "audio"
    assert _packet_value(packet, "sdp.media.port") == 40000
    assert _packet_value(packet, "sdp.media.proto") == "RTP/AVP"
    assert _packet_value(packet, "sdp.media.format") == "itu-t g.711 pcmu"
    assert _packet_value(packet, "sdp.connection_info.address_type") == "IP4"


def test_local_protocol_frame_projection_counts_unique_packets():
    report = {
        "packets": [
            {
                "index": 1,
                "application": {
                    "protocol": "SIP",
                    "message": {"sdp": {"media": [{}]}},
                },
            },
            {
                "index": 2,
                "application": {
                    "protocol": "RTP/RTCP candidate",
                    "rtp": {"status": "candidate"},
                    "rtcp": {"status": "malformed"},
                    "rtp_confirmed_by_sdp": False,
                    "rtcp_confirmed_by_sdp": False,
                },
            },
            {
                "index": 3,
                "application": {
                    "protocol": "SCTP",
                    "sctp": {"chunks": []},
                    "diameter_messages": [{"message": {"command_code": 300}}],
                },
            },
            {
                "index": 4,
                "application": {
                    "protocol": "RTP/RTCP candidate",
                    "rtp": {"status": "candidate"},
                    "rtp_confirmed_by_sdp": True,
                    "rtcp_confirmed_by_sdp": False,
                },
            },
            {
                "index": 5,
                "application": {
                    "protocol": "RTP/RTCP candidate",
                    "rtcp": {"status": "candidate"},
                    "rtp_confirmed_by_sdp": False,
                    "rtcp_confirmed_by_sdp": True,
                },
            },
        ]
    }
    frames = local_protocol_frames(report)
    assert frames == {
        "sip": {1}, "sdp": {1}, "rtp": {4}, "rtcp": {5},
        "sctp": {3}, "diameter": {3},
    }
    assert local_media_candidate_counts(report) == {"rtp": 2, "rtcp": 2}



def test_synthetic_ims_oracle_capture_has_confirmed_protocol_frame_sets():
    report = analyze_capture(build_sample_capture(), filename="synthetic-ims-oracle.pcap")
    frames = local_protocol_frames(report)
    assert frames["sip"] == {1, 2}
    assert frames["sdp"] == {1, 2}
    assert frames["rtp"] == {3, 4}
    assert frames["rtcp"] == {5}
    assert frames["sctp"] == {6}
    assert frames["diameter"] == {6}
    assert local_media_candidate_counts(report) == {"rtp": 3, "rtcp": 1}  # RTCP SR also satisfies the bare RTP header candidate



def test_oracle_does_not_promote_unconfirmed_media_candidates_or_non_sctp_ports():
    packet = {
        "transport": {"src_port": 40000, "dst_port": 50000},
        "application": {
            "protocol": "RTP/RTCP candidate",
            "rtp": {"ssrc": 0x11111111, "sequence_number": 10, "payload_type": 72},
            "rtcp": {"packets": [{"type": 200}]},
            "rtp_confirmed_by_sdp": False,
            "rtcp_confirmed_by_sdp": False,
        },
    }
    assert _packet_value(packet, "rtp.ssrc") is None
    assert _packet_value(packet, "rtp.seq") is None
    assert _packet_value(packet, "rtp.p_type") is None
    assert _packet_value(packet, "rtcp.pt") is None
    assert _packet_value(packet, "sctp.srcport") is None
    assert _packet_value(packet, "sctp.dstport") is None
