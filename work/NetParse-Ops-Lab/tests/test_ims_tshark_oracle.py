from __future__ import annotations

from netparse.service import analyze_capture
from tools.create_ims_oracle_sample import build_sample_capture
from tools.ims_tshark_oracle import (
    _packet_value,
    compare_field_rows,
    local_media_candidate_counts,
    local_protocol_frames,
    local_field_offsets,
    parse_pdml_field_offsets,
    compare_field_offsets,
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


def test_tshark_field_rows_preserve_all_selected_occurrences():
    output = "7\taudio 40000 RTP/AVP 0|video 41000 RTP/AVP 96"
    rows = parse_field_rows(output, ["sdp.media"], multi_fields={"sdp.media"})
    assert rows == {
        7: {"sdp.media": ["audio 40000 RTP/AVP 0", "video 41000 RTP/AVP 96"]}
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



def test_oracle_sdp_projection_preserves_all_media_sections_in_order():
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
    assert _packet_value(packet, "sdp.media") == [
        "audio 40000 RTP/AVP 0 101",
        "video 41000 RTP/AVP 96",
    ]
    # Scalar aliases remain for the first media line only; the full m= list is
    # the parity contract and prevents later media sections from being hidden.
    assert _packet_value(packet, "sdp.media.media") == "audio"
    assert _packet_value(packet, "sdp.media.port") == 40000
    assert _packet_value(packet, "sdp.media.proto") == "RTP/AVP"
    assert _packet_value(packet, "sdp.media.format") == "itu-t g.711 pcmu"
    assert _packet_value(packet, "sdp.connection_info.address_type") == "IP4"



def test_oracle_projects_sip_start_lines_headers_and_sdp_line_values():
    request = {
        "application": {
            "protocol": "SIP",
            "message": {
                "message_type": "request",
                "start_line": "INVITE sip:service@example.invalid SIP/2.0",
                "headers": {
                    "via": [
                        "SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-first",
                        "SIP/2.0/TCP proxy.example.invalid;branch=z9hG4bK-second",
                    ],
                    "from": "<sip:caller@example.invalid>;tag=caller",
                    "to": "<sip:service@example.invalid>",
                    "call-id": "synthetic-call@example.invalid",
                    "cseq": "1 INVITE",
                },
                "sdp": {
                    "field_spans": [
                        {
                            "name": "SDP Origin",
                            "raw_line": "o=- 1 1 IN IP4 10.0.0.1",
                        },
                        {
                            "name": "SDP Connection",
                            "raw_line": "c=IN IP4 10.0.0.1",
                        },
                        {
                            "name": "SDP Connection",
                            "raw_line": "c=IN IP4 10.0.0.2",
                        },
                    ],
                },
            },
        },
    }
    assert _packet_value(request, "sip.Request-Line") == "INVITE sip:service@example.invalid SIP/2.0"
    assert _packet_value(request, "sip.Status-Line") is None
    assert _packet_value(request, "sip.Via") == "SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-first"
    assert _packet_value(request, "sip.From") == "<sip:caller@example.invalid>;tag=caller"
    assert _packet_value(request, "sip.To") == "<sip:service@example.invalid>"
    assert _packet_value(request, "sip.Call-ID") == "synthetic-call@example.invalid"
    assert _packet_value(request, "sip.CSeq") == "1 INVITE"
    assert _packet_value(request, "sdp.owner") == "- 1 1 IN IP4 10.0.0.1"
    assert _packet_value(request, "sdp.connection_info") == "IN IP4 10.0.0.1"

    response = {
        "application": {
            "protocol": "SIP",
            "message": {
                "message_type": "response",
                "start_line": "SIP/2.0 200 OK",
                "headers": {"cseq": "1 INVITE"},
                "sdp": None,
            },
        },
    }
    assert _packet_value(response, "sip.Request-Line") is None
    assert _packet_value(response, "sip.Status-Line") == "SIP/2.0 200 OK"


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



def test_pdml_parser_extracts_only_selected_absolute_frame_offsets():
    pdml = """<pdml>
      <packet>
        <proto name="frame">
          <field name="frame.number" show="3" value="00000003" pos="0" size="0"/>
        </proto>
        <proto name="rtp">
          <field name="rtp.ssrc" show="286331153" value="11111111" pos="46" size="4"/>
          <field name="rtp.seq" show="100" value="0064" pos="38" size="2"/>
        </proto>
      </packet>
      <packet>
        <proto name="frame"><field name="frame.number" show="4" value="00000004" pos="0" size="0"/></proto>
        <proto name="sctp"><field name="sctp.srcport" show="3868" value="0f1c" pos="34" size="2"/></proto>
      </packet>
    </pdml>"""
    rows = parse_pdml_field_offsets(pdml, ["rtp.ssrc", "rtp.seq", "sctp.srcport"])
    assert rows == {
        3: {
            "rtp.ssrc": [{"byte_offset": 46, "byte_length": 4}],
            "rtp.seq": [{"byte_offset": 38, "byte_length": 2}],
        },
        4: {"sctp.srcport": [{"byte_offset": 34, "byte_length": 2}]},
    }


def test_local_field_offsets_require_confirmed_media_and_protocol_context():
    local = {
        3: {
            "application": {
                "protocol": "RTP/RTCP candidate",
                "rtp_confirmed_by_sdp": True,
                "rtcp_confirmed_by_sdp": False,
            },
            "fields": [
                {"name": "RTP SSRC", "byte_offset": 46, "bit_offset": 368, "bit_length": 32},
                {"name": "RTP Sequence Number", "byte_offset": 38, "bit_offset": 304, "bit_length": 16},
                {"name": "RTCP Packet Type Candidate", "byte_offset": 35, "bit_offset": 280, "bit_length": 8},
            ],
        },
        4: {
            "application": {"protocol": "UDP", "rtp_confirmed_by_sdp": False},
            "transport": {"src_port": 40000},
            "fields": [
                {"name": "SCTP Source Port", "byte_offset": 34, "bit_offset": 272, "bit_length": 16},
            ],
        },
    }
    rows = local_field_offsets(local)
    assert rows == {
        3: {
            "rtp.ssrc": [{"byte_offset": 46, "byte_length": 4}],
            "rtp.seq": [{"byte_offset": 38, "byte_length": 2}],
        }
    }



def test_pdml_parser_preserves_repeated_fields_in_occurrence_order():
    pdml = """<pdml><packet>
      <proto name="frame"><field name="frame.number" show="7"/></proto>
      <proto name="sdp">
        <field name="sdp.media" show="audio 40000 RTP/AVP 0" pos="90" size="22"/>
        <field name="sdp.media" show="video 41000 RTP/AVP 96" pos="150" size="24"/>
      </proto>
    </packet></pdml>"""
    rows = parse_pdml_field_offsets(pdml, ["sdp.media"])
    assert rows == {
        7: {"sdp.media": [
            {"byte_offset": 90, "byte_length": 22},
            {"byte_offset": 150, "byte_length": 24},
        ]}
    }


def test_local_sip_sdp_offsets_keep_repeated_headers_and_message_context():
    local = {
        8: {
            "application": {
                "protocol": "SIP",
                "message": {
                    "message_type": "request",
                    "sdp": {"media": [{}, {}]},
                },
            },
            "fields": [
                {"name": "SIP Start Line", "byte_offset": 42, "bit_offset": 336, "bit_length": 144},
                {"name": "SIP via", "byte_offset": 80, "bit_offset": 640, "bit_length": 144},
                {"name": "SIP via", "byte_offset": 96, "bit_offset": 768, "bit_length": 144},
                {"name": "SIP from", "byte_offset": 112, "bit_offset": 896, "bit_length": 160},
                {"name": "SDP Origin", "byte_offset": 240, "bit_offset": 1920, "bit_length": 160},
                {"name": "SDP Media", "byte_offset": 300, "bit_offset": 2400, "bit_length": 160},
                {"name": "SDP Media", "byte_offset": 350, "bit_offset": 2800, "bit_length": 160},
            ],
        },
        9: {
            "application": {
                "protocol": "SIP",
                "message": {"message_type": "response", "sdp": None},
            },
            "fields": [
                {"name": "SIP Start Line", "byte_offset": 50, "bit_offset": 400, "bit_length": 96},
            ],
        },
    }
    rows = local_field_offsets(local)
    assert rows[8]["sip.Request-Line"] == [{"byte_offset": 42, "byte_length": 18}]
    assert rows[8]["sip.Via"] == [
        {"byte_offset": 80, "byte_length": 18},
        {"byte_offset": 96, "byte_length": 18},
    ]
    assert rows[8]["sip.From"] == [{"byte_offset": 112, "byte_length": 20}]
    assert rows[8]["sdp.owner"] == [{"byte_offset": 240, "byte_length": 20}]
    assert rows[8]["sdp.media"] == [
        {"byte_offset": 300, "byte_length": 20},
        {"byte_offset": 350, "byte_length": 20},
    ]
    assert rows[9]["sip.Status-Line"] == [{"byte_offset": 50, "byte_length": 12}]

def test_field_offset_comparison_detects_missing_and_different_positions():
    local = {
        1: {"rtp.ssrc": [{"byte_offset": 46, "byte_length": 4}]},
        2: {"rtp.ssrc": [
            {"byte_offset": 50, "byte_length": 4},
            {"byte_offset": 54, "byte_length": 4},
        ]},
    }
    tshark = {
        1: {"rtp.ssrc": [{"byte_offset": 46, "byte_length": 4}]},
        2: {"rtp.ssrc": [
            {"byte_offset": 49, "byte_length": 4},
            {"byte_offset": 54, "byte_length": 4},
        ]},
        3: {"rtp.ssrc": [{"byte_offset": 52, "byte_length": 4}]},
    }
    result = compare_field_offsets(local, tshark, ["rtp.ssrc"])["rtp.ssrc"]
    assert result["netparse_field_frames"] == 2
    assert result["tshark_field_frames"] == 3
    assert result["difference_count"] == 2
    assert result["netparse_field_occurrences"] == 3
    assert result["tshark_field_occurrences"] == 4
    assert result["differences"] == [
        {
            "frame": 2,
            "occurrence": 1,
            "netparse": {"byte_offset": 50, "byte_length": 4},
            "tshark": {"byte_offset": 49, "byte_length": 4},
            "difference_kind": "offset_or_width_mismatch",
        },
        {
            "frame": 3,
            "occurrence": 1,
            "netparse": None,
            "tshark": {"byte_offset": 52, "byte_length": 4},
            "difference_kind": "tshark_only",
        },
    ]
