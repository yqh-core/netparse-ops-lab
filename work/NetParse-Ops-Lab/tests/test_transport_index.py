from __future__ import annotations

import pytest

from netparse.transport_index import iter_transport_finding_records


def _finding(protocol: str, rule_id: str, scope: dict, frame: int, **facts) -> dict:
    return {
        "schema_version": "transport-finding.v1",
        "layer": "L2",
        "finding_id": f"{protocol.lower()}-{frame}-{rule_id.lower()}",
        "protocol": protocol,
        "rule_id": rule_id,
        "scope": scope,
        "evidence_refs": [{"type": "frame", "frame": frame}],
        "facts": facts,
    }


def test_reader_yields_original_tcp_udp_sctp_packet_and_association_findings():
    tcp_scope = {"capture_id": "capture-a", "section_index": 0, "interface_id": 0, "connection_generation": 3}
    udp_scope = {"capture_id": "capture-a", "section_index": 0, "interface_id": 0}
    sctp_scope = {"capture_id": "capture-a", "section_index": 1, "interface_id": 2}

    tcp = _finding("TCP", "TCP_RST_SEEN", tcp_scope, 4)
    udp = _finding("UDP", "UDP_TRUNCATED", udp_scope, 8)
    sctp_packet = _finding("SCTP", "SCTP_IDATA_UNSUPPORTED", sctp_scope, 12)
    sctp_association = _finding(
        "SCTP", "SCTP_DATA_ORPHAN_FRAGMENT", sctp_scope, 12,
        association_id="sctp-association-7",
    )
    report = {
        "sessions": [{
            "connection_generation": 3,
            "transport_findings": [tcp],
        }],
        "packets": [
            {"index": 8, "transport_findings": [udp]},
            {"index": 12, "transport_findings": [sctp_packet]},
        ],
        "communication_analysis": {
            "sctp": {"transport_findings": [sctp_association]},
        },
    }

    records = list(iter_transport_finding_records(report))

    assert [record["finding"] for record in records] == [
        tcp, udp, sctp_packet, sctp_association,
    ]
    assert records[0]["finding"] is tcp
    assert records[1]["finding"] is udp
    assert records[2]["finding"] is sctp_packet
    assert records[3]["finding"] is sctp_association
    assert records[0]["scope"] is tcp_scope
    assert records[3]["scope"] is sctp_scope

    assert [record["source_path"] for record in records] == [
        "sessions[0].transport_findings[0]",
        "packets[0].transport_findings[0]",
        "packets[1].transport_findings[0]",
        "communication_analysis.sctp.transport_findings[0]",
    ]
    assert records[0]["entity_ref"] == {
        "kind": "tcp_connection",
        "session_index": 0,
        "connection_generation": 3,
    }
    assert records[1]["entity_ref"] == {
        "kind": "udp_datagram", "packet_index": 0, "frame": 8,
    }
    assert records[2]["entity_ref"] == {
        "kind": "sctp_packet", "packet_index": 1, "frame": 12,
    }
    assert records[3]["entity_ref"] == {
        "kind": "sctp_association", "association_id": "sctp-association-7",
    }
    assert [record["evidence_frames"] for record in records] == [
        (4,), (8,), (12,), (12,),
    ]
    assert [record["source_collection"] for record in records] == [
        "sessions", "packets", "packets", "communication_analysis",
    ]


def test_reader_filters_by_protocol_rule_and_scope_without_mutating_report():
    tcp_scope = {"capture_id": "capture-a", "section_index": 0, "interface_id": 0, "connection_generation": 3}
    sctp_scope = {"capture_id": "capture-a", "section_index": 1, "interface_id": 2}
    tcp = _finding("TCP", "TCP_RST_SEEN", tcp_scope, 1)
    sctp = _finding("SCTP", "SCTP_ABORT_OBSERVED", sctp_scope, 2)
    report = {
        "sessions": [{"transport_findings": [tcp]}],
        "packets": [{"index": 2, "transport_findings": [sctp]}],
    }

    assert [r["finding"] for r in iter_transport_finding_records(
        report, protocol="sctp",
    )] == [sctp]
    assert [r["finding"] for r in iter_transport_finding_records(
        report, rule_id="TCP_RST_SEEN",
    )] == [tcp]
    assert [r["finding"] for r in iter_transport_finding_records(
        report, scope={"section_index": 1, "interface_id": 2},
    )] == [sctp]
    assert [r["finding"] for r in iter_transport_finding_records(
        report, scope={"connection_generation": 3},
    )] == [tcp]
    assert report["sessions"][0]["transport_findings"][0] is tcp
    assert report["packets"][0]["transport_findings"][0] is sctp


def test_reader_handles_scope_partitioned_communication_analysis():
    first_scope = {"capture_id": "cap", "section_index": 0, "interface_id": 0}
    second_scope = {"capture_id": "cap", "section_index": 1, "interface_id": 0}
    first = _finding(
        "SCTP", "SCTP_DATA_ORPHAN_FRAGMENT", first_scope, 3,
        association_id="sctp-association-1",
    )
    second = _finding(
        "SCTP", "SCTP_TSN_CONFLICT", second_scope, 17,
        association_id="sctp-association-2",
    )
    report = {
        "communication_analysis": {
            "status": "scope_partitioned",
            "observations": [
                {"analysis": {"sctp": {"transport_findings": [first]}}},
                {"analysis": {"sctp": {"transport_findings": [second]}}},
            ],
        },
    }

    records = list(iter_transport_finding_records(report, protocol="SCTP"))

    assert [r["finding"] for r in records] == [first, second]
    assert records[0]["source_path"] == (
        "communication_analysis.observations[0].analysis.sctp.transport_findings[0]"
    )
    assert records[1]["source_path"] == (
        "communication_analysis.observations[1].analysis.sctp.transport_findings[0]"
    )
    assert [r["observation_index"] for r in records] == [0, 1]
    assert [r["entity_ref"]["association_id"] for r in records] == [
        "sctp-association-1", "sctp-association-2",
    ]
    scoped = list(iter_transport_finding_records(
        report, scope={"section_index": 1},
    ))
    assert [r["finding"] for r in scoped] == [second]


def test_reader_skips_malformed_records_and_keeps_stable_order():
    valid = _finding(
        "UDP", "UDP_TRUNCATED",
        {"capture_id": "cap", "section_index": 0, "interface_id": None},
        9,
    )
    wrong_schema = {"schema_version": "old", "protocol": "UDP", "rule_id": "OLD"}
    unknown_protocol = _finding(
        "DNS", "DNS_ERROR",
        {"capture_id": "cap", "section_index": 0, "interface_id": None},
        10,
    )
    report = {
        "sessions": [None, {"transport_findings": [None, wrong_schema]}],
        "packets": [
            {"index": 1, "transport_findings": [unknown_protocol, valid]},
        ],
        "communication_analysis": None,
    }

    first = list(iter_transport_finding_records(report))
    second = list(iter_transport_finding_records(report))

    assert len(first) == 1
    assert first[0]["finding"] is valid
    assert first[0]["source_path"] == "packets[0].transport_findings[1]"
    assert [r["finding_id"] for r in first] == [r["finding_id"] for r in second]


def test_reader_rejects_unsupported_filters():
    with pytest.raises(ValueError, match="protocol"):
        list(iter_transport_finding_records({}, protocol="DNS"))
    with pytest.raises(ValueError, match="rule_id"):
        list(iter_transport_finding_records({}, rule_id=""))
    with pytest.raises(ValueError, match="scope keys"):
        list(iter_transport_finding_records({}, scope={"src_ip": "192.0.2.1"}))
    with pytest.raises(TypeError, match="scope"):
        list(iter_transport_finding_records({}, scope=["capture-a"]))
