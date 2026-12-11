from pathlib import Path
import struct
import pytest
import netparse.sessions as sessions_module
import netparse.stream as stream_module

from netparse.pcap import read_capture_file
from netparse.decoder import decode_packet
from netparse.sessions import analyze_sessions
from netparse.service import analyze_capture_batch

ROOT = Path(__file__).resolve().parents[1]


def _classic_pcap(records):
    header = struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    body = bytearray(header)
    for packet in records:
        sec = int(packet.timestamp)
        usec = int((packet.timestamp - sec) * 1_000_000)
        body += struct.pack('<IIII', sec, usec, len(packet.data), packet.original_len)
        body += packet.data
    return bytes(body)


def test_handshake_and_context_findings_are_bilingual_and_scenario_classified():
    records = read_capture_file(ROOT / 'samples' / 'tcp_ops_lab.pcap')
    parsed = [decode_packet(p) for p in records]
    session = analyze_sessions(parsed)[0]
    by_code = {x['code']: x for x in session['findings']}

    assert session['handshake'] == 'complete'
    assert by_code['TCP_HANDSHAKE_COMPLETE']['category'] == 'connect'
    assert by_code['TCP_HANDSHAKE_RTT_OBSERVED']['category'] == 'latency'
    assert by_code['TCP_WINDOW_SCALE_CONTEXT']['category'] == 'receiver'
    assert by_code['TCP_MSS_CONTEXT']['category'] == 'path'
    assert by_code['TCP_HANDSHAKE_COMPLETE']['title_zh']
    assert by_code['TCP_HANDSHAKE_COMPLETE']['expected_signals']['en']
    assert isinstance(by_code['TCP_HANDSHAKE_COMPLETE']['caveats']['zh'], list)
    assert isinstance(by_code['TCP_HANDSHAKE_COMPLETE']['caveats']['en'], list)


def test_format_diagnostics_are_aggregated_into_format_scenario():
    records = read_capture_file(ROOT / 'samples' / 'tcp_ops_lab.pcap')
    frame = bytearray(records[0].data)
    frame[14 + 20 + 12] = 0x40  # Data Offset = 4, below the 20-byte minimum
    records[0].data = bytes(frame)
    parsed = [decode_packet(p) for p in records]
    session = analyze_sessions(parsed)[0]
    finding = next(x for x in session['findings'] if x['code'] == 'TCP_DATA_OFFSET_LT5')
    assert finding['category'] == 'format'
    assert finding['severity'] == 'error'
    assert finding['packet_indices'] == [1]
    assert finding['title_zh']


def test_syn_with_zero_window_is_not_classified_as_receiver_zero_window():
    records = read_capture_file(ROOT / 'samples' / 'tcp_ops_lab.pcap')
    frame = bytearray(records[0].data)
    frame[14 + 20 + 14:14 + 20 + 16] = b'\x00\x00'
    records[0].data = bytes(frame)
    packet = decode_packet(records[0])
    assert 'TCP_ZERO_WINDOW' not in [d.code for d in packet.diagnostics]


def test_multi_point_capture_compares_exact_segment_visibility_without_merging_packets():
    data = (ROOT / 'samples' / 'tcp_ops_lab.pcap').read_bytes()
    result = analyze_capture_batch([
        {'filename': 'client.pcap', 'data': data, 'capture_point': 'Client', 'capture_role': 'client'},
        {'filename': 'server.pcap', 'data': data, 'capture_point': 'Server', 'capture_role': 'server'},
    ])
    assert result['file_count'] == 2
    assert result['total_packets'] == 20
    assert result['multi_point_flow_count'] == 1
    flow = next(x for x in result['correlated_flows'] if x['same_tuple_seen_at_multiple_points'])
    assert flow['common_segment_count'] == 7
    assert flow['segments_seen_at_one_point_only'] == {}
    assert len(flow['observations']) == 2
    assert all(x['packets'] == 8 for x in flow['observations'])


def test_multi_point_comparison_reports_point_only_segments_as_candidates():
    records = read_capture_file(ROOT / 'samples' / 'tcp_ops_lab.pcap')
    full = _classic_pcap(records)
    # The second point has only the first seven TCP packets; packet visibility differs.
    partial_records = [x for x in records if x.index <= 7]
    partial = _classic_pcap(partial_records)
    result = analyze_capture_batch([
        {'filename': 'client.pcap', 'data': full, 'capture_point': 'Client', 'capture_role': 'client'},
        {'filename': 'firewall.pcap', 'data': partial, 'capture_point': 'Firewall egress', 'capture_role': 'firewall'},
    ])
    flow = next(x for x in result['correlated_flows'] if x['same_tuple_seen_at_multiple_points'])
    assert flow['common_segment_count'] == 6
    assert flow['segments_seen_at_one_point_only'].get('Client') == 1
    unique = [x for x in flow['segment_visibility'] if len(x['present_at']) == 1]
    assert len(unique) == 1
    assert unique[0]['missing_from'][0]['capture_point'] == 'Firewall egress'
    assert result['correlation_limitations']


def test_multi_point_identity_match_does_not_turn_raw_clock_spread_into_network_latency():
    records = read_capture_file(ROOT / 'samples' / 'tcp_ops_lab.pcap')
    full = _classic_pcap(records)

    shifted_records = []
    for item in records:
        clone = type(item)(**item.__dict__)
        clone.data = bytes(item.data)
        clone.timestamp = float(item.timestamp) + 30.0
        shifted_records.append(clone)
    shifted = _classic_pcap(shifted_records)

    result = analyze_capture_batch([
        {'filename': 'sensor-a.pcap', 'data': full, 'capture_point': 'Client TAP', 'capture_role': 'client'},
        {'filename': 'sensor-b.pcap', 'data': shifted, 'capture_point': 'Server TAP', 'capture_role': 'server'},
    ])
    flow = next(x for x in result['correlated_flows'] if x['same_tuple_seen_at_multiple_points'])
    assert flow['observation_count'] == 2

    common = next(
        item for item in flow['segment_visibility']
        if len(item['present_at']) == 2
    )
    # Keep the unmodified source timestamps for experts, but do not report the
    # 30-second difference as propagation delay without a trusted clock model.
    raw_a = common['present_at'][0]['timestamps'][0]
    raw_b = common['present_at'][1]['timestamps'][0]
    assert raw_b - raw_a == pytest.approx(30.0)
    assert common['timestamp_spread_seconds'] is None
    assert flow['time_comparability']['status'] == 'NOT_COMPARABLE'
    assert 'CLOCK_MODEL_NOT_PROVIDED' in flow['time_comparability']['reason_codes']
    assert 'CLOCK_DOMAIN_UNKNOWN' in flow['time_comparability']['reason_codes']


def test_rst_window_is_not_derived_as_an_effective_receive_window():
    records = read_capture_file(ROOT / 'samples' / 'tcp_ops_lab.pcap')
    parsed = [decode_packet(p) for p in records]
    sessions = analyze_sessions(parsed)
    rst_packet = next(p for p in parsed if p.tcp and 'RST' in p.tcp['flags'])
    assert rst_packet.tcp['window_effective'] is None
    field = next(f for f in rst_packet.fields if f.id == 'tcp.session.effective_window')
    assert field.status == 'unavailable'
    assert 'RST segment' in field.description


def test_midstream_capture_is_correlated_to_full_handshake_capture_by_unique_segment_overlap():
    records = read_capture_file(ROOT / 'samples' / 'tcp_ops_lab.pcap')
    full = _classic_pcap(records)
    # Omit the opening SYN and SYN/ACK to simulate a capture that started mid-stream.
    midstream = _classic_pcap([x for x in records if x.index >= 3])
    result = analyze_capture_batch([
        {'filename': 'client-full.pcap', 'data': full, 'capture_point': 'Client', 'capture_role': 'client'},
        {'filename': 'server-midstream.pcap', 'data': midstream, 'capture_point': 'Server', 'capture_role': 'server'},
    ])
    flow = next(x for x in result['correlated_flows'] if x['same_tuple_seen_at_multiple_points'])
    assert flow['observation_count'] == 2
    assert flow['correlation_method'] == 'midstream_exact_segment_overlap'
    assert flow['common_segment_count'] >= 1
    assert not result['correlation_warnings']


def test_distinct_initial_sequence_numbers_are_not_cross_point_merged_as_same_connection():
    records = read_capture_file(ROOT / 'samples' / 'tcp_ops_lab.pcap')
    full = _classic_pcap(records)
    changed = []
    for item in records:
        clone = type(item)(**item.__dict__)
        clone.data = bytes(item.data)
        # Change the client ISN in the first client SYN; this makes a different connection fingerprint.
        if item.index == 1:
            frame = bytearray(clone.data)
            frame[14 + 20 + 4:14 + 20 + 8] = (0x12345678).to_bytes(4, 'big')
            clone.data = bytes(frame)
        changed.append(clone)
    different = _classic_pcap(changed)
    result = analyze_capture_batch([
        {'filename': 'original.pcap', 'data': full, 'capture_point': 'Client', 'capture_role': 'client'},
        {'filename': 'different-isn.pcap', 'data': different, 'capture_point': 'Server', 'capture_role': 'server'},
    ])
    same_tuple_groups = [x for x in result['correlated_flows'] if x['same_tuple_seen_at_multiple_points']]
    assert not same_tuple_groups


def test_new_tcp_scenarios_and_diagnostics_are_registered_for_bilingual_triage():
    from netparse.triage import CATALOG, scenario_catalog
    scenarios = {x['id'] for x in scenario_catalog()}
    assert {'keepalive', 'congestion'} <= scenarios
    assert CATALOG['TCP_FOUR_TUPLE_REUSE']['category'] == 'connect'
    assert CATALOG['TCP_CONNECTION_REFUSED_CANDIDATE']['category'] == 'connect'
    assert CATALOG['TCP_FAST_RETRANSMIT_CANDIDATE']['category'] == 'loss'
    for code in ('TCP_FOUR_TUPLE_REUSE', 'TCP_CONNECTION_REFUSED_CANDIDATE', 'TCP_FAST_RETRANSMIT_CANDIDATE'):
        assert CATALOG[code]['title_zh']
        assert CATALOG[code]['expected_en']
        assert CATALOG[code]['expected_zh']
        assert CATALOG[code]['actions_en']
        assert CATALOG[code]['actions_zh']


def test_midstream_capture_with_only_pure_ack_overlap_is_not_auto_correlated():
    records = read_capture_file(ROOT / 'samples' / 'tcp_ops_lab.pcap')
    full = _classic_pcap(records)
    pure_ack = next(
        record for record in records
        if (lambda pkt: pkt.tcp is not None and pkt.tcp['flags'] == ['ACK'] and pkt.tcp['payload_length'] == 0)(decode_packet(record))
    )
    ack_only = _classic_pcap([pure_ack])
    result = analyze_capture_batch([
        {'filename': 'full.pcap', 'data': full, 'capture_point': 'Client', 'capture_role': 'client'},
        {'filename': 'ack-only.pcap', 'data': ack_only, 'capture_point': 'Server', 'capture_role': 'server'},
    ])
    assert result['multi_point_flow_count'] == 0
    assert any(w['reason'] == 'insufficient_midstream_anchor' for w in result['correlation_warnings'])



def test_diagnostics_only_keeps_sequence_findings_without_full_payload_reassembly(monkeypatch):
    records = read_capture_file(ROOT / 'samples' / 'tcp_ops_lab.pcap')
    parsed = [decode_packet(record) for record in records]

    def fail_if_called(*args, **kwargs):
        raise AssertionError("diagnostics_only must not call byte-comparing analyze_direction")

    monkeypatch.setattr(stream_module, "analyze_direction", fail_if_called)
    session = sessions_module.analyze_sessions(parsed, stream_mode="diagnostics_only")[0]

    assert session["handshake"] == "complete"
    assert session["directional_counters"]
    assert session["stream_analysis"]["status"] == "sequence_diagnostics_only"
    assert session["stream_analysis"]["mode"] == "diagnostics_only"
    assert session["stream_analysis"]["directions"]
    assert all(d["payload_retained"] is False for d in session["stream_analysis"]["directions"].values())
    assert all(d["stream_sha256"] is None and d["reassembled"] == [] for d in session["stream_analysis"]["directions"].values())
    assert any(f["code"] == "TCP_HANDSHAKE_COMPLETE" for f in session["findings"])


def test_full_stream_reassembly_remains_the_analyze_sessions_default():
    records = read_capture_file(ROOT / 'samples' / 'tcp_ops_lab.pcap')
    parsed = [decode_packet(record) for record in records]
    session = analyze_sessions(parsed)[0]

    assert "summary" in session["stream_analysis"]
    assert session["stream_analysis"]["directions"]
    assert "status" not in session["stream_analysis"]
