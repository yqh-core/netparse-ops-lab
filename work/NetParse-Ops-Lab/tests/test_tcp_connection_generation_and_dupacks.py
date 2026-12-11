from types import SimpleNamespace
import hashlib

from netparse.sessions import analyze_sessions

CLIENT = ("192.0.2.10", 51514)
SERVER = ("198.51.100.20", 443)


def packet(index, timestamp, src, dst, seq, ack=0, flags=(), payload=b"", window=64240, options=(),
           section_index=None, interface_id=None, timestamp_available=True):
    flags = list(flags)
    return SimpleNamespace(
        index=index,
        timestamp=float(timestamp),
        timestamp_available=bool(timestamp_available),
        section_index=section_index,
        interface_id=interface_id,
        ip={"src": src[0], "dst": dst[0], "total_length": 40 + len(payload), "fragmented": False, "mf": False, "fragment_offset": 0},
        fields=[],
        diagnostics=[],
        tcp={
            "src_port": src[1], "dst_port": dst[1], "seq": seq & 0xFFFFFFFF, "ack": ack & 0xFFFFFFFF,
            "flags": flags, "flags_raw": sum({"FIN":1,"SYN":2,"RST":4,"PSH":8,"ACK":16,"URG":32,"ECE":64,"CWR":128}.get(x,0) for x in flags),
            "payload_length": len(payload), "payload_hex": payload.hex(" "),
            "payload_sha256": hashlib.sha256(payload).hexdigest(), "window_raw": window,
            "window_effective": None, "window_scale_shift": None, "options": list(options), "ae": False,
        },
    )


def complete_handshake(base_index, base_time, client_isn, server_isn):
    return [
        packet(base_index, base_time, CLIENT, SERVER, client_isn, flags=("SYN",)),
        packet(base_index + 1, base_time + .01, SERVER, CLIENT, server_isn, client_isn + 1, flags=("SYN", "ACK")),
        packet(base_index + 2, base_time + .02, CLIENT, SERVER, client_isn + 1, server_isn + 1, flags=("ACK",)),
    ]


def test_reused_four_tuple_is_split_into_separate_connection_generations():
    packets = complete_handshake(1, 1.0, 1000, 9000) + complete_handshake(4, 10.0, 5000, 15000)
    sessions = analyze_sessions(packets)
    assert len(sessions) == 2
    sessions.sort(key=lambda x: x["connection_generation"])
    assert [x["connection_generation"] for x in sessions] == [1, 2]
    assert sessions[0]["flow_key"] != sessions[1]["flow_key"]
    reused = next(f for f in sessions[1]["findings"] if f["code"] == "TCP_FOUR_TUPLE_REUSE")
    assert reused["category"] == "connect"
    assert reused["packet_indices"] == [4]


def test_retransmitted_syn_with_same_isn_does_not_create_new_generation():
    packets = [
        packet(1, 1.0, CLIENT, SERVER, 1000, flags=("SYN",)),
        packet(2, 2.0, CLIENT, SERVER, 1000, flags=("SYN",)),
        packet(3, 2.01, SERVER, CLIENT, 9000, 1001, flags=("SYN", "ACK")),
        packet(4, 2.02, CLIENT, SERVER, 1001, 9001, flags=("ACK",)),
    ]
    sessions = analyze_sessions(packets)
    assert len(sessions) == 1
    assert sessions[0]["syn_retransmission_candidates"] == [2]


def test_syn_followed_by_matching_rst_ack_is_reported_as_refusal_candidate():
    packets = [
        packet(1, 1.0, CLIENT, SERVER, 12345, flags=("SYN",)),
        packet(2, 1.01, SERVER, CLIENT, 700, 12346, flags=("RST", "ACK")),
    ]
    session = analyze_sessions(packets)[0]
    finding = next(x for x in session["findings"] if x["code"] == "TCP_CONNECTION_REFUSED_CANDIDATE")
    assert finding["category"] == "connect"
    assert finding["packet_indices"] == [1, 2]


def test_three_qualified_duplicate_acks_and_repeated_data_create_fast_retransmit_candidate():
    a, b = CLIENT, SERVER
    packets = [
        packet(1, 1.00, a, b, 1000, flags=("SYN",)),
        packet(2, 1.01, b, a, 5000, 1001, flags=("SYN", "ACK")),
        packet(3, 1.02, a, b, 1001, 5001, flags=("ACK",)),
        packet(4, 1.03, a, b, 1001, 5001, flags=("ACK",), payload=b"A" * 100),
        packet(5, 1.04, b, a, 5001, 1101, flags=("ACK",)),  # latest cumulative ACK
        packet(6, 1.05, a, b, 1101, 5001, flags=("ACK",), payload=b"B" * 100),
        packet(7, 1.06, a, b, 1201, 5001, flags=("ACK",), payload=b"C" * 100),
        packet(8, 1.07, b, a, 5001, 1101, flags=("ACK",)),  # duplicate ACK 1
        packet(9, 1.08, a, b, 1301, 5001, flags=("ACK",), payload=b"D" * 100),
        packet(10, 1.09, b, a, 5001, 1101, flags=("ACK",)), # duplicate ACK 2
        packet(11, 1.10, a, b, 1401, 5001, flags=("ACK",), payload=b"E" * 100),
        packet(12, 1.11, b, a, 5001, 1101, flags=("ACK",)), # duplicate ACK 3
        packet(13, 1.12, a, b, 1101, 5001, flags=("ACK",), payload=b"B" * 100), # same data range again
    ]
    session = analyze_sessions(packets)[0]
    assert session["duplicate_ack_candidates"] == [12]
    assert session["fast_retransmit_candidates"] == [{"packet": 13, "trigger_ack_packet": 12, "seq": 1101}]
    fast = next(x for x in session["findings"] if x["code"] == "TCP_FAST_RETRANSMIT_CANDIDATE")
    assert fast["category"] == "loss"


def test_repeated_ack_without_outstanding_peer_data_is_not_duplicate_ack_evidence():
    a, b = CLIENT, SERVER
    packets = [
        packet(1, 1.00, a, b, 1000, flags=("SYN",)),
        packet(2, 1.01, b, a, 5000, 1001, flags=("SYN", "ACK")),
        packet(3, 1.02, a, b, 1001, 5001, flags=("ACK",)),
        packet(4, 1.03, b, a, 5001, 1001, flags=("ACK",)),
        packet(5, 1.04, b, a, 5001, 1001, flags=("ACK",)),
        packet(6, 1.05, b, a, 5001, 1001, flags=("ACK",)),
        packet(7, 1.06, b, a, 5001, 1001, flags=("ACK",)),
    ]
    session = analyze_sessions(packets)[0]
    assert session["duplicate_ack_events"] == []
    assert "TCP_DUPACK_CANDIDATE" not in [x["code"] for x in session["findings"]]


def test_delayed_lower_ack_does_not_count_as_duplicate_ack_after_cumulative_ack_advanced():
    a, b = CLIENT, SERVER
    packets = [
        packet(1, 1.00, a, b, 1000, flags=("SYN",)),
        packet(2, 1.01, b, a, 5000, 1001, flags=("SYN", "ACK")),
        packet(3, 1.02, a, b, 1001, 5001, flags=("ACK",)),
        packet(4, 1.03, a, b, 1001, 5001, flags=("ACK",), payload=b"A" * 100),
        packet(5, 1.04, b, a, 5001, 1101, flags=("ACK",)),  # cumulative ACK advances
        packet(6, 1.05, b, a, 5001, 1001, flags=("ACK",)),  # delayed older ACK
        packet(7, 1.06, b, a, 5001, 1001, flags=("ACK",)),
        packet(8, 1.07, b, a, 5001, 1001, flags=("ACK",)),
        packet(9, 1.08, b, a, 5001, 1001, flags=("ACK",)),
    ]
    session = analyze_sessions(packets)[0]
    assert session["duplicate_ack_events"] == []
    assert "TCP_DUPACK_CANDIDATE" not in [x["code"] for x in session["findings"]]


def test_ack_advancement_closes_fast_retransmit_trigger_window():
    a, b = CLIENT, SERVER
    packets = [
        packet(1, 1.00, a, b, 1000, flags=("SYN",)),
        packet(2, 1.01, b, a, 5000, 1001, flags=("SYN", "ACK")),
        packet(3, 1.02, a, b, 1001, 5001, flags=("ACK",)),
        packet(4, 1.03, a, b, 1001, 5001, flags=("ACK",), payload=b"A" * 100),
        packet(5, 1.04, b, a, 5001, 1101, flags=("ACK",)),
        packet(6, 1.05, a, b, 1101, 5001, flags=("ACK",), payload=b"B" * 100),
        packet(7, 1.06, a, b, 1201, 5001, flags=("ACK",), payload=b"C" * 100),
        packet(8, 1.07, b, a, 5001, 1101, flags=("ACK",)),
        packet(9, 1.08, a, b, 1301, 5001, flags=("ACK",), payload=b"D" * 100),
        packet(10, 1.09, b, a, 5001, 1101, flags=("ACK",)),
        packet(11, 1.10, a, b, 1401, 5001, flags=("ACK",), payload=b"E" * 100),
        packet(12, 1.11, b, a, 5001, 1101, flags=("ACK",)),
        packet(13, 1.12, b, a, 5001, 1501, flags=("ACK",)),  # cumulative ACK advances past the gap
        packet(14, 1.13, a, b, 1101, 5001, flags=("ACK",), payload=b"B" * 100),
    ]
    session = analyze_sessions(packets)[0]
    assert session["retransmission_candidates"] == [14]
    assert session["fast_retransmit_candidates"] == []
    assert "TCP_FAST_RETRANSMIT_CANDIDATE" not in [x["code"] for x in session["findings"]]


def test_simultaneous_open_fingerprint_is_order_independent_for_skewed_capture_clocks():
    a, b = CLIENT, SERVER
    capture_a_order = [
        packet(1, 1.000, a, b, 1000, flags=("SYN",)),
        packet(2, 1.010, b, a, 5000, flags=("SYN",)),
        packet(3, 1.020, a, b, 1000, 5001, flags=("SYN", "ACK")),
        packet(4, 1.030, b, a, 5000, 1001, flags=("SYN", "ACK")),
    ]
    # A second observation point has clock skew that reverses which initial SYN
    # is timestamped first. The simultaneous-open identity must remain stable.
    capture_b_order = [
        packet(1, 1.000, b, a, 5000, flags=("SYN",)),
        packet(2, 1.010, a, b, 1000, flags=("SYN",)),
        packet(3, 1.020, a, b, 1000, 5001, flags=("SYN", "ACK")),
        packet(4, 1.030, b, a, 5000, 1001, flags=("SYN", "ACK")),
    ]
    first = analyze_sessions(capture_a_order)
    second = analyze_sessions(capture_b_order)
    assert len(first) == len(second) == 1
    assert first[0]["connection_fingerprint"] == second[0]["connection_fingerprint"]
    assert first[0]["connection_fingerprint"].startswith("simultaneous-open=")


def test_simultaneous_open_is_one_connection_generation():
    a, b = CLIENT, SERVER
    packets = [
        packet(1, 1.000, a, b, 1000, flags=("SYN",)),
        packet(2, 1.010, b, a, 5000, flags=("SYN",)),
        packet(3, 1.020, a, b, 1000, 5001, flags=("SYN", "ACK")),
        packet(4, 1.030, b, a, 5000, 1001, flags=("SYN", "ACK")),
    ]
    sessions = analyze_sessions(packets)
    assert len(sessions) == 1
    assert sessions[0]["connection_fingerprint"].startswith("simultaneous-open=")



def test_fin_captured_before_earlier_sequence_payload_is_not_data_after_fin():
    # Mirrors the field report in PcapPlusPlus #1979: the FIN frame appears
    # earlier in capture-file order although its sequence position is after
    # the payload that is recorded later.
    packets = complete_handshake(1, 1.0, 1000, 9000) + [
        packet(4, 1.03, CLIENT, SERVER, 1101, 9001, flags=("FIN", "ACK")),
        packet(5, 1.04, CLIENT, SERVER, 1001, 9001, flags=("ACK",), payload=b"A" * 100),
    ]
    session = analyze_sessions(packets)[0]
    codes = [x["code"] for x in session["findings"]]
    assert "TCP_FIN_CAPTURE_ORDER_REVERSED" in codes
    assert "TCP_DATA_AFTER_FIN_CANDIDATE" not in codes
    finding = next(x for x in session["findings"] if x["code"] == "TCP_FIN_CAPTURE_ORDER_REVERSED")
    assert finding["packet_indices"] == [4, 5]
    assert session["fin_capture_order_reversed"] == [[4, 5]]


def test_payload_sequence_beyond_fin_is_reported_as_candidate():
    packets = complete_handshake(1, 1.0, 1000, 9000) + [
        packet(4, 1.03, CLIENT, SERVER, 1101, 9001, flags=("FIN", "ACK")),
        packet(5, 1.04, CLIENT, SERVER, 1102, 9001, flags=("ACK",), payload=b"X"),
    ]
    session = analyze_sessions(packets)[0]
    codes = [x["code"] for x in session["findings"]]
    assert "TCP_DATA_AFTER_FIN_CANDIDATE" in codes
    finding = next(x for x in session["findings"] if x["code"] == "TCP_DATA_AFTER_FIN_CANDIDATE")
    assert finding["packet_indices"] == [4, 5]
    assert session["data_after_fin_candidates"] == [5]


def test_fin_with_payload_uses_fin_sequence_after_its_payload():
    packets = complete_handshake(1, 1.0, 1000, 9000) + [
        packet(4, 1.03, CLIENT, SERVER, 1001, 9001, flags=("FIN", "ACK"), payload=b"A" * 100),
    ]
    session = analyze_sessions(packets)[0]
    assert "TCP_DATA_AFTER_FIN_CANDIDATE" not in [x["code"] for x in session["findings"]]
    assert session["fin_events"][0]["fin_seq"] == 1101


def test_fin_capture_order_detection_handles_sequence_number_wraparound():
    client_isn = 0xFFFFFFEF
    fin_seq = 0xFFFFFFFE
    packets = complete_handshake(1, 1.0, client_isn, 9000) + [
        packet(4, 1.03, CLIENT, SERVER, fin_seq, 9001, flags=("FIN", "ACK")),
        packet(5, 1.04, CLIENT, SERVER, 0xFFFFFFF0, 9001, flags=("ACK",), payload=b"A" * 14),
    ]
    session = analyze_sessions(packets)[0]
    codes = [x["code"] for x in session["findings"]]
    assert "TCP_FIN_CAPTURE_ORDER_REVERSED" in codes
    assert "TCP_DATA_AFTER_FIN_CANDIDATE" not in codes
    assert session["fin_capture_order_reversed"] == [[4, 5]]


def test_offline_capture_eof_without_fin_or_rst_is_not_reported_as_live_socket_open():
    packets = complete_handshake(1, 1.0, 1000, 9000) + [
        packet(4, 1.03, CLIENT, SERVER, 1001, 9001, flags=("ACK",), payload=b"GET /"),
    ]
    session = analyze_sessions(packets)[0]
    lifecycle = session["capture_lifecycle"]

    assert lifecycle["capture_mode"] == "offline_file"
    assert lifecycle["boundary"] == "input_eof"
    assert lifecycle["status"] == "no_close_control_observed"
    assert lifecycle["network_socket_state"] == "not_inferable_from_capture_alone"
    assert lifecycle["fin_senders"] == []
    assert lifecycle["rst_senders"] == []
    assert lifecycle["last_observed_packet_index"] == 4
    assert "does not prove the live socket remained open" in lifecycle["interpretation"]
    assert "TCP_FIN_CLOSE" not in [finding["code"] for finding in session["findings"]]
    assert "TCP_RST_SEEN" not in [finding["code"] for finding in session["findings"]]


def test_capture_lifecycle_distinguishes_half_close_and_both_fin_observed():
    half_close_packets = complete_handshake(1, 1.0, 1000, 9000) + [
        packet(4, 1.03, CLIENT, SERVER, 1001, 9001, flags=("FIN", "ACK")),
    ]
    both_fin_packets = half_close_packets + [
        packet(5, 1.04, SERVER, CLIENT, 9001, 1002, flags=("FIN", "ACK")),
    ]

    half = analyze_sessions(half_close_packets)[0]["capture_lifecycle"]
    both = analyze_sessions(both_fin_packets)[0]["capture_lifecycle"]

    assert half["status"] == "half_close_observed"
    assert half["fin_senders"] == [f"{CLIENT[0]}:{CLIENT[1]}"]
    assert both["status"] == "both_fin_observed"
    assert set(both["fin_senders"]) == {
        f"{CLIENT[0]}:{CLIENT[1]}",
        f"{SERVER[0]}:{SERVER[1]}",
    }
    assert both["network_socket_state"] == "not_inferable_from_capture_alone"


def test_capture_lifecycle_prioritizes_observed_rst_over_fin_metadata():
    packets = complete_handshake(1, 1.0, 1000, 9000) + [
        packet(4, 1.03, CLIENT, SERVER, 1001, 9001, flags=("FIN", "ACK")),
        packet(5, 1.04, SERVER, CLIENT, 9001, 1002, flags=("RST", "ACK")),
    ]
    lifecycle = analyze_sessions(packets)[0]["capture_lifecycle"]

    assert lifecycle["status"] == "reset_observed"
    assert lifecycle["rst_senders"] == [f"{SERVER[0]}:{SERVER[1]}"]
    assert lifecycle["fin_senders"] == [f"{CLIENT[0]}:{CLIENT[1]}"]



def test_identical_tcp_tuple_in_two_pcapng_sections_stays_in_separate_observation_scopes():
    first = [
        packet(1, 1.00, CLIENT, SERVER, 1000, flags=("SYN",), section_index=0, interface_id=0),
        packet(2, 1.01, SERVER, CLIENT, 9000, 1001, flags=("SYN", "ACK"), section_index=0, interface_id=0),
        packet(3, 1.02, CLIENT, SERVER, 1001, 9001, flags=("ACK",), section_index=0, interface_id=0),
    ]
    second = [
        packet(4, 1.00, CLIENT, SERVER, 1000, flags=("SYN",), section_index=1, interface_id=0),
        packet(5, 1.01, SERVER, CLIENT, 9000, 1001, flags=("SYN", "ACK"), section_index=1, interface_id=0),
        packet(6, 1.02, CLIENT, SERVER, 1001, 9001, flags=("ACK",), section_index=1, interface_id=0),
    ]

    sessions = analyze_sessions(first + second, capture_id="capture-test")
    assert len(sessions) == 2
    scopes = {(
        item["observation_scope"]["capture_id"],
        item["observation_scope"]["section_index"],
        item["observation_scope"]["interface_id"],
    ) for item in sessions}
    assert scopes == {
        ("capture-test", 0, 0),
        ("capture-test", 1, 0),
    }
    assert sessions[0]["flow_key"] != sessions[1]["flow_key"]
    assert sessions[0]["id"] != sessions[1]["id"]


def test_missing_capture_timestamp_keeps_tcp_sequence_facts_but_disables_time_metrics():
    packets = [
        packet(1, 0.0, CLIENT, SERVER, 1000, flags=("SYN",), timestamp_available=False),
        packet(2, 0.01, SERVER, CLIENT, 9000, 1001, flags=("SYN", "ACK")),
        packet(3, 0.02, CLIENT, SERVER, 1001, 9001, flags=("ACK",)),
    ]

    session = analyze_sessions(packets)[0]
    assert session["handshake"] == "complete"
    assert session["timing_metrics_status"] == "unavailable_timestamp_missing"
    assert session["duration_seconds"] is None
    assert session["handshake_rtt_ms"] is None
    assert "TCP_HANDSHAKE_RTT_OBSERVED" not in [item["code"] for item in session["findings"]]
    complete = next(item for item in session["findings"] if item["code"] == "TCP_HANDSHAKE_COMPLETE")
    assert "timing is unavailable" in complete["detail"]
