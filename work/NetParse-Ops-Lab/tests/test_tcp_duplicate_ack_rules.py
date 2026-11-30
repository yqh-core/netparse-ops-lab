"""Regression tests for RFC 5681 base duplicate-ACK evidence."""
from __future__ import annotations

from netparse.sessions import (
    _is_duplicate_ack_base_candidate,
    _sack_information_delta,
)


def test_ack_and_advertised_window_match_with_outstanding_data():
    assert _is_duplicate_ack_base_candidate((5000, 4096), 5000, 4096, True, greatest_ack=5000)


def test_segment_sequence_number_is_not_part_of_the_base_predicate():
    # SEG.SEQ is intentionally not an argument: RFC 5681 §2 does not list it
    # among the base duplicate-ACK conditions.
    assert _is_duplicate_ack_base_candidate((5000, 4096), 5000, 4096, True, greatest_ack=5000)


def test_previous_ack_number_may_be_lower_if_advertised_window_is_unchanged():
    # RFC 5681 checks that the current ACK equals the greatest ACK seen on
    # the connection, but condition (e) compares only the advertised window
    # with the last incoming ACK. A delayed lower ACK does not change that.
    assert _is_duplicate_ack_base_candidate((4000, 4096), 5000, 4096, True, greatest_ack=5000)


def test_window_change_is_not_duplicate_ack_without_new_sack_evidence():
    assert not _is_duplicate_ack_base_candidate((5000, 4096), 5000, 2048, True, greatest_ack=5000)


def test_advancing_ack_is_not_duplicate_ack():
    assert not _is_duplicate_ack_base_candidate((5000, 4096), 6000, 4096, True, greatest_ack=5000)


def test_no_outstanding_peer_data_is_not_duplicate_ack():
    assert not _is_duplicate_ack_base_candidate((5000, 4096), 5000, 4096, False, greatest_ack=5000)


def test_first_ack_has_no_previous_ack_window_to_compare():
    assert not _is_duplicate_ack_base_candidate(None, 5000, 4096, True, greatest_ack=5000)



def test_new_sack_information_allows_duplicate_ack_when_window_changes():
    assert _is_duplicate_ack_base_candidate(
        (5000, 4096), 5000, 2048, True, greatest_ack=5000, new_sack_information=True
    )


def test_window_change_without_new_sack_information_is_not_duplicate_ack():
    assert not _is_duplicate_ack_base_candidate(
        (5000, 4096), 5000, 2048, True, greatest_ack=5000, new_sack_information=False
    )


def test_repeated_identical_sack_blocks_are_not_new_information():
    blocks = [{"left": 1000, "right": 1200}]
    is_new, seen = _sack_information_delta([], blocks)
    assert is_new is True
    repeated, merged = _sack_information_delta(seen, blocks)
    assert repeated is False
    assert merged == [(1000, 1200)]


def test_partially_overlapping_sack_extension_is_new_information():
    first = [{"left": 1000, "right": 1200}]
    is_new, seen = _sack_information_delta([], first)
    assert is_new is True
    extension, merged = _sack_information_delta(
        seen, [{"left": 1100, "right": 1300}]
    )
    assert extension is True
    assert merged == [(1000, 1300)]


def test_sack_block_wrapping_sequence_zero_is_normalized():
    blocks = [{"left": 0xfffffff0, "right": 0x10}]
    is_new, seen = _sack_information_delta([], blocks, cumulative_ack=0xfffffff0)
    assert is_new is True
    assert seen == [(0, 32)]
    repeated, _ = _sack_information_delta(seen, blocks, cumulative_ack=0xfffffff0)
    assert repeated is False


def test_sack_scoreboard_preserves_unacknowledged_ranges_when_cumulative_ack_advances():
    from netparse.sessions import _advance_sack_scoreboard

    first, seen = _sack_information_delta(
        [], [{"left": 1000, "right": 1100}], cumulative_ack=500
    )
    assert first is True
    assert seen == [(500, 600)]

    after_ack_600 = _advance_sack_scoreboard(seen, 100)
    repeated, after_repeat = _sack_information_delta(
        after_ack_600, [{"left": 1000, "right": 1100}], cumulative_ack=600
    )
    assert repeated is False
    assert after_repeat == [(400, 500)]

    after_ack_1000 = _advance_sack_scoreboard(after_repeat, 400)
    assert after_ack_1000 == [(0, 100)]
    extension, after_extension = _sack_information_delta(
        after_ack_1000, [{"left": 1100, "right": 1200}], cumulative_ack=1000
    )
    assert extension is True
    assert after_extension == [(0, 200)]


def test_dsack_range_below_cumulative_ack_is_not_new_sack_information():
    is_new, seen = _sack_information_delta(
        [], [{"left": 900, "right": 1000}], cumulative_ack=1000
    )
    assert is_new is False
    assert seen == []


def test_empty_or_ambiguous_sack_blocks_are_ignored():
    invalid = [
        {"left": 100, "right": 100},
        {"left": 100, "right": (100 + (1 << 31)) & 0xffffffff},
        {"left": "bad", "right": 120},
    ]
    is_new, seen = _sack_information_delta([], invalid)
    assert is_new is False
    assert seen == []



def _tcp_packet(index, timestamp, src, dst, seq, ack, flags, window,
                payload=b"", options=None):
    import hashlib
    from netparse.models import ParsedPacket

    flag_bits = {"FIN": 0x01, "SYN": 0x02, "RST": 0x04, "PSH": 0x08,
                 "ACK": 0x10, "URG": 0x20, "ECE": 0x40, "CWR": 0x80}
    raw_flags = sum(flag_bits[name] for name in flags)
    payload_hex = payload.hex()
    tcp = {
        "src_port": int(src[1]), "dst_port": int(dst[1]),
        "seq": int(seq) & 0xffffffff, "ack": int(ack) & 0xffffffff,
        "flags": list(flags), "flags_raw": raw_flags, "window_raw": int(window),
        "window_effective": int(window), "window_scale_shift": 0,
        "options": list(options or []), "payload_length": len(payload),
        "payload_hex": payload_hex, "payload_sha256": hashlib.sha256(payload).hexdigest(),
    }
    ip = {
        "version": 4, "src": src[0], "dst": dst[0],
        "header_length": 20, "total_length": 20 + 20 + len(payload),
        "fragmented": False, "mf": False, "fragment_offset": 0,
    }
    return ParsedPacket(
        index=index, timestamp=float(timestamp), captured_len=54 + len(payload),
        original_len=54 + len(payload), link_type=1, tcp=tcp, ip=ip,
        payload_bytes=payload, payload_hex=payload_hex,
    )


def _sack_test_session(negotiate_sack=True, repeat_sack=False, include_ack_decisions=False, sack_window=2048):
    from netparse.sessions import analyze_sessions

    client, server = ("10.1.0.1", 40000), ("10.1.0.2", 443)
    sack_permitted = [{"kind": 4, "name": "SACK Permitted", "value": True}] if negotiate_sack else []
    packets = [
        _tcp_packet(1, 1, client, server, 100, 0, ["SYN"], 4096, options=sack_permitted),
        _tcp_packet(2, 2, server, client, 500, 101, ["SYN", "ACK"], 4096, options=sack_permitted),
        _tcp_packet(3, 3, client, server, 101, 501, ["ACK"], 4096),
        _tcp_packet(4, 4, server, client, 501, 101, ["ACK"], 4096, b"abcdefgh"),
        _tcp_packet(5, 5, client, server, 101, 501, ["ACK"], 4096),
        _tcp_packet(6, 6, client, server, 101, 501, ["ACK"], sack_window,
                    options=[{"kind": 5, "name": "SACK", "value": [
                        {"left": 505, "right": 509}
                    ]}]),
    ]
    if repeat_sack:
        packets.append(_tcp_packet(
            7, 7, client, server, 101, 501, ["ACK"], 1024,
            options=[{"kind": 5, "name": "SACK", "value": [
                {"left": 505, "right": 509}
            ]}],
        ))
    return analyze_sessions(packets, include_ack_decisions=include_ack_decisions)[0]


def test_analyze_sessions_accepts_new_sack_information_after_window_change():
    session = _sack_test_session(negotiate_sack=True)
    events = session["duplicate_ack_events"]
    assert [event["packet"] for event in events] == [5, 6]
    assert events[0]["duplicate_reason"] == "unchanged_ack_window"
    assert events[1]["duplicate_reason"] == "new_sack_information"
    assert events[1]["sack_blocks"] == [{"left": 505, "right": 509}]


def test_unnegotiated_sack_option_does_not_override_window_change():
    session = _sack_test_session(negotiate_sack=False)
    events = session["duplicate_ack_events"]
    assert [event["packet"] for event in events] == [5]
    assert all(event["duplicate_reason"] == "unchanged_ack_window" for event in events)


def test_repeated_sack_block_is_not_new_information_after_first_observation():
    session = _sack_test_session(negotiate_sack=True, repeat_sack=True)
    events = session["duplicate_ack_events"]
    assert [event["packet"] for event in events] == [5, 6]



def test_payload_bearing_ack_updates_greatest_ack_and_last_window_baseline():
    from netparse.sessions import analyze_sessions

    client, server = ("10.2.0.1", 41000), ("10.2.0.2", 443)
    packets = [
        _tcp_packet(1, 1, client, server, 100, 0, ["SYN"], 4096),
        _tcp_packet(2, 2, server, client, 500, 101, ["SYN", "ACK"], 4096),
        _tcp_packet(3, 3, client, server, 101, 501, ["ACK"], 4096),
        _tcp_packet(4, 4, server, client, 501, 101, ["ACK"], 4096, b"abcdefgh"),
        # This ACK advances the cumulative ACK but carries application data,
        # so it updates greatest-ACK/window history without being a duplicate.
        _tcp_packet(5, 5, client, server, 101, 502, ["ACK", "PSH"], 2048, b"x"),
        _tcp_packet(6, 6, client, server, 102, 502, ["ACK"], 2048),
    ]
    session = analyze_sessions(packets)[0]

    assert [event["packet"] for event in session["duplicate_ack_events"]] == [6]
    assert session["duplicate_ack_events"][0]["duplicate_reason"] == "unchanged_ack_window"



def test_sack_scoreboard_disables_inference_after_bounded_range_limit():
    from netparse.sessions import MAX_SACK_SCOREBOARD_RANGES

    existing = [(i * 2, i * 2 + 1) for i in range(MAX_SACK_SCOREBOARD_RANGES)]
    is_new, merged = _sack_information_delta(existing, [{"left": 20000, "right": 20001}])
    assert is_new is False
    assert merged is None
    # Once overflowed, the scoreboard remains disabled until the caller resets
    # it on cumulative ACK advancement.
    still_disabled, disabled = _sack_information_delta(merged, [{"left": 30000, "right": 30001}])
    assert still_disabled is False
    assert disabled is None



def test_sack_scoreboard_keeps_unacknowledged_blocks_across_ack_advancement():
    from netparse.sessions import analyze_sessions

    client, server = ("10.3.0.1", 42000), ("10.3.0.2", 443)
    permitted = [{"kind": 4, "name": "SACK Permitted", "value": True}]
    packets = [
        _tcp_packet(1, 1, client, server, 100, 0, ["SYN"], 4096, options=permitted),
        _tcp_packet(2, 2, server, client, 500, 101, ["SYN", "ACK"], 4096, options=permitted),
        _tcp_packet(3, 3, client, server, 101, 501, ["ACK"], 4096),
        _tcp_packet(4, 4, server, client, 501, 101, ["ACK"], 4096, b"x" * 300),
        _tcp_packet(5, 5, client, server, 101, 501, ["ACK"], 4096),
        _tcp_packet(6, 6, client, server, 101, 501, ["ACK"], 2048,
                    options=[{"kind": 5, "name": "SACK", "value": [
                        {"left": 701, "right": 751}
                    ]}]),
        # Cumulative ACK moves forward, but the SACK block remains above it.
        _tcp_packet(7, 7, client, server, 101, 601, ["ACK"], 2048,
                    options=[{"kind": 5, "name": "SACK", "value": [
                        {"left": 701, "right": 751}
                    ]}]),
        # Same block with a changed window is not new information.
        _tcp_packet(8, 8, client, server, 101, 601, ["ACK"], 1024,
                    options=[{"kind": 5, "name": "SACK", "value": [
                        {"left": 701, "right": 751}
                    ]}]),
        # Only the new extension should qualify as SACK duplicate-ACK evidence.
        _tcp_packet(9, 9, client, server, 101, 601, ["ACK"], 1024,
                    options=[{"kind": 5, "name": "SACK", "value": [
                        {"left": 751, "right": 801}
                    ]}]),
    ]
    session = analyze_sessions(packets)[0]
    events = session["duplicate_ack_events"]

    assert [event["packet"] for event in events] == [5, 6, 9]
    assert events[-1]["duplicate_reason"] == "new_sack_information"



def test_session_uses_previous_ack_window_even_when_previous_ack_number_was_reordered():
    from netparse.sessions import analyze_sessions

    client, server = ("10.4.0.1", 43000), ("10.4.0.2", 443)
    packets = [
        _tcp_packet(1, 1, client, server, 100, 0, ["SYN"], 4096),
        _tcp_packet(2, 2, server, client, 500, 101, ["SYN", "ACK"], 4096),
        _tcp_packet(3, 3, client, server, 101, 501, ["ACK"], 4096),
        _tcp_packet(4, 4, server, client, 501, 101, ["ACK"], 4096, b"abcdefgh"),
        # An older ACK is observed after the greatest ACK, but advertises the
        # same window. It resets the duplicate run and becomes last-ACK window
        # history; the next greatest ACK still meets RFC condition (e).
        _tcp_packet(5, 5, client, server, 101, 500, ["ACK"], 4096),
        _tcp_packet(6, 6, client, server, 101, 501, ["ACK"], 4096),
    ]
    session = analyze_sessions(packets)[0]
    assert [event["packet"] for event in session["duplicate_ack_events"]] == [6]


def test_rfc_base_predicate_allows_unchanged_zero_window_when_data_is_outstanding():
    # RFC 5681 Section 2 does not list a non-zero advertised window as a
    # requirement. Wireshark may use a stricter display heuristic.
    assert _is_duplicate_ack_base_candidate((5000, 0), 5000, 0, True, greatest_ack=5000)



def test_ack_decision_evidence_records_every_ack_frame_and_reason():
    session = _sack_test_session(
        negotiate_sack=True, repeat_sack=True, include_ack_decisions=True
    )
    decisions = {item["packet"]: item for item in session["duplicate_ack_decisions"]}

    assert set(decisions) == {2, 3, 4, 5, 6, 7}
    assert decisions[3]["reason"] == "first_ack_baseline"
    assert decisions[5]["duplicate_ack"] is True
    assert decisions[5]["reason"] == "unchanged_ack_window"
    assert decisions[6]["duplicate_ack"] is True
    assert decisions[6]["reason"] == "new_sack_information"
    assert decisions[7]["duplicate_ack"] is False
    assert decisions[7]["reason"] == "no_new_sack_information"
    assert decisions[6]["previous_window_raw"] == 4096
    assert decisions[6]["sack_negotiated"] is True
    assert decisions[6]["new_sack_information"] is True


def test_ack_decision_evidence_explains_sack_option_without_bilateral_negotiation():
    session = _sack_test_session(
        negotiate_sack=False, include_ack_decisions=True
    )
    decisions = {item["packet"]: item for item in session["duplicate_ack_decisions"]}

    assert decisions[6]["duplicate_ack"] is False
    assert decisions[6]["reason"] == "sack_not_negotiated"
    assert decisions[6]["sack_option_present"] is True
    assert decisions[6]["sack_negotiated"] is False


def test_ack_decision_evidence_explains_reordered_lower_ack_number():
    from netparse.sessions import analyze_sessions

    client, server = ("10.4.0.1", 43000), ("10.4.0.2", 443)
    packets = [
        _tcp_packet(1, 1, client, server, 100, 0, ["SYN"], 4096),
        _tcp_packet(2, 2, server, client, 500, 101, ["SYN", "ACK"], 4096),
        _tcp_packet(3, 3, client, server, 101, 501, ["ACK"], 4096),
        _tcp_packet(4, 4, server, client, 501, 101, ["ACK"], 4096, b"abcdefgh"),
        _tcp_packet(5, 5, client, server, 101, 500, ["ACK"], 4096),
        _tcp_packet(6, 6, client, server, 101, 501, ["ACK"], 4096),
    ]
    session = analyze_sessions(packets, include_ack_decisions=True)[0]
    decisions = {item["packet"]: item for item in session["duplicate_ack_decisions"]}

    assert decisions[5]["duplicate_ack"] is False
    assert decisions[5]["reason"] == "ack_below_greatest"
    assert decisions[5]["greatest_ack_before"] == 501
    assert decisions[6]["duplicate_ack"] is True
    assert decisions[6]["previous_ack"] == 500


def test_ack_decision_evidence_does_not_count_payload_bearing_ack():
    from netparse.sessions import analyze_sessions

    client, server = ("10.2.0.1", 41000), ("10.2.0.2", 443)
    packets = [
        _tcp_packet(1, 1, client, server, 100, 0, ["SYN"], 4096),
        _tcp_packet(2, 2, server, client, 500, 101, ["SYN", "ACK"], 4096),
        _tcp_packet(3, 3, client, server, 101, 501, ["ACK"], 4096),
        _tcp_packet(4, 4, server, client, 501, 101, ["ACK"], 4096, b"abcdefgh"),
        _tcp_packet(5, 5, client, server, 101, 502, ["ACK", "PSH"], 2048, b"x"),
        _tcp_packet(6, 6, client, server, 102, 502, ["ACK"], 2048),
    ]
    session = analyze_sessions(packets, include_ack_decisions=True)[0]
    decisions = {item["packet"]: item for item in session["duplicate_ack_decisions"]}

    assert decisions[5]["duplicate_ack"] is False
    assert decisions[5]["reason"] == "ack_advanced"
    assert decisions[6]["duplicate_ack"] is True
    assert decisions[6]["reason"] == "unchanged_ack_window"



def test_ack_decision_capture_is_limited_to_requested_frames_plus_np_duplicates():
    session = _sack_test_session(
        negotiate_sack=True, repeat_sack=True, include_ack_decisions={6}
    )
    # Only the TShark-selected frame is retained as a verbose decision.
    # NetParse's own duplicate event for frame 5 remains in the lightweight
    # duplicate_ack_events list and is joined separately by the parity tool.
    assert {item["packet"] for item in session["duplicate_ack_decisions"]} == {6}
    assert [item["packet"] for item in session["duplicate_ack_events"]] == [5, 6]



def test_ack_reason_prefers_unchanged_window_when_sack_is_also_new():
    session = _sack_test_session(
        negotiate_sack=True, include_ack_decisions=True, sack_window=4096
    )
    decisions = {item["packet"]: item for item in session["duplicate_ack_decisions"]}

    assert decisions[6]["new_sack_information"] is True
    assert decisions[6]["duplicate_ack"] is True
    assert decisions[6]["reason"] == "unchanged_ack_window"


def test_ack_reason_distinguishes_sack_scoreboard_overflow_from_no_new_information():
    from netparse.sessions import analyze_sessions

    client, server = ("10.5.0.1", 44000), ("10.5.0.2", 443)
    permitted = [{"kind": 4, "name": "SACK Permitted", "value": True}]
    packets = [
        _tcp_packet(1, 1, client, server, 100, 0, ["SYN"], 4096, options=permitted),
        _tcp_packet(2, 2, server, client, 500, 101, ["SYN", "ACK"], 4096, options=permitted),
        _tcp_packet(3, 3, client, server, 101, 501, ["ACK"], 4096),
        _tcp_packet(4, 4, server, client, 501, 101, ["ACK"], 4096, b"x" * 8192),
        _tcp_packet(5, 5, client, server, 101, 501, ["ACK"], 4096),
    ]
    blocks = [
        {"left": 1000 + 2 * index, "right": 1001 + 2 * index}
        for index in range(4097)
    ]
    packets.append(_tcp_packet(
        6, 6, client, server, 101, 501, ["ACK"], 2048,
        options=[{"kind": 5, "name": "SACK", "value": blocks}],
    ))
    session = analyze_sessions(packets, include_ack_decisions=True)[0]
    decisions = {item["packet"]: item for item in session["duplicate_ack_decisions"]}

    assert decisions[6]["duplicate_ack"] is False
    assert decisions[6]["reason"] == "sack_scoreboard_overflow"
    assert "TCP_SACK_SCOREBOARD_LIMIT" in session["issues"]



def test_verbose_ack_decisions_are_not_retained_by_default():
    session = _sack_test_session(negotiate_sack=True, repeat_sack=True)

    assert session["duplicate_ack_decisions"] == []
    assert [event["packet"] for event in session["duplicate_ack_events"]] == [5, 6]
