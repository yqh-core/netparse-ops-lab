"""Regression tests for RFC 5681 base duplicate-ACK evidence."""
from __future__ import annotations

from netparse.sessions import (
    _is_duplicate_ack_base_candidate,
    _sack_information_delta,
)


def test_ack_and_advertised_window_match_with_outstanding_data():
    assert _is_duplicate_ack_base_candidate((5000, 4096), 5000, 4096, True)


def test_segment_sequence_number_is_not_part_of_the_base_predicate():
    # SEG.SEQ is intentionally not an argument: RFC 5681 §2 does not list it
    # among the base duplicate-ACK conditions.
    assert _is_duplicate_ack_base_candidate((5000, 4096), 5000, 4096, True)


def test_window_change_is_not_duplicate_ack_without_new_sack_evidence():
    assert not _is_duplicate_ack_base_candidate((5000, 4096), 5000, 2048, True)


def test_advancing_ack_is_not_duplicate_ack():
    assert not _is_duplicate_ack_base_candidate((5000, 4096), 6000, 4096, True)


def test_no_outstanding_peer_data_is_not_duplicate_ack():
    assert not _is_duplicate_ack_base_candidate((5000, 4096), 5000, 4096, False)


def test_first_ack_has_no_previous_ack_window_to_compare():
    assert not _is_duplicate_ack_base_candidate(None, 5000, 4096, True)



def test_new_sack_information_allows_duplicate_ack_when_window_changes():
    assert _is_duplicate_ack_base_candidate(
        (5000, 4096), 5000, 2048, True, new_sack_information=True
    )


def test_window_change_without_new_sack_information_is_not_duplicate_ack():
    assert not _is_duplicate_ack_base_candidate(
        (5000, 4096), 5000, 2048, True, new_sack_information=False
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
    is_new, seen = _sack_information_delta([], blocks)
    assert is_new is True
    assert seen == [(0, 16), (0xfffffff0, 1 << 32)]
    repeated, _ = _sack_information_delta(seen, blocks)
    assert repeated is False


def test_empty_or_ambiguous_sack_blocks_are_ignored():
    invalid = [
        {"left": 100, "right": 100},
        {"left": 100, "right": (100 + (1 << 31)) & 0xffffffff},
        {"left": "bad", "right": 120},
    ]
    is_new, seen = _sack_information_delta([], invalid)
    assert is_new is False
    assert seen == []
