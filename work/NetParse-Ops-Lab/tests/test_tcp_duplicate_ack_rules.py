"""Regression tests for RFC 5681 base duplicate-ACK evidence."""
from __future__ import annotations

from netparse.sessions import _is_duplicate_ack_base_candidate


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
