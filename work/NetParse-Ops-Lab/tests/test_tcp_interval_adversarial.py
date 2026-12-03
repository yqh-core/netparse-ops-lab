"""Adversarial interval input semantics, frozen before index optimization."""
import random

import pytest

from netparse.stream import analyze_direction, analyze_direction_diagnostics


def _segments(order,payload_bytes=16,stride=None):
    stride=payload_bytes if stride is None else stride
    base_rank,base_seq=order[0],1_000_001
    return [{"index":i+1,"seq":(base_seq+(rank-base_rank)*stride)%(1<<32),
             "timestamp":float(i+1),"flags":[],
             "data":bytes([rank%251+1])*payload_bytes,"length":payload_bytes}
            for i,rank in enumerate(order)]


def test_reverse_disjoint_segments_keep_all_bytes_and_report_out_of_order():
    count=128
    ordered=_segments(list(range(count)))
    reverse=_segments(list(reversed(range(count))))
    fo=analyze_direction("test",ordered,None)
    fr=analyze_direction("test",reverse,None)
    do=analyze_direction_diagnostics("test",ordered,None)
    dr=analyze_direction_diagnostics("test",reverse,None)
    expected=count*16
    assert fo["unique_bytes"]==fr["unique_bytes"]==expected
    assert do["unique_bytes"]==dr["unique_bytes"]==expected
    assert fr["out_of_order_packets"]==list(range(2,count+1))
    assert dr["out_of_order_packets"]==list(range(2,count+1))
    assert fr["gap_regions_total"]==dr["gap_regions_total"]==0


def test_sparse_reverse_ranges_preserve_gap_count_in_both_modes():
    count=48
    segments=_segments(list(reversed(range(count))),stride=64)
    full=analyze_direction("test",segments,None)
    diag=analyze_direction_diagnostics("test",segments,None)
    assert full["unique_bytes"]==diag["unique_bytes"]==count*16
    assert full["gap_regions_total"]==diag["gap_regions_total"]==count-1
    assert full["gap_bytes_total"]==diag["gap_bytes_total"]


def test_overlap_heavy_corpus_preserves_overlap_geometry_and_content_mode():
    count=64
    segments=_segments(list(range(count)),stride=8)
    full=analyze_direction("test",segments,None)
    diag=analyze_direction_diagnostics("test",segments,None)
    assert full["overlap_regions_total"]==diag["overlap_regions_total"]>0
    assert full["overlapping_bytes"]==diag["overlapping_bytes"]
    assert full["conflicting_bytes"]>0
    assert diag["conflicting_bytes"] is None
    assert diag["overlap_content_status"]=="not_checked"
    assert full["unique_bytes"]==diag["unique_bytes"]


@pytest.mark.parametrize("pattern", ["reverse_disjoint", "random_shuffle", "sparse_ranges", "overlap_heavy"])
def test_sortedcontainers_candidate_preserves_exact_full_and_diagnostics_semantics(pattern):
    pytest.importorskip("sortedcontainers")
    count = 128
    order = list(range(count))
    stride = 16
    if pattern == "reverse_disjoint":
        order.reverse()
    elif pattern == "random_shuffle":
        random.Random(20261202).shuffle(order)
    elif pattern == "sparse_ranges":
        order.reverse()
        stride = 64
    elif pattern == "overlap_heavy":
        stride = 8
    segments = _segments(order, stride=stride)

    list_full = analyze_direction("candidate-parity", segments, None)
    candidate_full = analyze_direction(
        "candidate-parity", segments, None, interval_index="sortedcontainers"
    )
    list_diagnostics = analyze_direction_diagnostics("candidate-parity", segments, None)
    candidate_diagnostics = analyze_direction_diagnostics(
        "candidate-parity", segments, None, interval_index="sortedcontainers"
    )

    assert candidate_full == list_full
    assert candidate_diagnostics == list_diagnostics
