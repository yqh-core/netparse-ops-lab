"""Differential test of the field-level engine against Wireshark/TShark.

The committed baseline was produced by TShark 4.6.6 on the bundled sample capture,
so this test runs even on machines where Wireshark is not installed. When a local
TShark is available it is replayed as well, which turns the test into a live
regression check against the reference dissector.
"""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GOLDEN = os.path.join(ROOT, "golden", "tcp_ops_lab.tshark-4.6.6.json")
SAMPLE = os.path.join(ROOT, "samples", "tcp_ops_lab.pcap")

if os.path.join(ROOT, "tools") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "tools"))


def load_golden():
    with open(GOLDEN, encoding="utf-8") as fh:
        return json.load(fh)


def collect_mismatches(ours, theirs_by_frame):
    import diff_tshark

    value_mismatches = []
    position_mismatches = []
    for packet in ours:
        theirs = theirs_by_frame.get(packet.get("index"), {})
        for diff in diff_tshark.compare(packet, theirs):
            if diff["kind"] == "value_mismatch":
                value_mismatches.append((packet.get("index"), diff))
            elif diff["kind"] == "position_mismatch":
                position_mismatches.append((packet.get("index"), diff))
    return value_mismatches, position_mismatches


def test_committed_baseline_exists_and_is_tagged():
    assert os.path.exists(GOLDEN), "the TShark baseline must be committed"
    golden = load_golden()
    assert golden["generator"], "the baseline must record which TShark build produced it"
    assert golden["packets"], "the baseline must contain packet level fields"


def test_engine_values_match_the_committed_tshark_baseline():
    import diff_tshark

    golden = load_golden()
    ours = diff_tshark.engine_packets(SAMPLE)
    theirs_by_frame = {p["frame"]: p.get("fields", {}) for p in golden["packets"]}
    value_mismatches, position_mismatches = collect_mismatches(ours, theirs_by_frame)

    assert not value_mismatches, f"value mismatches against TShark: {value_mismatches[:5]}"
    assert not position_mismatches, f"byte position mismatches against TShark: {position_mismatches[:5]}"


def test_option_layout_matches_the_reference_bytes():
    """The engine's option segmentation must reproduce Wireshark's option bytes."""
    import diff_tshark

    golden = load_golden()
    ours = diff_tshark.engine_packets(SAMPLE)
    theirs_by_frame = {p["frame"]: p.get("fields", {}) for p in golden["packets"]}
    checked = 0
    for packet in ours:
        theirs = theirs_by_frame.get(packet.get("index"), {})
        if "tcp.options" not in theirs:
            continue
        diff = diff_tshark.compare_options(packet, theirs)
        assert diff is None, f"frame {packet.get('index')}: {diff}"
        checked += 1
    assert checked, "no packet with TCP options was compared"


def test_flags_bitmask_matches_the_reference():
    import diff_tshark

    golden = load_golden()
    ours = diff_tshark.engine_packets(SAMPLE)
    theirs_by_frame = {p["frame"]: p.get("fields", {}) for p in golden["packets"]}
    checked = 0
    for packet in ours:
        theirs = theirs_by_frame.get(packet.get("index"), {})
        if "tcp.flags" not in theirs:
            continue
        ours_mask = 0
        for flag_name, bit in diff_tshark.FLAG_BITS.items():
            for field in packet.get("fields", []):
                if field.get("name") == flag_name and field.get("value"):
                    ours_mask |= bit
        their_mask = int(str(theirs["tcp.flags"]["show"]), 16)
        assert ours_mask == their_mask, (
            f"frame {packet.get('index')}: engine flags {hex(ours_mask)} vs TShark {hex(their_mask)}")
        checked += 1
    assert checked, "no TCP flags were compared"


def test_live_tshark_agrees_when_available():
    from netparse.engines.tshark import available, find_executable

    if not available():
        pytest.skip("TShark is not installed on this machine")
    import diff_tshark

    exe = find_executable()
    packets, banner = diff_tshark.run_pdml(exe, SAMPLE)
    ours = diff_tshark.engine_packets(SAMPLE)
    theirs_by_frame = {p["frame"]: p.get("fields", {}) for p in packets}
    value_mismatches, position_mismatches = collect_mismatches(ours, theirs_by_frame)

    assert not value_mismatches, f"{banner}: value mismatches {value_mismatches[:5]}"
    assert not position_mismatches, f"{banner}: position mismatches {position_mismatches[:5]}"


def test_ae_flag_is_included_in_the_tshark_flag_mask():
    import diff_tshark

    ours = {
        "fields": [{"name": "AE (Accurate ECN)", "layer": "TCP", "value": True}],
        "tcp": {"options": []},
    }
    theirs = {"tcp.flags": {"show": "0x0100"}}
    assert diff_tshark.compare(ours, theirs) == []


def test_malformed_tshark_option_blob_is_not_silently_accepted():
    import diff_tshark

    assert diff_tshark.parse_option_blob("02:04:01") is None  # option length overruns the bytes
    assert diff_tshark.parse_option_blob("02:zz") is None


def test_missing_engine_options_are_reported_as_coverage_gap():
    import diff_tshark

    result = diff_tshark.compare_options(
        {"tcp": {"options": []}, "fields": []},
        {"tcp.options": {"show": "02:04:05:b4", "pos": 54, "size": 4}},
    )
    assert result["kind"] == "coverage_only"
    assert result["detail"] == "present in TShark only"


def test_pdml_reader_flattens_nested_fields(monkeypatch):
    from types import SimpleNamespace
    import diff_tshark

    pdml = (b'<pdml><packet><proto name="frame"><field name="frame.number" show="1"/>'
            b'</proto><proto name="tcp"><field name="tcp.flags" show="0x0100">'
            b'<field name="tcp.flags.ae" show="True" value="1"/></field>'
            b'</proto></packet></pdml>')
    calls = iter([
        SimpleNamespace(returncode=0, stdout=pdml, stderr=b""),
        SimpleNamespace(returncode=0, stdout=b"TShark (Wireshark) 4.6.6\n", stderr=b""),
    ])
    monkeypatch.setattr(diff_tshark.subprocess, "run", lambda *a, **k: next(calls))

    packets, banner = diff_tshark.run_pdml("tshark", "sample.pcap")
    assert packets[0]["frame"] == 1
    assert packets[0]["fields"]["tcp.flags.ae"]["show"] == "True"
    assert "4.6.6" in banner
