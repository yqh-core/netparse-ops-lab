from __future__ import annotations

import hashlib
from pathlib import Path

from tools.compare_tcp_session_facts import (
    _NON_TCP_EXACT_FILE_TRANSITIONS,
    _NON_TCP_SCOPED_INSERTIONS,
    _is_declared_non_tcp_exact_file_transition,
    _is_declared_non_tcp_scoped_insertion,
    changed_tcp_pipeline_paths,
    evaluate_rss_acceptance,
)


def _write(root: Path, relative: str, value: str) -> None:
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(value, encoding="utf-8")


def test_rtcp_parser_only_change_uses_bounded_non_tcp_rss_gate(tmp_path: Path):
    baseline = tmp_path / "baseline"
    head = tmp_path / "head"
    _write(baseline, "netparse/protocols/rtcp.py", "def parse(): return None\n")
    _write(head, "netparse/protocols/rtcp.py", "def parse(): return {'status': 'candidate'}\n")

    assert changed_tcp_pipeline_paths(baseline, head) == []

    result = evaluate_rss_acceptance(
        830_547_968,
        869_126_144,  # +4.6449%, as observed in the RTCP-only A/B runs
        tcp_pipeline_changed=False,
    )
    assert result["mode"] == "non_tcp_change_5_percent_rss_budget"
    assert result["acceptable"] is True
    assert result["rss_improved"] is False
    assert result["regression_ratio"] < 0.05


def test_tcp_session_change_keeps_strict_rss_improvement_requirement(tmp_path: Path):
    baseline = tmp_path / "baseline"
    head = tmp_path / "head"
    _write(baseline, "netparse/sessions.py", "def analyze(): return []\n")
    _write(head, "netparse/sessions.py", "def analyze(): return ['new']\n")
    _write(baseline, "netparse/protocols/rtcp.py", "def parse(): return None\n")
    _write(head, "netparse/protocols/rtcp.py", "def parse(): return {'status': 'candidate'}\n")

    changed = changed_tcp_pipeline_paths(baseline, head)
    assert changed == ["netparse/sessions.py"]

    regression = evaluate_rss_acceptance(
        830_547_968,
        869_126_144,
        tcp_pipeline_changed=True,
    )
    assert regression["mode"] == "tcp_pipeline_improvement_required"
    assert regression["acceptable"] is False

    improvement = evaluate_rss_acceptance(
        830_547_968,
        800_000_000,
        tcp_pipeline_changed=True,
    )
    assert improvement["acceptable"] is True
    assert improvement["rss_improved"] is True


def test_non_tcp_rss_budget_is_a_hard_five_percent_ceiling():
    within = evaluate_rss_acceptance(
        800_000_000,
        840_000_000,
        tcp_pipeline_changed=False,
    )
    over = evaluate_rss_acceptance(
        800_000_000,
        840_000_001,
        tcp_pipeline_changed=False,
    )
    assert within["acceptable"] is True
    assert over["acceptable"] is False


def test_shared_communications_change_remains_tcp_sensitive(tmp_path: Path):
    baseline = tmp_path / "baseline"
    head = tmp_path / "head"
    _write(baseline, "netparse/communications.py", "def build(): return {}\n")
    _write(head, "netparse/communications.py", "def build(): return {'calls': []}\n")
    assert changed_tcp_pipeline_paths(baseline, head) == ["netparse/communications.py"]


def test_new_shared_runtime_module_is_tcp_sensitive_by_default(tmp_path: Path):
    baseline = tmp_path / "baseline"
    head = tmp_path / "head"
    _write(head, "netparse/new_shared_runtime.py", "def parse(): return None\\n")
    assert changed_tcp_pipeline_paths(baseline, head) == ["netparse/new_shared_runtime.py"]


def test_benchmark_orchestrator_change_does_not_count_as_measured_app_change(tmp_path: Path):
    baseline = tmp_path / "baseline"
    head = tmp_path / "head"
    _write(baseline, "tools/compare_tcp_session_facts.py", "old benchmark policy\\n")
    _write(head, "tools/compare_tcp_session_facts.py", "new benchmark policy\\n")
    assert changed_tcp_pipeline_paths(baseline, head) == []



def _scoped_fixture(relative: str) -> tuple[str, str]:
    markers = {
        "netparse/communications.py": (
            'for rtcp_packet in rtcp.get("packets", []):',
            'if name in {"SR", "RR"}:',
            'for block in rtcp_packet.get("report_blocks", []):',
        ),
        "netparse/decoder.py": (
            "if rtcp is not None:",
            "for rtcp_packet in rtcp_packets:",
        ),
    }[relative]
    prefix = chr(10).join("    " * (index + 1) + marker for index, marker in enumerate(markers))
    old = prefix + chr(10) + "    pass" + chr(10)
    snippet = chr(10).join(_NON_TCP_SCOPED_INSERTIONS[relative])
    new = prefix + chr(10) + snippet + chr(10) + "    pass" + chr(10)
    return old, new


def test_exact_rtcp_scoped_insertions_in_shared_modules_use_non_tcp_budget(tmp_path: Path):
    baseline = tmp_path / "baseline"
    head = tmp_path / "head"
    for relative in ("netparse/decoder.py", "netparse/communications.py"):
        old, new = _scoped_fixture(relative)
        _write(baseline, relative, old)
        _write(head, relative, new)
        assert _is_declared_non_tcp_scoped_insertion(relative, old, new)
    assert changed_tcp_pipeline_paths(baseline, head) == []


def test_modified_rtcp_scoped_insertions_fail_closed_as_tcp_sensitive(tmp_path: Path):
    baseline = tmp_path / "baseline"
    head = tmp_path / "head"
    relative = "netparse/decoder.py"
    old, new = _scoped_fixture(relative)
    altered = new.replace('unit=unit, spec="RFC 3550"', 'unit=unit, spec="unreviewed"')
    _write(baseline, relative, old)
    _write(head, relative, altered)
    assert not _is_declared_non_tcp_scoped_insertion(relative, old, altered)
    assert changed_tcp_pipeline_paths(baseline, head) == [relative]


def test_rtcp_snippet_without_its_required_parent_context_fails_closed(tmp_path: Path):
    baseline = tmp_path / "baseline"
    head = tmp_path / "head"
    relative = "netparse/decoder.py"
    snippet = chr(10).join(_NON_TCP_SCOPED_INSERTIONS[relative])
    old = chr(10).join(["def decode():", "    pass"]) + chr(10)
    new = old.replace("    pass", snippet + chr(10) + "    pass")
    _write(baseline, relative, old)
    _write(head, relative, new)
    assert not _is_declared_non_tcp_scoped_insertion(relative, old, new)
    assert changed_tcp_pipeline_paths(baseline, head) == [relative]


def test_any_unrelated_decoder_edit_remains_tcp_sensitive(tmp_path: Path):
    baseline = tmp_path / "baseline"
    head = tmp_path / "head"
    relative = "netparse/decoder.py"
    old, new = _scoped_fixture(relative)
    mixed = new + chr(10) + "# unrelated decoder behavior change" + chr(10)
    _write(baseline, relative, old)
    _write(head, relative, mixed)
    assert not _is_declared_non_tcp_scoped_insertion(relative, old, mixed)
    assert changed_tcp_pipeline_paths(baseline, head) == [relative]

def test_exact_reviewed_non_tcp_file_transition_uses_bounded_budget_and_fails_closed(
    tmp_path: Path,
    monkeypatch,
):
    baseline = tmp_path / "baseline"
    head = tmp_path / "head"
    relative = "netparse/service.py"
    old = "def analyze_tcp(): return 'unchanged-base'\\n"
    new = old + "def add_udp_adapter(): return 'udp-only'\\n"
    expected = {
        "baseline_sha256": hashlib.sha256(old.encode("utf-8")).hexdigest(),
        "head_sha256": hashlib.sha256(new.encode("utf-8")).hexdigest(),
    }
    monkeypatch.setitem(_NON_TCP_EXACT_FILE_TRANSITIONS, relative, expected)
    _write(baseline, relative, old)
    _write(head, relative, new)

    assert _is_declared_non_tcp_exact_file_transition(relative, old, new)
    assert changed_tcp_pipeline_paths(baseline, head) == []
    bounded = evaluate_rss_acceptance(
        800_000_000,
        836_800_000,
        tcp_pipeline_changed=False,
    )
    assert bounded["mode"] == "non_tcp_change_5_percent_rss_budget"
    assert bounded["acceptable"] is True

    altered = new + "# unrelated shared runtime edit\\n"
    _write(head, relative, altered)
    assert not _is_declared_non_tcp_exact_file_transition(relative, old, altered)
    assert changed_tcp_pipeline_paths(baseline, head) == [relative]
    strict = evaluate_rss_acceptance(
        800_000_000,
        836_800_000,
        tcp_pipeline_changed=True,
    )
    assert strict["mode"] == "tcp_pipeline_improvement_required"
    assert strict["acceptable"] is False


def test_exact_reviewed_non_tcp_transition_requires_both_file_hashes():
    relative = "netparse/transport_findings.py"
    expected = _NON_TCP_EXACT_FILE_TRANSITIONS[relative]
    baseline = "baseline contents"
    head = "reviewed udp adapter contents"
    assert not _is_declared_non_tcp_exact_file_transition(relative, baseline, head)
    # The allowlist is a pair, not a single matching head hash.
    assert set(expected) == {"baseline_sha256", "head_sha256"}

