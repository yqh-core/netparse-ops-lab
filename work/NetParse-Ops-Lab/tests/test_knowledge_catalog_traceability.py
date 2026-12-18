"""Traceability and ownership checks for the wired-dispatch troubleshooting KB."""
from __future__ import annotations

import ast
from pathlib import Path

from netparse.knowledge import get_ims_rule_catalog


REQUIRED_COVERAGE = {
    "positive",
    "negative",
    "unknown",
    "partial_capture",
    "wrong_direction",
}


def _test_definitions(test_root: Path) -> dict[str, set[str]]:
    definitions: dict[str, set[str]] = {}
    for path in sorted(test_root.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        definitions["tests/" + path.relative_to(test_root).as_posix()] = {
            node.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name.startswith("test_")
        }
    return definitions


def test_active_knowledge_rules_have_real_test_and_synthetic_case_references():
    catalog = get_ims_rule_catalog()
    assert catalog["catalog_version"] == "1.10.0"
    policy = catalog["traceability_policy"]
    assert set(policy["required_coverage_categories"]) == REQUIRED_COVERAGE

    test_root = Path(__file__).parent
    definitions = _test_definitions(test_root)
    active_rules = [rule for rule in catalog["rules"] if rule["status"] == "active"]
    assert len(active_rules) == 14

    seen_case_ids: set[str] = set()
    catalog_coverage: set[str] = set()
    for rule in active_rules:
        test_case_ids = rule.get("test_case_ids")
        source_cases = rule.get("synthetic_source_cases")
        assert isinstance(test_case_ids, list) and test_case_ids, rule["id"]
        assert isinstance(source_cases, list) and len(source_cases) >= 2, rule["id"]
        assert rule["traceability_status"] == "MAPPED_TO_SYNTHETIC_REGRESSION_CASES"
        assert rule["validation_status"] == "synthetic_regression_only"

        case_test_ids = []
        rule_coverage = set()
        for case in source_cases:
            case_id = case["case_id"]
            assert case_id not in seen_case_ids, f"duplicate synthetic source case: {case_id}"
            seen_case_ids.add(case_id)
            assert case["coverage_type"] in REQUIRED_COVERAGE
            rule_coverage.add(case["coverage_type"])
            catalog_coverage.add(case["coverage_type"])
            test_file = case["test_file"]
            test_case_id = case["test_case_id"]
            assert test_file in definitions, f"{rule['id']} references missing test file {test_file}"
            assert test_case_id in definitions[test_file], (
                f"{rule['id']} references missing test {test_file}::{test_case_id}"
            )
            case_test_ids.append(test_case_id)
        assert set(test_case_ids) == set(case_test_ids), rule["id"]
        expected_gaps = REQUIRED_COVERAGE - rule_coverage
        assert set(rule["coverage_gaps"]) == expected_gaps, rule["id"]

    assert catalog_coverage == REQUIRED_COVERAGE


def test_active_rule_code_resolution_is_unique_and_uses_exact_then_longest_prefix():
    catalog = get_ims_rule_catalog()
    exact_owners: dict[str, str] = {}
    prefix_owners: dict[str, str] = {}
    for rule in catalog["rules"]:
        for code in rule.get("diagnostic_codes", []):
            assert code not in exact_owners, f"duplicate exact code {code}"
            exact_owners[code] = rule["id"]
        for prefix in rule.get("code_prefixes", []):
            assert prefix not in prefix_owners, f"duplicate prefix {prefix}"
            prefix_owners[prefix] = rule["id"]

    for code, exact_owner in exact_owners.items():
        matching_prefix_owners = {
            owner for prefix, owner in prefix_owners.items() if code.startswith(prefix)
        }
        assert not matching_prefix_owners or matching_prefix_owners == {exact_owner}

    def resolve(code: str) -> str | None:
        if code in exact_owners:
            return exact_owners[code]
        matches = [
            (len(prefix), owner)
            for prefix, owner in prefix_owners.items()
            if code.startswith(prefix)
        ]
        if not matches:
            return None
        longest = max(length for length, _ in matches)
        winners = {owner for length, owner in matches if length == longest}
        assert len(winners) == 1, f"ambiguous prefix owners for {code}: {winners}"
        return next(iter(winners))

    assert resolve("IMS_CALL_SIP_TCP_SEQUENCE_GAP") == "TCP-STREAM-001"
    assert resolve("IMS_SCTP_DATA_TSN_GAP") == "SCTP-REASS-001"
    assert resolve("IMS_DIAMETER_MESSAGE_INVALID_DIAMETER_USER_MESSAGE") == "SCTP-DIA-001"
    assert resolve("IMS_CALL_SIP_TCPX_SEQUENCE_GAP") is None
    assert resolve("IMS_SCTP_DATAX_TSN_GAP") is None
    assert resolve("IMS_DIAMETER_MESSAGE_NOT_A_REGISTERED_CODE") is None
