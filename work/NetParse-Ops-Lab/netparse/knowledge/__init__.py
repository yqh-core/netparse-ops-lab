from __future__ import annotations

import json
from functools import lru_cache
from importlib.resources import files
from typing import Any


@lru_cache(maxsize=1)
def get_ims_rule_catalog() -> dict[str, Any]:
    """Load the packaged, versioned IMS knowledge catalog without external dependencies."""
    resource = files(__package__).joinpath("ims_rules_v1.json")
    return json.loads(resource.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _diagnostic_rule_index() -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    catalog = get_ims_rule_catalog()
    exact: dict[str, dict[str, Any]] = {}
    prefixes: list[dict[str, Any]] = []
    for rule in catalog.get("rules", []):
        for code in rule.get("diagnostic_codes", []):
            exact[str(code)] = rule
        if rule.get("code_prefixes"):
            prefixes.append(rule)
    prefixes.sort(
        key=lambda item: max((len(p) for p in item.get("code_prefixes", [])), default=0),
        reverse=True,
    )
    return exact, prefixes


def enrich_communication_diagnostics(
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Attach rule identity and impact/evidence assessment without changing legacy fields.

    The existing severity field remains a technical alert level for backward
    compatibility. Business impact severity and evidence completeness stay
    explicitly unknown unless separate service-impact/capture-coverage evidence
    is available.
    """
    catalog = get_ims_rule_catalog()
    exact, prefixes = _diagnostic_rule_index()
    result: list[dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        code = str(finding.get("code") or "")
        rule = exact.get(code)
        if rule is None:
            rule = next(
                (
                    candidate
                    for candidate in prefixes
                    if any(code.startswith(prefix) for prefix in candidate.get("code_prefixes", []))
                ),
                None,
            )
        enriched = dict(finding)
        if rule is not None:
            enriched["rule_id"] = rule["id"]
            enriched["rule_version"] = rule.get("version", 1)
            enriched["knowledge"] = {
                "catalog_id": catalog.get("catalog_id"),
                "catalog_version": catalog.get("catalog_version"),
                "rule_id": rule["id"],
                "rule_version": rule.get("version", 1),
                "status": rule.get("status", "planned"),
                "validation_status": rule.get("validation_status", "not_implemented"),
                "stage": rule.get("stage"),
                "protocols": rule.get("protocols", []),
                "applicability": rule.get("applicability"),
                "finding_basis": "derived_from_observed_protocol_facts",
                "business_impact_severity": "unknown",
                "technical_alert_level": finding.get("severity", "unknown"),
                "diagnostic_confidence": finding.get("confidence", "unknown"),
                "evidence_completeness": "unknown",
                "next_checks": rule.get("next_checks", []),
                "false_positive_limits": rule.get("false_positive_limits", []),
                "standards": rule.get("standards", []),
            }
        result.append(enriched)
    return result
