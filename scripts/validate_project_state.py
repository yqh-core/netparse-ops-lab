#!/usr/bin/env python3
"""Validate the repository's canonical project state and required handoff files."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATE_FILE = ROOT / "PROJECT_STATE.json"


def fail(message: str) -> None:
    print("FAIL: " + message, file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    if not STATE_FILE.is_file():
        fail("PROJECT_STATE.json is missing")
    try:
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail("PROJECT_STATE.json cannot be read: " + str(exc))

    required_state = (
        "schema_version", "project", "baseline", "product_strategy",
        "execution", "project_controls", "session_policy",
    )
    missing = [key for key in required_state if key not in state]
    if missing:
        fail("missing top-level state keys: " + ", ".join(missing))
    if state["project"].get("repository") != "yqh-core/netparse-ops-lab":
        fail("project.repository does not match the canonical repository")

    active_source = ROOT / state["baseline"].get("active_source_path", "")
    release_source = ROOT / state["baseline"].get("release_source_snapshot", "")
    required_source_entries = (
        "pyproject.toml", "netparse", "tests",
        "golden/tcp_ops_lab.tshark-4.6.6.json", "samples/tcp_ops_lab.pcap",
    )
    if not active_source.is_dir():
        fail("active source path does not exist: " + str(active_source))
    if not release_source.is_dir():
        fail("release source snapshot does not exist: " + str(release_source))
    for relative in required_source_entries:
        if not (active_source / relative).exists():
            fail("active source is missing: " + relative)

    required_docs = (
        "README.md", "docs/README.md", "docs/11_长期研发总控台.md",
        "docs/12_开发架构与模块边界.md",
        "docs/13_研发工作流与每次会话 GitHub 同步协议.md",
        "docs/14_成熟项目研究与竞品对标方法.md",
        "docs/15_新会话启动指令.md", "docs/16_安全与语料隐私治理.md",
        "docs/conversations/README.md", "scripts/validate_project_state.py",
    )
    missing_docs = [path for path in required_docs if not (ROOT / path).is_file()]
    if missing_docs:
        fail("required project files are missing: " + ", ".join(missing_docs))

    work_package = state["execution"].get("current_work_package")
    packages = state["execution"].get("active_work_packages", [])
    ids = {item.get("id") for item in packages}
    if not work_package or work_package not in ids:
        fail("current_work_package does not exist in active_work_packages")

    print("PASS: PROJECT_STATE.json is valid")
    print("PASS: active source = " + str(active_source.relative_to(ROOT)))
    print("PASS: release source snapshot = " + str(release_source.relative_to(ROOT)))
    print("PASS: required project documents = " + str(len(required_docs)))
    print("PASS: current work package = " + str(work_package))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
