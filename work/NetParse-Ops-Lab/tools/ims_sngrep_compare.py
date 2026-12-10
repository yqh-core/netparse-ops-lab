from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SNGREP_SOURCE_COMMIT = "3b5a62b27b1851784a9bd8d358828164f46d1793"
EXPECTED_SCENARIOS: dict[str, dict[str, Any]] = {
    "register-challenge-retry": {
        "call_id": "d1b-register@example.invalid",
        "markers": ["REGISTER", "401"],
    },
    "reliable-provisional-release": {
        "call_id": "d1b-early-media@example.invalid",
        "markers": ["INVITE", "183", "PRACK", "RAck"],
    },
    "cancel-invite-487": {
        "call_id": "d1b-cancel@example.invalid",
        "markers": ["CANCEL", "487"],
    },
    "forked-dialogs": {
        "call_id": "d1b-fork@example.invalid",
        "markers": ["callee-a", "callee-b"],
    },
    "multi-media-rtp-rtcp": {
        "call_id": "d1b-media@example.invalid",
        "markers": [],
    },
    "connected-audio-media": {
        "call_id": "d1b-connected-audio@example.invalid",
        "markers": ["INVITE", "180", "ACK", "BYE"],
    },
}
ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def summarize_sngrep_export(export_text: str) -> dict[str, Any]:
    """Compare only SIP call/message evidence that sngrep is designed to show."""
    clean = ANSI_ESCAPE.sub("", export_text)
    folded = clean.casefold()
    scenarios: dict[str, dict[str, Any]] = {}
    for scenario, expected in EXPECTED_SCENARIOS.items():
        missing = [
            marker for marker in expected["markers"]
            if marker.casefold() not in folded
        ]
        call_present = expected["call_id"].casefold() in folded
        scenarios[scenario] = {
            "call_id": expected["call_id"],
            "call_id_present": call_present,
            "required_markers": expected["markers"],
            "missing_markers": missing,
            "matched": call_present and not missing,
        }

    status_codes = sorted({
        int(value)
        for value in re.findall(r"SIP/2\.0\s+(\d{3})\b", clean, flags=re.IGNORECASE)
    })
    methods = sorted({
        value.upper()
        for value in re.findall(
            r"(?m)^\s*([A-Z][A-Z0-9_.-]{1,15})\s+\S+\s+SIP/2\.0\s*$",
            clean,
        )
    })
    return {
        "status": "PASS" if all(item["matched"] for item in scenarios.values()) else "DIFFERENCE_FOUND",
        "scenario_results": scenarios,
        "observed_status_codes": status_codes,
        "observed_request_methods": methods,
        "export_bytes": len(export_text.encode("utf-8")),
    }


def _run(argv: list[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def compare(
    *,
    sngrep: str,
    input_pcap: Path,
    manifest_path: Path,
    text_output: Path,
    report_path: Path,
    expected_version: str,
    timeout: int,
) -> dict[str, Any]:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    text_output.parent.mkdir(parents=True, exist_ok=True)
    evidence: dict[str, Any] = {
        "schema_version": 1,
        "tool": "sngrep",
        "tool_role": "offline SIP call/Dialog and message-flow comparison",
        "source_commit": SNGREP_SOURCE_COMMIT,
        "expected_version": expected_version,
        "status": "ERROR",
    }

    try:
        executable = shutil.which(sngrep) if Path(sngrep).parent == Path(".") else sngrep
        if not executable or (Path(executable).parent != Path(".") and not Path(executable).exists()):
            raise FileNotFoundError(f"sngrep executable not found: {sngrep}")
        if not input_pcap.is_file():
            raise FileNotFoundError(f"input PCAP not found: {input_pcap}")
        if not manifest_path.is_file():
            raise FileNotFoundError(f"corpus manifest not found: {manifest_path}")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        actual_input_sha = sha256_file(input_pcap)
        expected_input_sha = str(manifest.get("combined", {}).get("sha256", ""))
        if manifest.get("classification") != "synthetic_regression_only":
            raise ValueError("D1-B sngrep comparison accepts only the synthetic regression corpus")
        if actual_input_sha != expected_input_sha:
            raise ValueError("Input PCAP SHA-256 does not match the corpus manifest")

        version_result = _run([executable, "-V"], timeout=timeout)
        version_text = (version_result.stdout + "\n" + version_result.stderr).strip()
        if version_result.returncode != 0:
            raise RuntimeError(f"sngrep -V exited {version_result.returncode}: {version_text}")
        if expected_version not in version_text:
            raise RuntimeError(
                f"Expected sngrep {expected_version}, got version output: {version_text}"
            )

        command = [
            executable,
            "-F",
            "-I",
            str(input_pcap),
            "-N",
            "-T",
            str(text_output),
        ]
        started = time.monotonic()
        result = _run(command, timeout=timeout)
        elapsed = time.monotonic() - started
        if result.returncode != 0:
            raise RuntimeError(
                f"sngrep offline export exited {result.returncode}: "
                f"{(result.stderr or result.stdout).strip()}"
            )
        if not text_output.is_file() or text_output.stat().st_size == 0:
            raise RuntimeError("sngrep did not create a non-empty -T text export")

        export_text = text_output.read_text(encoding="utf-8", errors="replace")
        comparison = summarize_sngrep_export(export_text)
        evidence.update({
            "status": comparison["status"],
            "version_output": version_text,
            "input": {
                "filename": input_pcap.name,
                "sha256": actual_input_sha,
                "corpus_id": manifest.get("corpus_id"),
                "classification": manifest.get("classification"),
                "frame_count": manifest.get("combined", {}).get("frame_count"),
            },
            "manifest_sha256": sha256_file(manifest_path),
            "command": command,
            "exit_code": result.returncode,
            "elapsed_seconds": round(elapsed, 6),
            "text_export": {
                "filename": text_output.name,
                "sha256": sha256_file(text_output),
                "bytes": text_output.stat().st_size,
            },
            "comparison": comparison,
            "limitations": [
                "SIP call/Dialog and message-flow evidence only; this is not a frame/field/byte-offset oracle.",
                "This does not validate RTP/RTCP media quality, SCTP/Diameter, capture-point completeness or field-PCAP parity.",
                "The source binary is built ephemerally from the pinned upstream commit and is not bundled or redistributed by NetParse.",
            ],
            "stdout": result.stdout[-2000:],
            "stderr": result.stderr[-2000:],
        })
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        evidence["error"] = str(exc)
        evidence["status"] = "BLOCKED_ENVIRONMENT" if isinstance(exc, FileNotFoundError) else "ERROR"

    report_path.write_text(
        json.dumps(evidence, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return evidence


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run a role-bounded sngrep offline comparison against the D1-B synthetic corpus."
    )
    parser.add_argument("--sngrep", default="sngrep", help="Path or executable name")
    parser.add_argument("--input", type=Path, required=True, help="Combined D1-B PCAP")
    parser.add_argument("--manifest", type=Path, required=True, help="D1-B corpus manifest.json")
    parser.add_argument("--text-output", type=Path, required=True, help="sngrep -T text export path")
    parser.add_argument("--report", type=Path, required=True, help="JSON evidence report path")
    parser.add_argument("--expected-version", default="1.10.0")
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()

    if args.timeout < 1:
        parser.error("--timeout must be positive")
    evidence = compare(
        sngrep=args.sngrep,
        input_pcap=args.input,
        manifest_path=args.manifest,
        text_output=args.text_output,
        report_path=args.report,
        expected_version=args.expected_version,
        timeout=args.timeout,
    )
    print(json.dumps(evidence, indent=2, ensure_ascii=False))
    return 0 if evidence["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
