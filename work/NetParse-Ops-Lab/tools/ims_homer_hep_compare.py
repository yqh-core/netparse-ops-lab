from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any


HOMER_EXPECTED_VERSION = "11.0.367"
HEPLIFY_EXPECTED_VERSION = "2.1.2"
CONNECTED_CALL_ID = "d1b-connected-audio@example.invalid"
REGISTER_CALL_ID = "d1b-register@example.invalid"
HEP_UDP_PORT = 9060


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_numeric_query_row(output: str, expected_columns: int = 1) -> list[int]:
    """Extract one all-numeric row from Homer CLI's ASCII table output."""
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|") or not stripped.endswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) != expected_columns:
            continue
        if all(re.fullmatch(r"-?\d+", cell) for cell in cells):
            return [int(cell) for cell in cells]
    raise ValueError(
        f"Homer CLI did not return one numeric row with {expected_columns} columns"
    )


def summarize_homer_counts(
    counts: list[int],
    *,
    min_sip_call_rows: int = 6,
    min_invite_200_rows: int = 1,
    min_bye_rows: int = 1,
    min_registration_rows: int = 4,
    min_rtcp_rows: int = 1,
) -> dict[str, Any]:
    if len(counts) != 5:
        raise ValueError(f"Expected 5 Homer evidence counters, got {len(counts)}")
    sip_call_rows, invite_200_rows, bye_rows, registration_rows, rtcp_rows = counts
    checks = {
        "sip_call_rows_met": sip_call_rows >= min_sip_call_rows,
        "invite_200_rows_met": invite_200_rows >= min_invite_200_rows,
        "bye_rows_met": bye_rows >= min_bye_rows,
        "registration_rows_met": registration_rows >= min_registration_rows,
        "rtcp_rows_met": rtcp_rows >= min_rtcp_rows,
    }
    return {
        "status": "PASS" if all(checks.values()) else "DIFFERENCE_FOUND",
        "sip_call_rows": sip_call_rows,
        "invite_200_rows": invite_200_rows,
        "bye_rows": bye_rows,
        "registration_rows": registration_rows,
        "rtcp_rows": rtcp_rows,
        "acceptance": {
            "minimum_sip_call_rows": min_sip_call_rows,
            "minimum_invite_200_rows": min_invite_200_rows,
            "minimum_bye_rows": min_bye_rows,
            "minimum_registration_rows": min_registration_rows,
            "minimum_rtcp_rows": min_rtcp_rows,
            **checks,
        },
    }


def build_homer_config(work_dir: Path) -> dict[str, Any]:
    data_dir = work_dir / "data"
    return {
        "ingest": {
            "enable": True,
            "worker_count": 1,
            "queue_size": 4096,
            "udp": {
                "enable": True,
                "host": "127.0.0.1",
                "port": HEP_UDP_PORT,
                "multicore": False,
            },
            "tcp": {"enable": False, "host": "127.0.0.1", "port": 9061},
            "http": {"enable": False, "host": "127.0.0.1", "port": 9080},
            "hep": {
                "hepv2_enable": True,
                "hepv3_enable": True,
                "protobuf_enable": True,
                "deduplicate": False,
            },
            "siprec": {"enable": False},
            "vqrtcp": {"enable": False},
        },
        "storage": {
            "enable": True,
            "ducklake": {
                "catalog_type": "sqlite",
                "catalog_path": str(data_dir / "homer_catalog.sqlite"),
                "data_path": str(data_dir / "parquet"),
                "lake_name": "homer_lake",
                "batch_size": 16,
                "flush_interval_sec": 1,
                "compaction": {
                    "enable": False,
                    "retention_days": 0,
                },
                "tuning": {
                    "threads": 2,
                    "memory_limit": "1GB",
                    "temp_directory": str(data_dir / "spill"),
                },
            },
        },
        "node": {"enable": False},
        "coordinator": {"enable": False},
        "log": {
            "level": "info",
            "json": True,
            "output": ["stdout"],
        },
        "prometheus": {"enable": False},
    }


def build_heplify_replay_command(
    heplify: Path,
    input_pcap: Path,
) -> list[str]:
    return [
        str(heplify),
        "-no-config",
        "-rf", str(input_pcap),
        "-hs", f"127.0.0.1:{HEP_UDP_PORT}",
        "-rs",
        "-eof-exit",
        "-m", "SIPRTCP",
        "-l", "info",
        "-S",
    ]


def _run(
    argv: list[str],
    *,
    timeout: int,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
    )


def _wait_for_udp_listener(port: int, process: subprocess.Popen[Any], timeout: int) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("HOMER exited before its HEP UDP listener became ready")
        result = subprocess.run(
            ["ss", "-lunH"],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if result.returncode == 0 and any(
            re.search(rf":{port}\b", line) for line in result.stdout.splitlines()
        ):
            return
        time.sleep(0.5)
    raise TimeoutError(f"HOMER UDP listener :{port} did not become ready")


def _query_counts(
    homer: Path,
    config_path: Path,
    *,
    timeout: int,
    env: dict[str, str] | None = None,
) -> tuple[list[int], str]:
    call_id = CONNECTED_CALL_ID.replace("'", "''")
    register_id = REGISTER_CALL_ID.replace("'", "''")
    sql = f"""SELECT
      (SELECT COUNT(*) FROM homer_lake.hep_proto_1_call
       WHERE session_id = '{call_id}') AS sip_call_rows,
      (SELECT COUNT(*) FROM homer_lake.hep_proto_1_call
       WHERE session_id = '{call_id}'
         AND cseq_method = 'INVITE' AND response_code = '200') AS invite_200_rows,
      (SELECT COUNT(*) FROM homer_lake.hep_proto_1_call
       WHERE session_id = '{call_id}' AND cseq_method = 'BYE') AS bye_rows,
      (SELECT COUNT(*) FROM homer_lake.hep_proto_1_registration
       WHERE session_id = '{register_id}') AS registration_rows,
      (SELECT COUNT(*) FROM homer_lake.hep_proto_5_default) AS rtcp_rows"""
    result = _run(
        [
            str(homer), "cli",
            "--config-path", str(config_path),
            "--query", sql,
        ],
        timeout=timeout,
        env=env or os.environ.copy(),
    )
    combined = result.stdout + "\n" + result.stderr
    if result.returncode != 0:
        raise RuntimeError("HOMER SQL query failed: " + combined[-2500:])
    return parse_numeric_query_row(result.stdout, expected_columns=5), sql


def compare(
    *,
    homer: Path,
    heplify: Path,
    input_pcap: Path,
    manifest_path: Path,
    work_dir: Path,
    report_path: Path,
    expected_homer_version: str = HOMER_EXPECTED_VERSION,
    expected_heplify_version: str = HEPLIFY_EXPECTED_VERSION,
    timeout: int = 180,
) -> dict[str, Any]:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "schema_version": 1,
        "comparison": "HEP PCAP replay -> HOMER HEP ingest -> local DuckLake SQL query",
        "homer_expected_version": expected_homer_version,
        "heplify_expected_version": expected_heplify_version,
        "status": "ERROR",
        "input_classification": "synthetic_regression_only",
        "limitations": [
            "Validates SIP and RTCP HEP ingest/index/query; it is not a raw-PCAP frame/offset oracle.",
            "heplify's HEP output is not a substitute for NetParse's packet-level RTP sequence analysis.",
            "Synthetic regression only; not authorized field-PCAP parity or production acceptance.",
            "No payload, PCAP, database, Parquet, spool, or audio artifacts are uploaded.",
        ],
    }
    homer_process: subprocess.Popen[Any] | None = None
    homer_log_handle = None

    try:
        for required in (homer, heplify, input_pcap, manifest_path):
            if not required.is_file():
                raise FileNotFoundError(f"Required file not found: {required}")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        input_sha = sha256_file(input_pcap)
        expected_sha = str(manifest.get("combined", {}).get("sha256", ""))
        if manifest.get("classification") != "synthetic_regression_only":
            raise ValueError("Only synthetic regression corpora are accepted")
        if input_sha != expected_sha:
            raise ValueError("Input PCAP SHA-256 does not match corpus manifest")

        homer_version = _run([str(homer), "version"], timeout=timeout)
        homer_version_text = (homer_version.stdout + "\n" + homer_version.stderr).strip()
        if homer_version.returncode != 0 or expected_homer_version not in homer_version_text:
            raise RuntimeError(f"Unexpected HOMER version: {homer_version_text}")

        heplify_version = _run([str(heplify), "-version"], timeout=timeout)
        heplify_version_text = (heplify_version.stdout + "\n" + heplify_version.stderr).strip()
        if heplify_version.returncode != 0 or expected_heplify_version not in heplify_version_text:
            raise RuntimeError(f"Unexpected heplify version: {heplify_version_text}")

        config_path = work_dir / "homer.json"
        config_path.write_text(
            json.dumps(build_homer_config(work_dir), indent=2) + "\n",
            encoding="utf-8",
        )
        try:
            config_path.chmod(0o600)
        except OSError:
            pass

        env = os.environ.copy()
        env["HOME"] = str(work_dir / "home")
        Path(env["HOME"]).mkdir(parents=True, exist_ok=True)
        env["DUCKDB_EXTENSION_DIRECTORY"] = str(work_dir / "duckdb_extensions")

        install_extensions = _run(
            [str(homer), "system", "--install-extensions"],
            timeout=timeout,
            env=env,
        )
        if install_extensions.returncode != 0:
            raise RuntimeError(
                "HOMER extension initialization failed: "
                + (install_extensions.stdout + "\n" + install_extensions.stderr)[-2500:]
            )

        data_dir = work_dir / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        (data_dir / "spill").mkdir(parents=True, exist_ok=True)
        homer_log_path = work_dir / "homer-server.log"
        homer_log_handle = homer_log_path.open("w", encoding="utf-8")
        homer_process = subprocess.Popen(
            [
                str(homer), "--config-path", str(config_path),
                "--log-level", "info", "--syslog-disable",
            ],
            cwd=work_dir,
            env=env,
            stdout=homer_log_handle,
            stderr=subprocess.STDOUT,
            text=True,
        )
        _wait_for_udp_listener(HEP_UDP_PORT, homer_process, timeout=45)

        replay_command = build_heplify_replay_command(heplify, input_pcap)
        replay = _run(replay_command, timeout=timeout, env=env)
        replay_output = replay.stdout + "\n" + replay.stderr
        if replay.returncode != 0:
            raise RuntimeError("heplify PCAP-to-HEP replay failed: " + replay_output[-2500:])

        query_deadline = time.monotonic() + min(30, timeout)
        query_attempts = 0
        transient_query_failures = 0
        first_transient_query_error = None
        last_query_error = None
        counts = [0, 0, 0, 0, 0]
        query_text = ""
        while time.monotonic() < query_deadline:
            if homer_process.poll() is not None:
                raise RuntimeError("HOMER exited during HEP replay")
            query_attempts += 1
            try:
                counts, query_text = _query_counts(
                    homer, config_path, timeout=30, env=env
                )
                last_query_error = None
                if summarize_homer_counts(counts)["status"] == "PASS":
                    break
            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
                transient_query_failures += 1
                last_query_error = str(exc)
                if first_transient_query_error is None:
                    first_transient_query_error = last_query_error
            time.sleep(1)

        evidence = summarize_homer_counts(counts)
        report.update({
            "status": evidence["status"],
            "versions": {
                "homer": homer_version_text,
                "heplify": heplify_version_text,
            },
            "binaries": {
                "homer_sha256": sha256_file(homer),
                "heplify_sha256": sha256_file(heplify),
            },
            "input": {
                "filename": input_pcap.name,
                "sha256": input_sha,
                "manifest_sha256": sha256_file(manifest_path),
                "corpus_id": manifest.get("corpus_id"),
                "classification": manifest.get("classification"),
                "frame_count": manifest.get("combined", {}).get("frame_count"),
            },
            "replay": {
                "command": replay_command,
                "exit_code": replay.returncode,
                "stdout_tail": replay.stdout[-1000:],
                "stderr_tail": replay.stderr[-1000:],
            },
            "query_sql": query_text,
            "database_evidence": evidence,
            "query_polling": {
                "attempts": query_attempts,
                "transient_failure_count": transient_query_failures,
                "first_transient_error": first_transient_query_error,
                "last_error": last_query_error,
            },
        })
    except FileNotFoundError as exc:
        report.update({"status": "BLOCKED_ENVIRONMENT", "error": str(exc)})
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired, TimeoutError) as exc:
        report.update({"status": "ERROR", "error": str(exc)})
    finally:
        if homer_process is not None and homer_process.poll() is None:
            homer_process.terminate()
            try:
                homer_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                homer_process.kill()
                homer_process.wait(timeout=5)
        if homer_log_handle is not None:
            homer_log_handle.close()

    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare the D1-B synthetic PCAP with HOMER through a heplify HEP replay."
    )
    parser.add_argument("--homer", type=Path, required=True)
    parser.add_argument("--heplify", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("--timeout must be positive")

    report = compare(
        homer=args.homer,
        heplify=args.heplify,
        input_pcap=args.input,
        manifest_path=args.manifest,
        work_dir=args.work_dir,
        report_path=args.report,
        timeout=args.timeout,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
