from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_single_count(text: str) -> int:
    """Parse a CLI query that returns a single integer count."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or not lines[-1].isdigit():
        raise ValueError(f"Expected a single integer count, got: {text!r}")
    return int(lines[-1])


def summarize_database(
    aggregate_output: str,
    rtp_count_output: str,
    cdr_rows_output: str,
    min_cdr_count: int = 2,
    min_rtp_stream_rows: int = 1,
) -> dict[str, Any]:
    aggregate_rows = list(csv.reader(aggregate_output.splitlines(), delimiter="\t"))
    if not aggregate_rows or len(aggregate_rows[-1]) != 3:
        raise ValueError(f"Unexpected CDR aggregate output: {aggregate_output!r}")
    cdr_count, connected_calls, rtcp_nonzero_rows = (
        int(value) for value in aggregate_rows[-1]
    )

    rtp_lines = [line.strip() for line in rtp_count_output.splitlines() if line.strip()]
    if not rtp_lines or not rtp_lines[-1].isdigit():
        raise ValueError(f"Unexpected RTP stream count: {rtp_count_output!r}")
    rtp_stream_rows = int(rtp_lines[-1])

    rows = list(csv.reader(cdr_rows_output.splitlines(), delimiter="\t"))
    cdr_rows = []
    for row in rows:
        if len(row) != 9:
            raise ValueError(f"Unexpected CDR row width {len(row)}: {row!r}")
        cdr_rows.append({
            "id": int(row[0]),
            "call_id_basename": row[1],
            "caller": row[2],
            "called": row[3],
            "duration_seconds": float(row[4]),
            "connected_seconds": float(row[5]),
            "bye_code": int(row[6]),
            "a_rtcp_loss": int(row[7]),
            "b_rtcp_loss": int(row[8]),
        })

    cdr_met = cdr_count >= min_cdr_count
    rtp_met = rtp_stream_rows >= min_rtp_stream_rows
    return {
        "status": "PASS" if cdr_met and rtp_met else "DIFFERENCE_FOUND",
        "cdr_count": cdr_count,
        "connected_calls": connected_calls,
        "rtcp_nonzero_rows": rtcp_nonzero_rows,
        "rtp_stream_rows": rtp_stream_rows,
        "cdr_rows": cdr_rows,
        "acceptance": {
            "minimum_cdr_count": min_cdr_count,
            "minimum_rtp_stream_rows": min_rtp_stream_rows,
            "cdr_count_met": cdr_met,
            "rtp_stream_count_met": rtp_met,
        },
    }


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



def build_schema_command(binary: Path, config_path: Path) -> list[str]:
    """Initialize VoIPmonitor's database schema before any offline PCAP read."""
    return [
        str(binary),
        "--config-file", str(config_path),
        "--update-schema",
    ]


def build_offline_command(
    binary: Path,
    config_path: Path,
    input_pcap: Path,
) -> list[str]:
    """Run the documented foreground single-PCAP reprocess command."""
    return [
        str(binary),
        "--config-file", str(config_path),
        "-k",
        "-r", str(input_pcap),
    ]


def _query(
    mysql: str,
    *,
    host: str,
    port: int,
    user: str,
    database: str,
    password: str,
    sql: str,
    timeout: int,
) -> str:
    env = os.environ.copy()
    env["MYSQL_PWD"] = password
    result = _run(
        [
            mysql, "--skip-ssl", "--batch", "--raw", "--skip-column-names",
            "--host", host, "--port", str(port), "--user", user,
            "--database", database, "--execute", sql,
        ],
        timeout=timeout,
        env=env,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout).strip())
    return result.stdout


def compare(
    *,
    binary: Path,
    archive: Path,
    input_pcap: Path,
    manifest_path: Path,
    mysql: str,
    db_host: str,
    db_port: int,
    db_user: str,
    db_name: str,
    db_password: str,
    config_path: Path,
    report_path: Path,
    expected_version: str = "2026.11.0",
    timeout: int = 180,
) -> dict[str, Any]:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "schema_version": 1,
        "tool": "VoIPmonitor Sniffer",
        "tool_role": "offline CDR and RTP/RTCP quality semantics",
        "expected_version": expected_version,
        "status": "ERROR",
        "persistence_policy": {
            "database": "ephemeral dedicated CI database",
            "savesip": "no",
            "savertp": "header",
            "saveaudio": "no",
            "savegraph": "no",
        },
        "limitations": [
            "CDR and RTP/RTCP metrics only; not a frame/field/value/offset oracle.",
            "CDR cardinality is not equated with sngrep Dialog count because fork and leg aggregation may differ.",
            "Synthetic regression only; not authorized field-PCAP parity or production acceptance.",
        ],
    }
    try:
        for required in (binary, archive, input_pcap, manifest_path):
            if not required.is_file():
                raise FileNotFoundError(f"Required file not found: {required}")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        input_sha = sha256_file(input_pcap)
        expected_sha = str(manifest.get("combined", {}).get("sha256", ""))
        if manifest.get("classification") != "synthetic_regression_only":
            raise ValueError("Only synthetic regression corpora are accepted")
        if input_sha != expected_sha:
            raise ValueError("Input PCAP SHA-256 does not match corpus manifest")

        version_result = _run([str(binary), "--version"], timeout=timeout)
        version_text = (version_result.stdout + "\n" + version_result.stderr).strip()
        if version_result.returncode != 0 or expected_version not in version_text:
            raise RuntimeError(
                f"Expected VoIPmonitor {expected_version}; command returned "
                f"{version_result.returncode}: {version_text}"
            )

        config_text = f"""[general]
interface =
id_sensor = 1
utc = yes
timezone = /usr/share/zoneinfo/UTC
mysqlhost = {db_host}
mysqlport = {db_port}
mysqlusername = {db_user}
mysqlpassword = {db_password}
mysqldb = {db_name}
cdr = yes
cdr_partition = no
cdr_summary = no
cleandatabase = 0
cleandatabase_rtp_stat = 0
cleanspool = no
spooldir = {config_path.parent / "spool"}
cachedir = {config_path.parent / "cache"}
savesip = no
savertp = header
saveaudio = no
savegraph = no
save_sip_history = no
"""
        config_path.write_text(config_text, encoding="utf-8")
        try:
            config_path.chmod(0o600)
        except OSError:
            pass

        schema_command = [
            str(binary),
            "--config-file", str(config_path),
            "--update-schema",
        ]
        schema_started = time.monotonic()
        schema_result = _run(schema_command, timeout=timeout, env=os.environ.copy())
        schema_elapsed = time.monotonic() - schema_started
        schema_output = schema_result.stdout + "\\n" + schema_result.stderr
        if db_password:
            schema_output = schema_output.replace(db_password, "[REDACTED]")
        report["schema_initialization"] = {
            "command": [str(binary), "--config-file", "[TEMPORARY_CONFIG_REDACTED]", "--update-schema"],
            "exit_code": schema_result.returncode,
            "elapsed_seconds": round(schema_elapsed, 6),
            "stdout_tail": schema_result.stdout[-4000:],
            "stderr_tail": schema_output[-4000:],
        }
        if schema_result.returncode != 0:
            raise RuntimeError(
                "VoIPmonitor --update-schema failed: " + schema_output[-5000:]
            )

        tables_output = _query(
            mysql, host=db_host, port=db_port, user=db_user,
            database=db_name, password=db_password,
            sql="SHOW TABLES", timeout=timeout,
        )
        tables = [line.strip() for line in tables_output.splitlines() if line.strip()]
        report["schema_initialization"]["tables"] = tables
        if "cdr" not in tables:
            raise RuntimeError(
                "VoIPmonitor --update-schema returned success but did not create cdr; "
                f"tables observed: {tables}"
            )

        # The upstream single-PCAP path intentionally skips automatic schema
        # creation (SqlInitSchema checks is_read_from_file_simple()). Bootstrap
        # the disposable DB schema first, then read the PCAP in a separate run.
        schema_command = build_schema_command(binary, config_path)
        schema_started = time.monotonic()
        schema_result = _run(schema_command, timeout=timeout, env=os.environ.copy())
        schema_elapsed = time.monotonic() - schema_started
        schema_stdout = schema_result.stdout
        schema_stderr = schema_result.stderr
        if db_password:
            schema_stdout = schema_stdout.replace(db_password, "[REDACTED]")
            schema_stderr = schema_stderr.replace(db_password, "[REDACTED]")
        report["schema_initialization"] = {
            "command": [
                str(binary), "--config-file", "[TEMPORARY_CONFIG_REDACTED]",
                "--update-schema",
            ],
            "exit_code": schema_result.returncode,
            "elapsed_seconds": round(schema_elapsed, 6),
            "stdout_tail": schema_stdout[-4000:],
            "stderr_tail": schema_stderr[-4000:],
        }
        if schema_result.returncode != 0:
            raise RuntimeError(
                "VoIPmonitor --update-schema failed: "
                f"{(schema_stdout + chr(10) + schema_stderr)[-5000:]}"
            )

        initialized_tables_output = _query(
            mysql, host=db_host, port=db_port, user=db_user,
            database=db_name, password=db_password,
            sql="SHOW TABLES", timeout=timeout,
        )
        initialized_tables = [
            line.strip() for line in initialized_tables_output.splitlines()
            if line.strip()
        ]
        report["schema_initialization"]["tables"] = initialized_tables
        if "cdr" not in initialized_tables or "cdr_rtp" not in initialized_tables:
            raise RuntimeError(
                "VoIPmonitor --update-schema returned success without the required "
                f"cdr/cdr_rtp tables; observed: {initialized_tables}"
            )

        command = build_offline_command(binary, config_path, input_pcap)
        started = time.monotonic()
        result = _run(command, timeout=timeout, env=os.environ.copy())
        elapsed = time.monotonic() - started
        combined_output = result.stdout + "\\n" + result.stderr
        sanitized_stdout = result.stdout
        sanitized_stderr = result.stderr
        if db_password:
            combined_output = combined_output.replace(db_password, "[REDACTED]")
            sanitized_stdout = sanitized_stdout.replace(db_password, "[REDACTED]")
            sanitized_stderr = sanitized_stderr.replace(db_password, "[REDACTED]")
        if result.returncode != 0:
            raise RuntimeError(
                f"VoIPmonitor offline -k -r exited {result.returncode}: "
                f"{combined_output[-5000:]}"
            )

        report["process_evidence"] = {
            "command": [
                str(binary), "--config-file", "[TEMPORARY_CONFIG_REDACTED]",
                "-k", "-r", input_pcap.name,
            ],
            "exit_code": result.returncode,
            "elapsed_seconds": round(elapsed, 6),
            "stdout_tail": sanitized_stdout[-5000:],
            "stderr_tail": sanitized_stderr[-5000:],
        }

        tables_output = _query(
            mysql, host=db_host, port=db_port, user=db_user,
            database=db_name, password=db_password,
            sql="SHOW TABLES", timeout=timeout,
        )
        report["database_tables_seen"] = [
            line.strip() for line in tables_output.splitlines() if line.strip()
        ]

        aggregate_sql = (
            "SELECT COUNT(*), COALESCE(SUM(connect_duration > 0), 0), "
            "COALESCE(SUM(COALESCE(a_rtcp_loss, 0) > 0 OR "
            "COALESCE(b_rtcp_loss, 0) > 0), 0) FROM cdr"
        )
        rtp_sql = "SELECT COUNT(*) FROM cdr_rtp"
        rows_sql = (
            "SELECT c.ID, COALESCE(cn.fbasename, ''), COALESCE(c.caller, ''), "
            "COALESCE(c.called, ''), COALESCE(c.duration, 0), "
            "COALESCE(c.connect_duration, 0), COALESCE(c.bye, 0), "
            "COALESCE(c.a_rtcp_loss, 0), COALESCE(c.b_rtcp_loss, 0) "
            "FROM cdr c LEFT JOIN cdr_next cn ON cn.cdr_ID = c.ID ORDER BY c.ID"
        )
        deadline = time.monotonic() + 20
        last_error = ""
        while True:
            try:
                aggregate = _query(
                    mysql, host=db_host, port=db_port, user=db_user,
                    database=db_name, password=db_password,
                    sql=aggregate_sql, timeout=timeout,
                )
                rtp_count = _query(
                    mysql, host=db_host, port=db_port, user=db_user,
                    database=db_name, password=db_password,
                    sql=rtp_sql, timeout=timeout,
                )
                cdr_rows = _query(
                    mysql, host=db_host, port=db_port, user=db_user,
                    database=db_name, password=db_password,
                    sql=rows_sql, timeout=timeout,
                )
                break
            except RuntimeError as exc:
                last_error = str(exc)
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        "VoIPmonitor did not expose CDR/RTP tables after offline "
                        f"processing: {last_error}"
                    ) from exc
                time.sleep(1)

        database_evidence = summarize_database(aggregate, rtp_count, cdr_rows)
        report.update({
            "status": database_evidence["status"],
            "version_output": version_text,
            "archive_sha256": sha256_file(archive),
            "binary_sha256": sha256_file(binary),
            "input": {
                "filename": input_pcap.name,
                "sha256": input_sha,
                "manifest_sha256": sha256_file(manifest_path),
                "corpus_id": manifest.get("corpus_id"),
                "classification": manifest.get("classification"),
                "frame_count": manifest.get("combined", {}).get("frame_count"),
            },
            "command": [
                str(binary), "--config-file", "[TEMPORARY_CONFIG_REDACTED]",
                "-k", "-r", input_pcap.name,
            ],
            "exit_code": result.returncode,
            "elapsed_seconds": round(elapsed, 6),
            "database_evidence": database_evidence,
            "stdout_tail": result.stdout[-3000:],
            "stderr_tail": combined_output[-3000:],
        })
    except FileNotFoundError as exc:
        report.update({"status": "BLOCKED_ENVIRONMENT", "error": str(exc)})
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        report.update({"status": "ERROR", "error": str(exc)})
    finally:
        try:
            config_path.unlink(missing_ok=True)
        except OSError:
            pass

    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run an isolated VoIPmonitor offline comparison against the D1-B corpus."
    )
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--mysql", default="mariadb")
    parser.add_argument("--db-host", default="127.0.0.1")
    parser.add_argument("--db-port", type=int, default=3306)
    parser.add_argument("--db-user", required=True)
    parser.add_argument("--db-name", required=True)
    parser.add_argument("--db-password-env", default="VOIPMONITOR_DB_PASSWORD")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--expected-version", default="2026.11.0")
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()

    password = os.environ.get(args.db_password_env)
    if not password:
        parser.error(f"Environment variable {args.db_password_env} is required")
    if args.timeout < 1:
        parser.error("--timeout must be positive")

    report = compare(
        binary=args.binary,
        archive=args.archive,
        input_pcap=args.input,
        manifest_path=args.manifest,
        mysql=args.mysql,
        db_host=args.db_host,
        db_port=args.db_port,
        db_user=args.db_user,
        db_name=args.db_name,
        db_password=password,
        config_path=args.config,
        report_path=args.report,
        expected_version=args.expected_version,
        timeout=args.timeout,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
