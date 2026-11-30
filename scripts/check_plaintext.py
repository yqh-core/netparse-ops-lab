#!/usr/bin/env python3
"""Guard the repository against enterprise transparent-encryption (DLP) ciphertext.

Why this exists
---------------
The host Windows machine runs Esafenet "Cobra DocGuard" transparent encryption.
Documents written through some authoring paths land on disk as an encrypted
container (NUL bytes right after the header, not valid UTF-8).  When such a file
is committed, GitHub serves ciphertext and the repository becomes unreadable.

This script fails (exit code 1) when any tracked file is ciphertext, so it can
be used as a pre-commit gate and as a CI job.  It is intentionally dependency
free so it runs on any Python 3.8+ interpreter.

Usage
-----
    python3 scripts/check_plaintext.py            # human readable report
    python3 scripts/check_plaintext.py --json     # machine readable report
    python3 scripts/check_plaintext.py --quiet    # only exit code
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

#: Extensions whose payload must be human readable text in the repository.
TEXT_SUFFIXES = {
    ".md", ".txt", ".json", ".yml", ".yaml", ".csv", ".py", ".html", ".htm",
    ".js", ".css", ".ps1", ".sh", ".ini", ".cfg", ".toml", ".xml", ".rst",
    ".cfg", ".env", ".sql", ".bat", ".cmd",
}

#: Magic markers of the DLP container produced by the transparent encryption client.
DLP_MARKERS = (b"Esafenet",)


def tracked_files(root: Path):
    """Return the files tracked by git (index view, includes staged additions)."""
    proc = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit("cannot list tracked files (is this a git repository?)")
    out = []
    for raw in proc.stdout.split(b"\0"):
        if not raw.strip():
            continue
        out.append(raw.decode("utf-8", "replace"))
    return out


def is_ciphertext(path: Path) -> bool:
    """True when the file cannot be the readable text we expect to publish."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        sys.stderr.write("cannot read %s: %s\n" % (path, exc))
        return False
    if not data:
        return False

    # 1) container marker, regardless of the extension
    head = data[:64]
    if any(marker in head for marker in DLP_MARKERS):
        return True

    # 2) text payloads must be readable text
    if path.suffix.lower() in TEXT_SUFFIXES:
        if b"\x00" in data:
            return True
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Fail if tracked files are DLP ciphertext.")
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    parser.add_argument("--quiet", action="store_true", help="suppress the text report")
    parser.add_argument("--root", default=str(ROOT), help="repository root (default: script parent)")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    files = tracked_files(root)

    offenders = []
    for name in files:
        path = root / name
        if path.is_file() and is_ciphertext(path):
            offenders.append(name)

    report = {
        "root": str(root),
        "checked": len(files),
        "encrypted_count": len(offenders),
        "encrypted_files": sorted(offenders),
        "policy": {
            "text_suffixes": sorted(TEXT_SUFFIXES),
            "dlp_markers": [m.decode("ascii", "replace") for m in DLP_MARKERS],
            "rule": "text payloads must contain no NUL byte and must decode as UTF-8",
        },
    }

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    elif not args.quiet:
        if offenders:
            print("FAIL: %d/%d tracked files are unreadable (DLP ciphertext):" % (len(offenders), len(files)))
            for name in sorted(offenders):
                print("   " + name)
            print()
            print("Repository content must stay readable. See docs/22_仓库明文与WSL工作纪律.md")
            print("Do the development work in WSL (ext4), then commit from WSL.")
        else:
            print("OK: %d tracked files checked, none is encrypted." % len(files))

    return 1 if offenders else 0


if __name__ == "__main__":
    raise SystemExit(main())
