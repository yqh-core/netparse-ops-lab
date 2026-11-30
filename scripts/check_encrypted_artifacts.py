#!/usr/bin/env python3
"""Repository gate: refuse DLP-encrypted (Esafenet DocGuard) content in tracked files.

Why this exists
---------------
Esafenet DocGuard encrypts document-type files that are written on Windows.  A
ciphertext file that reaches git is unreadable for every other person and for
CI, and it silently breaks the archive.  This script fails the build when that
happens, so the defect is caught before it is committed rather than months
later.

Detection
---------
1. Container magic.  DocGuard containers start with a fixed 8-byte header:

       e0 a8 91 e7 d8 f2 05 ac

2. Payload validity.  Text payloads that the container mangled (or that were
   written through a non-decrypting path) contain NUL bytes or are not valid
   UTF-8.  This catches ciphertext whose magic differs from the known one and
   covers code/config files, not only documents.

Binary payloads (zip, png, pcap, pdf, docx ...) are never encrypted and are
therefore skipped by the text rule; the magic rule still applies to them.

Usage
-----
    python scripts/check_encrypted_artifacts.py            # check tracked files
    python scripts/check_encrypted_artifacts.py --path DIR # check a directory
    python scripts/check_encrypted_artifacts.py --json      # machine readable report
    python scripts/check_encrypted_artifacts.py --quiet     # exit code only

Exit codes: 0 = clean, 1 = encrypted content found, 2 = usage error.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

DLP_MAGIC = b"\xe0\xa8\x91\xe7\xd8\xf2\x05\xac"

# Files whose content DocGuard encrypts. Binary payloads are never encrypted.
DOCUMENT_SUFFIXES = {
    ".md", ".txt", ".html", ".htm", ".csv", ".rst", ".adoc", ".log",
    ".py", ".json", ".yml", ".yaml", ".js", ".css", ".sh", ".ps1", ".ini",
    ".cfg", ".toml", ".xml", ".sql", ".bat", ".cmd",
}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".mypy_cache"}


def tracked_files(repo: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", repo, "ls-files", "-z"], capture_output=True
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit("cannot list tracked files (is this a git repository?)")
    return [
        name.decode("utf-8", "replace")
        for name in proc.stdout.split(b"\0")
        if name.strip()
    ]


def is_encrypted(path: str) -> bool:
    """True when the file is a DocGuard container or an unreadable text payload."""
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return False
    if not data:
        return False
    if data[:8] == DLP_MAGIC:
        return True
    if os.path.splitext(path)[1].lower() not in DOCUMENT_SUFFIXES:
        return False
    if b"\x00" in data:
        return True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def check_repo(repo: str) -> list[str]:
    hits = []
    for rel in tracked_files(repo):
        path = os.path.join(repo, rel.replace("/", os.sep))
        if not os.path.exists(path):
            continue
        if is_encrypted(path):
            hits.append(rel)
    return hits


def check_dir(root: str) -> list[str]:
    hits = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if os.path.splitext(name)[1].lower() not in DOCUMENT_SUFFIXES:
                continue
            path = os.path.join(dirpath, name)
            if is_encrypted(path):
                hits.append(os.path.relpath(path, root))
    return hits


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Detect DLP-encrypted content in the repository")
    parser.add_argument("--path", default=None, help="directory to scan (default: repository tracked files)")
    parser.add_argument("--repo", default=os.getcwd(), help="repository root when using tracked files")
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    parser.add_argument("--quiet", action="store_true", help="suppress the text report")
    args = parser.parse_args(argv)

    if args.path:
        hits = check_dir(args.path)
        scope = args.path
    else:
        hits = check_repo(args.repo)
        scope = args.repo

    if args.json:
        print(json.dumps({
            "scope": scope,
            "encrypted_count": len(hits),
            "encrypted_files": sorted(hits),
        }, ensure_ascii=False, indent=2))
        return 1 if hits else 0

    if hits:
        if not args.quiet:
            print("DLP-encrypted content detected (%d file(s)):" % len(hits))
            for rel in hits:
                print("  " + rel)
            print("")
            print("Esafenet DocGuard encrypts document files written on Windows.")
            print("Do the work inside WSL (native ext4) and commit from WSL:")
            print("  cd ~/work/netparse-ops-lab")
            print("  python3 scripts/check_encrypted_artifacts.py")
            print("See docs/22_仓库明文与WSL工作纪律.md")
        return 1

    if not args.quiet:
        print("no DLP-encrypted content in %s" % scope)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
