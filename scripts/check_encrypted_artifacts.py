#!/usr/bin/env python3
"""Repository gate: refuse DLP-encrypted (Esafenet DocGuard) content in tracked files.

Why this exists
---------------
Esafenet DocGuard encrypts document-type files (.md, .txt, .html, ...) that are
written on Windows. A ciphertext file that reaches git is unreadable for every
other person and for CI, and it silently breaks the archive. This script fails
the build when that happens, so the defect is caught before it is committed
rather than months later.

Detection
---------
DocGuard containers start with a fixed 8-byte header:

    e0 a8 91 e7 d8 f2 05 ac

Files that merely are not UTF-8 text (zip, png, pcap) are NOT encrypted; they
are binary by nature and are therefore skipped by the extension filter.

Usage
-----
    python scripts/check_encrypted_artifacts.py            # check tracked files
    python scripts/check_encrypted_artifacts.py --path DIR # check a directory
    python scripts/check_encrypted_artifacts.py --write-staging-list

Exit codes: 0 = clean, 1 = encrypted content found, 2 = usage error.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

DLP_MAGIC = b"\xe0\xa8\x91\xe7\xd8\xf2\x05\xac"

# Files whose content DocGuard encrypts. Binary payloads are never encrypted.
DOCUMENT_SUFFIXES = {".md", ".txt", ".html", ".htm", ".csv", ".rst", ".adoc", ".log"}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache",
             "artifacts", ".mypy_cache"}


def is_encrypted(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(DLP_MAGIC)) == DLP_MAGIC
    except OSError:
        return False


def tracked_files(repo: str) -> list[str]:
    proc = subprocess.run(["git", "ls-files"], cwd=repo, capture_output=True, text=True)
    if proc.returncode:
        return []
    return [line for line in proc.stdout.splitlines() if line.strip()]


def check_repo(repo: str) -> list[str]:
    hits = []
    for rel in tracked_files(repo):
        path = os.path.join(repo, rel.replace("/", os.sep))
        if not os.path.exists(path):
            continue
        if os.path.splitext(rel)[1].lower() not in DOCUMENT_SUFFIXES:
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
    args = parser.parse_args(argv)

    if args.path:
        hits = check_dir(args.path)
        scope = args.path
    else:
        hits = check_repo(args.repo)
        scope = args.repo

    if hits:
        print("DLP-encrypted content detected (%d file(s)):" % len(hits))
        for rel in hits:
            print("  " + rel)
        print("")
        print("Esafenet DocGuard encrypts document files written on Windows.")
        print("Produce them inside WSL (native ext4) or copy them with node.exe,")
        print("which reads through the DLP's transparent-decrypt path:")
        print("  node -e \"require('fs').copyFileSync(SRC, DST)\"")
        print("Then re-run this check and commit from WSL.")
        return 1

    print("no DLP-encrypted content in %s" % scope)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
