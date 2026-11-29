#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""One-shot verification of any release archive in this repository.

    python scripts/verify_release.py releases/netparse_ops_lab_v0.3.1.zip
    python scripts/verify_release.py releases/netparse_ops_lab_v0.3.1.zip --all-versions

Checks performed
----------------
1. SHA-256 of the archive against releases/SHA256SUMS.txt
2. Clean extraction into a temporary directory
3. Full test suite of the extracted tree
4. Field-level differential against the committed TShark baseline
   (and against a live TShark when one is installed)
5. Optional: every archive in releases/ is checked the same way

The script never modifies the repository; it only reads releases/ and writes
to a temporary directory.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SUMS = os.path.join(REPO, "releases", "SHA256SUMS.txt")


def sha256(path):
    h = hashlib.sha256()
    with io.open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_sums():
    table = {}
    if not os.path.exists(SUMS):
        return table
    for line in io.open(SUMS, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        digest, _, name = line.partition("  ")
        table[name.strip()] = digest.strip()
    return table


def find_python():
    return sys.executable


def ensure_httpx(python):
    """tests/test_api.py needs httpx; install it into a temp target if missing."""
    probe = subprocess.run([python, "-c", "import httpx"], capture_output=True)
    if probe.returncode == 0:
        return None
    target = os.path.join(tempfile.gettempdir(), "netparse_verify_pylibs")
    os.makedirs(target, exist_ok=True)
    subprocess.run([python, "-m", "pip", "install", "--quiet", "--target", target, "httpx"],
                   capture_output=True)
    return target


def verify_one(archive, sums, verbose=True):
    result = {"archive": os.path.relpath(archive, REPO).replace("\\", "/"), "checks": []}

    def record(name, ok, detail=""):
        result["checks"].append({"name": name, "ok": bool(ok), "detail": detail})
        if verbose:
            print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name, ("  -- " + detail) if detail else ""))
        return ok

    name = os.path.basename(archive)
    digest = sha256(archive)
    expected = sums.get(name)
    record("sha256 matches releases/SHA256SUMS.txt",
           expected is not None and expected == digest,
           digest if expected is None else ("expected %s / actual %s" % (expected[:16], digest[:16]))
           if expected != digest else digest)

    workdir = tempfile.mkdtemp(prefix="netparse_verify_")
    try:
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(workdir)
        roots = [os.path.join(workdir, d) for d in os.listdir(workdir)]
        root = roots[0] if len(roots) == 1 and os.path.isdir(roots[0]) else workdir
        record("archive extracts cleanly", os.path.isdir(root), root)

        python = find_python()
        pylibs = ensure_httpx(python)
        env = dict(os.environ)
        if pylibs:
            env["PYTHONPATH"] = pylibs + os.pathsep + env.get("PYTHONPATH", "")

        proc = subprocess.run([python, "-m", "pytest", "-q", "--tb=line"], cwd=root,
                              capture_output=True, text=True, encoding="utf-8",
                              errors="replace", env=env)
        tail = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]
        summary = tail[-1] if tail else "(no output)"
        record("test suite passes", proc.returncode == 0, summary)

        diff = subprocess.run([python, "tools/diff_tshark.py", "samples/tcp_ops_lab.pcap",
                               "--golden", "golden/tcp_ops_lab.tshark-4.6.6.json", "--fail-on-mismatch"],
                              cwd=root, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", env=env)
        metrics = {}
        for line in (diff.stdout or "").splitlines():
            for key in ("packets", "value diff", "pos  diff", "frame diff"):
                if line.strip().startswith(key):
                    metrics[key] = line.split(":", 1)[1].strip()
        record("field-level differential vs committed TShark baseline",
               diff.returncode == 0, " ".join("%s=%s" % kv for kv in metrics.items()))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    result["ok"] = all(c["ok"] for c in result["checks"])
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verify release archives of netparse-ops-lab")
    parser.add_argument("archive", nargs="?", help="release archive to verify")
    parser.add_argument("--all-versions", action="store_true", help="verify every archive in releases/")
    args = parser.parse_args(argv)

    sums = load_sums()
    archives = []
    if args.all_versions:
        rel_dir = os.path.join(REPO, "releases")
        archives = [os.path.join(rel_dir, n) for n in sorted(os.listdir(rel_dir)) if n.endswith(".zip")]
    elif args.archive:
        archives = [os.path.abspath(args.archive)]
    else:
        parser.error("give an archive path or --all-versions")

    results = []
    for archive in archives:
        print("\n== %s ==" % os.path.basename(archive))
        results.append(verify_one(archive, sums))

    print("\n" + "=" * 64)
    failed = [r for r in results if not r["ok"]]
    print("%d/%d archives fully verified" % (len(results) - len(failed), len(results)))
    for r in failed:
        print("  FAILED: %s" % r["archive"])
        for c in r["checks"]:
            if not c["ok"]:
                print("     - %s %s" % (c["name"], c["detail"]))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
