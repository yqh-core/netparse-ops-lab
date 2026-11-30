# Active development worktree

This directory is the editable working copy of the current verified baseline.

- Initial source: src/NetParse-Ops-Lab-v0.3.1/
- Initial baseline commit: 30c205ab20e39bdd20d9b108c23380d22e26b3f3
- Initial source files copied without content modification: 53
- Baseline version: 0.3.1
- This worktree is not a release and must not be tagged as one.

## Rules

1. All ongoing implementation, tests and source documentation edits go here.
2. Published source snapshots under src/NetParse-Ops-Lab-vX.Y.Z/ are immutable historical evidence.
3. Every session's changes to this worktree must be committed to GitHub before closeout.
4. After milestone acceptance, create a new immutable source snapshot, build the release archive and verify checksums.
5. The next active worktree is based on the newly accepted release snapshot.
6. Do not copy private PCAP, secrets or unapproved operational captures into this directory.
