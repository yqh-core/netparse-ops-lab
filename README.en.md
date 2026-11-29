# NetParse Ops Lab — field-level protocol troubleshooting for NOC engineers

> A long-running project: make TCP genuinely field-level first, then extend the same
> field contract and evidence model to other protocols used in daily operations.

## Status

| Item | Value |
| --- | --- |
| Current release | **0.3.1 Preview** (2026-11-29) |
| Tests | **78 passed / 0 skipped** (Wireshark 4.6.6 present; 77 + 1 skip otherwise) |
| Field-level differential vs TShark 4.6.6 | **0 value / 0 byte-offset / 0 frame differences** |
| TCP | fixed header, all options, byte + bit offsets, raw bytes |
| Stream reassembly | phase 1: sequence-space reconstruction per direction |
| Scenarios | 12 bilingual operational scenarios with RFC basis and caveats |

## Repository layout

- `docs/` — positioning, lifecycle management, working method, decision log, version history, dialogue log, roadmap
- `releases/` — every released archive plus `SHA256SUMS.txt`
- `src/NetParse-Ops-Lab-v0.3.1/` — current source tree
- `assets/screenshots/` — UI evidence
- `tools/i18n/` — bilingual terminology library
- `scripts/verify_release.py` — one-shot verification of any release archive

## Rules of the repository

1. `main` is the trunk; every milestone is tagged `vX.Y.Z` and matches one archive in `releases/`.
2. Every release updates `CHANGELOG.md`, `docs/05_版本演进与验收记录.md`, the version file and the checksums.
3. Every claim carries a reproduction command and the environment it was measured in.
4. Implemented / planned / not-claimable are kept strictly apart.

The git history is a **retroactive, milestone-based import**: the tool was iterated in
conversations before a repository existed. All artefacts are preserved and checksummed.
