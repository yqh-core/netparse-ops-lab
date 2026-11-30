# Changelog

## Unreleased — 2026-11-30

### Product direction
- Reset the active work package to MARKET-01: research real operator problems in communities, forums and GitHub, then integrate mature open-source capabilities before defining new feature work.
- The previous eight-scenario TCP list is unvalidated and no longer a fixed backlog. Existing TCP parser/schema work remains available as internal technical foundation.

### Research
- Added an initial, evidence-graded market signal extract covering community reports, GitHub field cases and a direct open-source product reference.
- Distinguished user demand evidence from repository capability, competitor product claims, standards and analyst inference.

### Previously added engineering assets
- Versioned IANA TCP Option Kind registry snapshot and exhaustive 65,024 Kind × Length boundary cases remain archived.
- Local active workspace baseline: 99 passed / 1 skipped; compileall passed. This is not GitHub Actions evidence.
- No product version bump or tag created. GitHub Actions bootstrap remains blocked before readable job steps/logs.


## Unreleased — 2026-11-30 (research only)

- Added TCP-focused market/problem and competitor source audit.
- Recorded PcapPlusPlus FIN-order and memory-copy reports, plus GoPacket high-rate memory and stream-framing reports.
- Audited NetParse's current 100 MiB / 100,000 packet in-memory pipeline and TShark differential adapter.
- Defined TCP-SCALE-POC-01 as the next gated benchmark; no production engine, dependency, product code, or release tag selected.

## 2026-11-30 · Repository integrity (no change to product behaviour)

- Restored 52 tracked files that enterprise transparent encryption had turned into
  ciphertext before they were committed; the repository content on GitHub is readable again.
- Added `docs/22_仓库明文与WSL工作纪律.md` with the hard discipline (D1-D6) and the
  detection/recovery references.
- Added `scripts/check_encrypted_artifacts.py` as a pre-commit and CI gate, and wired it into
  `.github/workflows/project-integrity.yml`.
- Development now happens in the WSL working tree (`~/work/netparse-ops-lab`); the
  Windows-side copy is read-only.
