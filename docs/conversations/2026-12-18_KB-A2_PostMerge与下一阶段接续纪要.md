# 2026-12-18 · KB-A2 PostMerge 与下一阶段接续纪要

## 最终主线与合并结果

- Repository: `yqh-core/netparse-ops-lab`
- Current main: `2aae33c9ac9e1bd8ca3304d20d60b75a21d078c4`
- PR #308: https://github.com/yqh-core/netparse-ops-lab/pull/308
- PR head: `3eb579bfe60f6b87a7af0e8774d69a5c490d1f2b`
- Merge commit: `2aae33c9ac9e1bd8ca3304d20d60b75a21d078c4`
- PR exact-head Parser CI #50260010107: SUCCESS
- PR exact-head Project Integrity #50260010120: SUCCESS
- Main post-merge Parser CI #50261009670: SUCCESS
- Main post-merge Project Integrity #50261009642: SUCCESS
- Python 3.10–3.13 each: 740 passed / 2 skipped
- TShark/Wireshark 5.0.0 oracle: SUCCESS
- UI regressions (operator-first, SIP Dialog, communication media lifecycle): SUCCESS
- TCP benchmark full suite: SUCCESS, including 10 MiB full/diagnostics comparison, selected-frame on-demand details, 100 MiB full analysis, 100 MiB paging/export, base/PR A/B, adversarial intervals, and 16K/32K/64K reverse/shuffled high-cardinality intervals.

## KB-A2 first traceability baseline

- Catalog `1.10.0`; 22 rules total; 14 active / 8 planned.
- 14 active rules map to 59 existing synthetic source-case references and named test functions.
- Added `tests/test_knowledge_catalog_traceability.py` to validate actual file/function references, unique case IDs, coverage categories, exact diagnostic code ownership, prefix ownership, and near-neighbor non-matches.
- Global active-rule set includes positive, negative, unknown, partial_capture and wrong_direction test references.
- **16 per-rule category gaps remain.** The baseline is merged, but KB-A2 is not fully closed.
- All active rules remain `synthetic_regression_only`; field-confirmed=0; production-verified=0. Synthetic tests are not real field capture validation.

## 100 MiB base/PR A/B result

- Packet/session/Finding/TCP stream semantic parity: all checks true.
- Baseline peak RSS: 831,918,080 bytes; PR peak RSS: 830,846,976 bytes; reduction 0.1288%.
- Baseline elapsed: 20.703586 s; PR elapsed: 20.503610 s; improvement 0.9659%.
- RSS budget 5% and elapsed regression budget 15% both passed.
- Main push reran the complete TCP benchmark suite successfully.

## Mature tools / market fit

Keep the tools in their proven roles rather than rebuilding everything:
- Wireshark/TShark: protocol field decoder, packet-byte reference and oracle; Expert Info is an investigation clue, not an automatic root-cause verdict.
- sngrep: SIP call grouping and ladder/transaction inspection.
- HOMER: HEP ingestion and multi-observation-point signaling/media search architecture.
- VoIPmonitor: RTP/RTCP quality metric semantics; do not mislabel endpoint-reported values as capture-side network loss.
- Arkime: large PCAP/session metadata indexing and search; optional future archive/search layer, not a required local Preview dependency.

Research basis is archived at `docs/research/dispatch_operator_workflow_refresh_2026-12-18.md`.

## User startup guide

1. Download current [main source ZIP](https://github.com/yqh-core/netparse-ops-lab/archive/refs/heads/main.zip) and unzip.
2. Open Windows PowerShell and run:

```powershell
Set-Location .\netparse-ops-lab-main\work\NetParse-Ops-Lab
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\run_demo.ps1
```

3. Open `http://127.0.0.1:8000`; first load the built-in “演示样本”.
4. Stop with Ctrl+C.

The repository `releases/netparse_ops_lab_v0.3.1.zip` is a historical TCP-focused snapshot, not the current integrated working tree. Product maturity remains v0.3.1 local Preview / non-production. Keep it on localhost; do not bind `0.0.0.0`, expose to the public internet, or use unauthorized/non-anonymized captures. No WSL.

## Next execution order

1. Close the 16 per-rule gaps with small, independently named synthetic cases: especially wrong-direction, partial-capture and false-positive counterexamples. Preserve rule-level `coverage_gaps` instead of claiming blanket coverage.
2. KB-A3: distill each active rule to 1–3 prioritized operator actions that a general NOC engineer can follow; move RFC and field-level detail into expert expansion.
3. UX-02B/UX-03: one-click Finding-to-evidence navigation; explicit capture observation scope, truncation and unknown reasons; restore search/filter state without hiding uncertainty.
4. Field validation remains blocked until an authorized sanitized PCAP/PCAPNG is reviewed and separately recorded.

## Session discipline

Always re-fetch live main and GitHub Actions before resuming. Keep code and docs tied to exact commits; run Parser CI and Project Integrity on exact PR heads, merge only when required gates pass, then verify main post-merge workflows. Every session must update `CURRENT_STATUS.md`, `PROJECT_STATE_CURRENT.json`, `PROJECT_STATE.json`, and a dated handoff. No WSL.
