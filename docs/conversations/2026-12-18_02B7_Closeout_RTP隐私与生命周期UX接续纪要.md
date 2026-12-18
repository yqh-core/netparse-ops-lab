# 2026-12-18 · 02B.7 closeout, lifecycle truncation UX and RTP trust privacy

## Mainline at handoff

- Repository: `yqh-core/netparse-ops-lab`
- Main HEAD after latest code merge: `b71528c00c596de4a4050d54951d9a7f52f4e31a`
- PR #297 merge: `44888ee4fbcf907f50b7449e970c84096610d312`
- PR #298 merge: `f202f83f4ef263c8f2bfbc641475c6ae8c406a3e`
- PR #299 merge: `b71528c00c596de4a4050d54951d9a7f52f4e31a`

## Completed engineering slices

### PR #297 — unified Finding/Evidence output budget

- Exact head: `db2852612f2b868b03b3b5abe14188a4bc18bdb7`
- Exact-head Parser CI #50235226663 SUCCESS; Project Integrity #50235226767 SUCCESS.
- Per capture: up to 20,000 materialized normalized transport Findings and 100,000 Evidence references; per-TCP-Finding evidence preview remains 16 frame references.
- Emits stable ordered discovered/emitted/omitted counts and omission reasons; batch captures keep independent budgets; inline/on-demand lists share one bounded projection path.
- Upstream SCTP/RTP assessment limits and nested RTP/Dialog returned counts explicitly expose truncation.
- Scope caveat: this is an output budget after protocol projection and before report serialization; it does not claim to cap the parser peak working-set or all legacy communication diagnostics.

### PR #298 — SIP lifecycle truncation UX

- Exact head: `b0f185cdd10fb6a5970926aba2bd892cc45ad572`
- Exact-head Parser CI #50237754131 SUCCESS; Project Integrity #50237754192 SUCCESS.
- Main post-merge Parser CI #50238881955 SUCCESS; Project Integrity #50238882011 SUCCESS.
- Call group, Dialog and timeline event source/emitted/omitted counters are separate and omission reason is explicit (call-group, Dialog, per-Dialog event, total-event limit).
- Communication panel shows bilingual “call lifecycle preview is incomplete” warning; not displayed does not mean did not occur.

### PR #299 — signed RTP trust record privacy

- Exact head: `82801e71a0ec12f8c8dec2e3571d1308d629b5d3`
- Exact-head Parser CI #50239013094 SUCCESS; Project Integrity #50239013160 SUCCESS.
- The synthetic provider integration test records the actual signed media-policy and continuity envelopes. API/report-store JSON export must not contain host key bytes, signature values, raw envelope JSON or envelope containers.
- Provider exceptions keep lifecycle assessments `not_assessed`; no Finding is promoted. Private sentinel is absent from API response, exported JSON and captured logs.
- Full exact-head parser matrix and benchmark passed: Python 3.10–3.13, TShark 5.0.0 oracle, 10 MiB full/diagnostics, inline/on-demand, 100 MiB full/on-demand, 100 MiB paging/export, same-run base-vs-PR session-facts A/B, adversarial interval complexity, reverse/shuffled high-cardinality interval tests.

## Main post-merge status

- PR #299 Project Integrity #50240346387 SUCCESS.
- Main post-merge Parser CI #50240346375 was IN_PROGRESS at this handoff/documentation sync.
- At the last check, Python 3.10–3.13 and TShark 5.0.0 oracle were SUCCESS; TCP benchmark was still running (100 MiB and remaining resource benchmarks).
- **Do not close 02B.7 until #50240346375 reaches SUCCESS.** If failed, isolate the failing benchmark/test and fix on a new branch.

## 02B.7 DoD snapshot

Implementation coverage now exists for:
1. Provider raw envelope/signature/key bytes excluded from API/report/export; provider exception sentinels excluded from response/export/logs.
2. `UNKNOWN`, `CANDIDATE`, `not_assessed`, ambiguity and scope parity across service/API/batch/on-demand/export/UI (including prior PR #293 and UI regressions).
3. Finding/Evidence/resource projection counts and explicit UI truncation state (PR #297 and #298).
4. Browser streamed-export validation rejects malformed/truncated/identity-mismatched JSON before download (PR #290/#295).
5. Exact-head gates pass; main post-merge Parser CI #50240346375 remains final gate at sync.

## Product/UX and open-source research

- Windows local Preview quickstart: `work/NetParse-Ops-Lab/docs/QUICKSTART_WIRED_DISPATCH_PREVIEW_2026-12-18.md`; no WSL; localhost `127.0.0.1:8000); synthetic sample first.
- Research addendum: `docs/research/dispatch_operator_workflow_refresh_2026-12-18.md`.
- Current differentiation remains a small operator-led flow: capture quality → registration/call selection → SIP/Dialog lifecycle → SDP/media contract → directional RTP/RTCP evidence → release → 1–3 next checks.
- Wireshark/TShark are field/decoder oracle; sngrep is SIP ladder comparator; HOMER is HEP capture/search/observability architecture; VoIPmonitor is media-quality semantics comparator.
- sngrep upstream TODOs on ordered IP fragments, PSH-as-message-boundary assumption and long-run memory limits are individual engineering evidence, not a frequency estimate; turn these into adversarial regression tests rather than copying the limitation.

## Product maturity / privacy boundaries

- v0.3.1 local Preview, non-production.
- KB: 21 rules (13 active / 8 planned); active synthetic-regression-only.
- Field-confirmed 0; production-verified 0.
- Do not upload unauthorized PCAPs, customer identifiers, real SIP credentials, raw signatures or key material to GitHub.
- Do not expose the unauthenticated Preview beyond localhost.
- Finding budget is post-projection normalized transport output only; not a universal parser memory cap.

## Next execution

1. Verify main post-merge Parser CI #50240346375 reaches SUCCESS; then formally mark 02B.7 closed and record final run SHA/status.
2. If the main run fails, fix the exact failure before starting any new protocol scope.
3. Once 02B.7 closes, proceed KB-A0–A4 per docs/91 using concise operator-readable rules and strict evidence constraints.
4. Then continue UX-02/UX-03/04: target call selection, readable lifecycle summary, evidence drill-down, media direction/scope and truncation visibility.
