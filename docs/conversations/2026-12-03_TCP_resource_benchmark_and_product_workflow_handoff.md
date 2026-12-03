# 2026-12-03 TCP resource benchmark and product workflow handoff

## Canonical state
- Repository: yqh-core/netparse-ops-lab
- Active source: work/NetParse-Ops-Lab. Release snapshots under src/NetParse-Ops-Lab-v* are not the development source.
- No WSL. Use GitHub-native branches, commits, Actions and PRs.
- Main baseline before PR #16 merge: 083e33c1678fea0606ca647902dd8370c590e69d.
- Active PR #16: feat/tcp-resource-01-2026-12-02; latest tested code HEAD e4428ef5e02203d73f7ff8cab2cf37ebb70941e8. This session adds result docs on that branch; always reread live ref before merge.
- Parser CI: https://github.com/yqh-core/netparse-ops-lab/actions/runs/46918217624 (success). Project Integrity: https://github.com/yqh-core/netparse-ops-lab/actions/runs/46918217684 (success). High-cardinality job 143592410968 completed.

## Benchmark result and decision
At 64k reverse-disjoint segments, list / SortedContainers medians: Full 1.022590 / 0.538433s; Diagnostics-only 0.937397 / 0.471597s. At 64k random shuffle: Full 0.978977 / 0.905060s; Diagnostics-only 0.801037 / 0.774289s. The optional structure helps a narrow reverse-order pattern but offers marginal random gains and is slower at some lower random sizes. Synthetic one-flow input only; RSS is cumulative process high-water, not per-case. Decision: keep built-in list and no runtime dependency.

## Competitor source re-check
- GoPacket exposes per-connection and total buffered-page limits and degrades/flushes on limit hit. Defaults are 0/unlimited; docs warn about growing memory without regular Flush* calls.
- PcapPlusPlus separates per-flow max OOO fragments, closed-connection delay and cleanup batch; OOO 0 means unlimited. Closed-flow retention helps detect post-FIN packets.
- Reuse separate budget/lifecycle dimensions, not defaults or online flush semantics. Full interpretation and URLs are in docs/research/tcp_resource_and_lifecycle_competitor_review_2026-12-02.md §7.3–7.4.

## Next implementation: TCP-RESOURCE-02
1. analyze_sessions owns per-analysis budget; analyze_capture_batch owns and shares batch-global budget; pass one budget object through every connection generation and analyze_streams call.
2. Keep per-direction/per-flow counters separate from aggregate analysis and batch counters.
3. Cover retained payload bytes, OOO bytes, segments, intervals and active stream generations; derive safe defaults from supported capture distributions, not competitor defaults.
4. On limit hit keep header/session findings; only affected stream becomes incomplete. Emit scope, dimension, limit, observed, flow/generation, capture point, first affected frame, direction, sequence range and action. Invalidate complete coverage/hash claims.
5. Test below/at/above every limit, multi-flow shared analysis budget, multi-capture shared batch budget, Full and Diagnostics-only, and exact no-limit report parity.
6. Then TCP-LIFECYCLE-01: offline EOF, FIN/RST late data, tuple reuse, cancellation/reap, bounded cleanup and soak. Remain TCP-only; no 500 MiB claim.

## Product workflow requirement recorded
See docs/22_现场排障工作流与风险定位产品要求.md. Current UI accepts up to eight independent PCAP/PCAPNG files and capture point/role labels, and correlates same-observed TCP sessions/segments. ZIP/TAR, generic deep-protocol selection and NAT/proxy/LB tuple-translation-aware localization are not delivered. Target: upload -> label points -> select protocol/scenario focus -> prioritized evidence-linked risks -> layer/direction/flow -> last-seen/first-missing candidate segment -> remediation and explicit uncertainty. Secure ZIP extraction needs path traversal, symlink, archive bomb, entry count, expanded-size and timeout tests.

## Required next session start
Read PROJECT_STATE.json, docs/11_长期研发总控台.md, this handoff, the TCP resource competitor review and product workflow requirements. Check live PR/main SHA and Actions before edits. Do not redo TCP-PAGE-01, do not use WSL, do not start another protocol, and do not claim 500 MiB support.