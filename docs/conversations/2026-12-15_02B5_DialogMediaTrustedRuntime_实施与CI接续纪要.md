# 2026-12-15 · 02B.5 Dialog / MediaLeg Trusted Runtime 实施与接续纪要

## 当前基线

- Repo: `yqh-core/netparse-ops-lab`
- 02B.4 trusted capture clock merge main: `2daab1734fad666765addf097897a76f5a0ec2e0`
- docs #241 merge main: `99f7cfe8e66b882eabc291d043cd0babce6d3055`
- 02B.5 base main: `99f7cfe8e66b882eabc291d043cd0babce6d3055`
- Code PR: [#242](https://github.com/yqh-core/netparse-ops-lab/pull/242)
- Code branch: `feat/dispatch-02b5-dialog-media-trust-runtime-2026-12-15`
- Validated PR head: `305ae44c7c48403a385f6388458f982f4c5f3c9c`
- Merge SHA: `42d4ed1036378e3011af3fceab0048d8a0cab103`
- PR #242 is merged.

## Live-main audit and implementation decisions

1. Reused the existing strict `build_per_dialog_media_lifecycle` association. It only emits a private context after exact observation scope, Call-ID + full two-tag set, unique Dialog, exact negotiation ID, offer/answer frame match and unique answer event are all derived. No tuple/port/SSRC/timestamp fallback was added.
2. Added optional internal `internal_rtp_stop_context_sink` to that builder. The raw call identity remains process-local and is cleared after Service consumption. The public lifecycle payload remains opaque and backward-compatible.
3. Added immutable `RtpStopTrustRuntime` host container. It freezes policy_scope, verifies trusted_site_id matches policy scope site, and holds only host-provided signed provider, host UTC source, capture clock provider, key resolver and collector registry.
4. Added `configure_rtp_stop_trust_runtime()` for host bootstrap only. Runtime is stored in `app.state`, defaults to None and cannot be supplied via HTTP Form/JSON, upload metadata or capture_context.
5. Single capture may use the optional runtime. Batch deliberately remains not_assessed and does not reuse identities/timestamps across files.
6. The runtime sequence is: exact private Dialog/SDP binding -> one signed capture calibration with registered collector identity -> one host UTC sample -> signed media policy + signed continuity using the same UTC sample -> existing `assess_rtp_stop_candidate`.
7. Missing/ambiguous provider, invalid clock, scope mismatch, unregistered/revoked collector, unverified dialog/SDP, unapproved direction or incomplete evidence stay not_assessed/unknown; no NOC finding is enabled.

## Initial CI issue and repair

The first PR #242 run failed all four Python versions because it temporarily added `media_leg_id` and `media_epoch_id` to the public per-Dialog RTP-stop projection. Existing privacy/compatibility tests require those opaque MediaLeg IDs not to appear there.

Repair:
- Removed both IDs from public projection.
- Kept identity mapping inside the Service only.
- Rebuilt the public per-Dialog projection from the updated MediaLeg assessment only when a host runtime is explicitly configured.
- Default runtime=None path still builds once and preserves the old output shape.
- No tests or performance gates were skipped or relaxed.

## Exact-head PR #242 final validation

- Parser CI [49475814355](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49475814355): SUCCESS.
- Project Integrity [49475814310](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49475814310): SUCCESS.
- Python 3.10–3.13 all SUCCESS.
- TShark 5.0.0 selected IMS/D1-B/LinkType-PCAPNG/IP fragment suites SUCCESS.
- TCP 10 MiB full/diagnostics and inline/on-demand SUCCESS.
- TCP 100 MiB full on-demand: 82,578 packets, report 98,183,248 B, 28.275365 s, peak RSS 830,500,864 B.
- TCP 100 MiB paging/export: analysis 30.683197 s, page-query median 6.984 ms, full export 2.377381 s, peak RSS 561,131,520 B.
- Same-run base/PR A/B: baseline mean RSS 836,972,544 B; PR mean RSS 830,537,728 B; reduction 6,434,816 B / 0.7688%. Baseline mean elapsed 28.006002 s; PR mean 28.030948 s (+0.024946 s / 0.0891%). Both report bytes 98,183,650; delta 0; semantic and count parity true; resource and elapsed gates passed.
- Adversarial interval complexity SUCCESS.
- High-cardinality 16k/32k/64k reverse-disjoint and random-shuffle, full and diagnostics-only SUCCESS. Sortedcontainers 64k: reverse-disjoint full 0.734387 s / diagnostics 0.624966 s; random-shuffle full 1.159437 s / diagnostics 1.032198 s. These are observations, not guaranteed complexity claims.

## Main post-merge status at handoff

- Merge SHA: `42d4ed1036378e3011af3fceab0048d8a0cab103`.
- Main Project Integrity [49477144580](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49477144580): SUCCESS.
- Main Parser CI [49477144495](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49477144495): Python 3.10–3.13 SUCCESS; TShark 5.0.0 SUCCESS; TCP performance job still IN_PROGRESS at the last check. Re-check final job conclusion before claiming main post-merge complete.
- Documentation/state PR #243 will update README, docs index, roadmap, R&D control tower and PROJECT_STATE to reflect the main post-merge terminal status.

## Current limitations (must not be overstated)

- 02B.5 merged a host-bootstrap runtime boundary and exact Dialog/SDP side-channel, not deployment-specific production providers.
- Production startup still leaves runtime unset until host config supplies real trusted UTC, signed clock calibration provider, policy/continuity provider, key resolver and collector registry.
- No vendor KMS/Vault adapter, workload identity or audit integration is delivered.
- No authorized field capture/calibration validation is delivered.
- No public RTP-stop candidate or NOC root-cause alert is enabled by default. RTP-stop stays not_assessed until all real evidence is connected and 02B.7 integrated acceptance passes.
- Product remains v0.3.1 local Preview, non-production. KB v1.8.0 / 21 rules (13 active / 8 planned), active synthetic-only; field-confirmed=0, production-verified=0; D1-A BLOCKED; D1-C NOT_SELECTED.

## Next work package

**02B.6 fail-closed Finding/NOC output**, after checking main post-merge Parser CI final status and completing docs/state sync.

- Only allow an internal candidate to become a user-visible Finding if the trusted runtime, exact Dialog/SDP/MediaLeg, capture completeness, clock, policy and continuity gates all pass.
- Use severity/confidence/completeness separately; do not claim packet loss, playback silence, MOS or endpoint fault.
- Missing/ambiguous/expired/revoked evidence remains not_assessed/unknown; no alert.
- Public report contains only opaque references, stable reason codes and frame evidence. Never output Call-ID, SIP tags, secret/envelope/reference, provider backend identity, private media endpoints or audio payload.
- 02B.7 then adds full positive/negative/unknown/ambiguous/clock/drop/privacy/resource integration tests.
- D2.5-B1 failure-domain-aware Finding/KB remains after Stage 02B closes, not parallel.

## Session recovery sequence

1. Read live main SHA, PR #243 state, latest Parser CI and Project Integrity.
2. Read `PROJECT_STATE.json` current_work_package, `session_state_sync_2026_12_15_02b5`, and this memo.
3. Re-read docs/85 implementation contract.
4. Continue 02B.6 only if the exact Dialog/MediaLeg gates remain as documented; no broad protocol expansion.

GitHub Issues are disabled in this repository (API 410). Use docs, PROJECT_STATE, PRs, CI and dated handoff as durable project memory.


## Final main post-merge closeout

- Main merge SHA: `42d4ed1036378e3011af3fceab0048d8a0cab103`.
- Main post-merge Project Integrity [49477144580](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49477144580): SUCCESS.
- Main post-merge Parser CI [49477144495](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49477144495): SUCCESS.
- Python 3.10–3.13 all SUCCESS; TShark 5.0.0 oracle SUCCESS; TCP post-merge 10 MiB benchmark SUCCESS.
- No 02B.5 post-merge regression detected.

The local Preview still has runtime unset and RTP-stop remains not_assessed. A successful CI is not equivalent to a deployed host provider, production credentials, registered live collector or authorized field validation.
