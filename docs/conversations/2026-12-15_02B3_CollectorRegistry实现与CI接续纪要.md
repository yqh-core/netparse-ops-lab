# 2026-12-15 · 02B.3 Collector Registry 实施与接续纪要

## 基线

- Repo: `yqh-core/netparse-ops-lab`
- main at work start: `f81c45bfb10919cf405866b6d41ba2bdaf18adcf`
- prior completed package: 02B.2 Secret Source / issuer allowlist, PR #235 merged at `0ac2dff04d91cd13ae1883157d2fbb2be29d1671`; docs/state merge PR #236 at `f81c45bfb10919cf405866b6d41ba2bdaf18adcf`.
- current package: `DISPATCH-IMS-RTP-STOP-02B-SERVICE-TRUST-INTEGRATION / 02B.3`
- branch: `feat/dispatch-rtp-collector-registry-02b3-2026-12-15`
- PR: [#237](https://github.com/yqh-core/netparse-ops-lab/pull/237)
- latest code head: `da856fc25d78ddb2db1dd5d21a89cb67f0632663`
- PR #237 merged into main at `f3eecc177aaaca978bc82df629de2e4f2c63c6cb` after all exact-head checks passed.

## Implementation on PR #237

1. Added `netparse/rtp_stop_collector.py`:
   - `RtpStopCollectorBinding`: exact issuer / collector / sensor / site, validity window, active/revoked status.
   - `RtpStopCollectorRegistry`: trusted-bootstrap-only immutable snapshot; duplicate and invalid binding rejection; exact authorization with stable reason codes; redacted repr.
   - Registration does not assert capture continuity or physical network health.
2. `rtp_stop_trust.py`:
   - continuity manifest HMAC verification remains first;
   - after signature success, exact registry identity/site authorization is required;
   - missing registry, unknown/mismatch, revoked, future or expired registration fails closed.
3. `rtp_stop_service.py`:
   - trust-resolution helper now requires collector registry before provider lookup;
   - no registry means incomplete trust inputs and no provider call.
4. Added unit/integration tests for positive, unknown identity, issuer/collector mismatch, sensor/site mismatch, tampered signature, revoked/future/expired, invalid/duplicate bootstrap entries, immutability, and absent registry.
5. Added 02B.3 design/acceptance contract: `docs/83_02B.3_Collector_Identity_Registry与Continuity_Attestation实施合同_2026-12-15.md` (in PR branch).

## Exact-head validation snapshot

- Project Integrity: run [49344280728](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49344280728) SUCCESS.
- Parser CI: run [49344280746](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49344280746) SUCCESS.
- Merge: `f3eecc177aaaca978bc82df629de2e4f2c63c6cb`.
- Main post-merge Parser CI: run [49346014222](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49346014222) IN_PROGRESS at docs sync; Python 3.10–3.13 jobs already SUCCESS. Main post-merge Project Integrity [49346014722](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49346014722) SUCCESS.
- Python 3.10 / 3.11 / 3.12 / 3.13: each 658 passed / 2 skipped.
- TShark 5.0.0 IMS, D1-B, LinkType/PCAPNG, IPv4/IPv6 fragment oracle: SUCCESS (46 field comparisons; pass).
- TCP performance job:
  - 10 MiB full vs diagnostics-only: SUCCESS.
  - inline vs selected-frame on-demand: SUCCESS.
  - 100 MiB full with on-demand details: SUCCESS.
  - 100 MiB paging + full export: SUCCESS.
  - same-run base-vs-PR session-facts A/B: SUCCESS; RSS -1,378,304 B / -0.166%; elapsed +0.2984%; report bytes unchanged; semantic/count parity true.
  - adversarial interval insertion: SUCCESS.
  - high-cardinality reverse/shuffled intervals: SUCCESS through 64k intervals.
- Initial test-only mismatch on an earlier head (unknown issuer changed without matching collector_id) was corrected: latest head separates unknown collector from issuer/collector mismatch. Current four Python runs all pass.
- No TCP parser, TShark dissector, resource limit or performance threshold was relaxed.

## Critical runtime boundary

This PR does **not** wire the helper into production `service.py` / NOC runtime. Current `service.py` still calls `assess_rtp_stop_candidate(media_leg, capture_quality)` without authenticated policy/continuity inputs. The helper `resolve_rtp_stop_trust_inputs` is not yet on the production analysis call path. Therefore RTP-stop remains `not_assessed`; this PR is a trust-boundary building block, not a working media-silence diagnostic.

Also, the host must source `policy_scope.site_id` from trusted service/site configuration, not from uploaded metadata or end-user request fields. CaptureContext's sensor_id/capture_point/role may describe an observation but cannot establish collector identity.

## 02B.4 design guardrails

Reuse existing D2.4 `ClockEvidence` field semantics; do not create a parallel clock model.
- Separate trusted host/server UTC for record/registry validity from capture-clock calibration.
- `capture_context_from_metadata` accepts user-supplied metadata; a client-supplied `validity=verified` is not authentication.
- Clock provenance must come from a trusted collector/authority signature or trusted host-managed registry/attestation.
- Preserve raw packet timestamps and the existing exact input digest + capture/Section/interface basis.
- Require reference clock/time scale, offset convention (sensor minus reference), uncertainty, source, evidence refs, sync method and explicit validity window.
- Never infer UTC from PCAP timestamp resolution, local timezone, PCAPNG timestamp offset, one-way packet arrival delta or client-provided JSON.
- Missing/expired/ambiguous clock evidence stays unavailable / not_assessed; no extrapolation.

## Next actions

1. Poll PR #237 Parser CI run 49344280746 until terminal.
2. If and only if every required job is SUCCESS, merge PR #237 at its exact latest head.
3. Verify main post-merge Parser CI and Project Integrity; record the new main SHA and run IDs.
4. Only then begin 02B.4 detailed implementation contract and code.
5. 02B.5 exact Dialog/Fork/SDP revision/MediaLeg runtime wiring; 02B.6 fail-closed Finding/NOC; 02B.7 integrated acceptance.
6. D2.5-B1 failure-domain-aware Finding/KB remains sequenced after all Stage 02B gates.


## Final merge state

PR #237 is merged at `f3eecc177aaaca978bc82df629de2e4f2c63c6cb`. The exact-head Parser CI and Project Integrity both passed. Main post-merge Project Integrity passed; Parser CI run 49346014222 was in progress when this handoff was synchronized. Check that run before beginning 02B.4.


## Final main post-merge closeout

- Main Parser CI [49346014222](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49346014222): SUCCESS.
- Main Project Integrity [49346968365](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49346968365): SUCCESS.
- Latest main after docs PR #239: `ac5a750ca2a9a761301b13bb1cdacb536b799799`.
- PR #239 exact-head Project Integrity [49346693357](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49346693357): SUCCESS.
- Full PR-head TCP gates (10 MiB, inline/on-demand, 100 MiB full, paging/export, same-run A/B, adversarial and high-cardinality) passed. Main push run also passed high-cardinality reverse/shuffled 64k benchmark; its same-run A/B step is skipped on push (that A/B was proven on the PR-head run).
- Start 02B.4 using docs/84, reusing D2.4 ClockEvidence and authenticating provenance. No client-supplied `validity=verified` may be trusted.
