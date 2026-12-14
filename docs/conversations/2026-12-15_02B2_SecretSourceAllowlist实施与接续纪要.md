# 2026-12-15 · 02B.2 Secret Source allowlist 合并与 02B.3 接续

## Main / PR
- Repo: yqh-core/netparse-ops-lab
- Previous main: 5ca948830ecbfa6d743f94d0503af0b88ba84e56
- PR: [#235](https://github.com/yqh-core/netparse-ops-lab/pull/235)
- Final exact head: 66391a417b71f718a9cb584af1035df1cba95686
- Merge commit / current main: 0ac2dff04d91cd13ae1883157d2fbb2be29d1671

## 02B.2 delivery
- Added platform-neutral RtpStopSecretSource Protocol and AllowlistedRtpStopTrustKeyResolver.
- Trusted bootstrap maps exact (record_type, issuer_id, key_id) -> secret_reference.
- Envelope schema unchanged; no secret_reference inside signed record.
- Resolver checks purpose/issuer/key ID, active/revoked, not-before/not-after before secret access.
- Unknown/cross-purpose/revoked/future/expired entries do not call source.
- No key caching; bytes length 32–4096 only; source errors sanitized; allowlist snapshot sealed.
- No vendor KMS/Vault SDK, workload identity, audit implementation or actual KMS/Vault integration. This is a boundary contract, not production deployment.

## CI exact-head
- Parser CI: [49335132445](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49335132445) SUCCESS.
- Project Integrity: [49335132637](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49335132637) SUCCESS.
- Main post-merge Parser CI: [49337265962](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49337265962) SUCCESS.
- Main post-merge Project Integrity: [49337266080](https://github.com/yqh-core/netparse-ops-lab/actions/runs/49337266080) SUCCESS.
- Python 3.10–3.13 each 640 passed / 2 skipped.
- TShark 5.0.0: synthetic IMS/D1-B/LinkType-PCAPNG/IPv4-IPv6 fragments all passed.
- TCP: 10 MiB full/diagnostics + inline/on-demand, 100 MiB full, 100 MiB paging/export, same-run A/B, adversarial interval, 64k reverse/shuffled high-cardinality all passed.
- 100 MiB A/B: baseline median RSS 836,831,232 B; PR 830,447,616 B (-0.7628%); baseline elapsed 24.691781s; PR 24.579178s (-0.456%); report 98,183,650 B both sides; zero report delta; all parity true.

## Product boundary
- v0.3.1 local Preview, not production.
- RTP-stop remains not_assessed until all trust inputs and Service chain are authenticated.
- No raw PCAP, secret, credential, private identity, phone number or audio submitted.

## Next unique code package: 02B.3 collector identity + continuity attestation registry
Inspect and reuse existing:
- `netparse/rtp_stop_trust.py` exact signed envelope and continuity verifier
- `netparse/rtp_stop_secret_source.py` issuer/key allowlist contract
- `netparse/rtp_stop_service.py` timestamp basis and provider/resolver wiring boundary
- `netparse/capture_observation.py` interface, Section, timestamp, drop/truncation and direction facts

Next slice should define trusted bootstrap registration for collector_id/sensor_id/issuer, uniqueness, validity/revocation, exact capture/Section/interface/sensor binding, and what external signed continuity manifest fields are authenticated. Do not infer identity from PCAP metadata or user request. Keep the 02B subpackages sequential: after 02B.3, 02B.4 trusted UTC/Observation clock, 02B.5 exact Dialog/Fork/SDP/media-epoch Service wiring, 02B.6 fail-closed NOC Findings, 02B.7 integrated acceptance.

D2.5-B1 failure-domain Finding/KB is blocked until all Stage 02B work closes.


## Main post-merge final status
- Main Parser CI 49337265962: SUCCESS.
- Main Project Integrity 49337266080: SUCCESS.
- PR #236 state/document sync records the final terminal results and 02B.3 next package.
