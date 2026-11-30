# NetParse Ops Lab — Active Development Worktree

Product baseline: v0.3.1 Preview. This directory is the sole active development worktree; it is not a new product release. Historical source snapshots remain under src/.

## Operator workflow
1. Load one or multiple PCAP/PCAPNG captures and label capture point/role.
2. Inspect packets, protocol stack, TCP fixed-header fields, Options and raw byte offsets.
3. Select an operational scenario and review evidence, expected signaling, RFC/IANA basis, confidence, caveats and verification steps.
4. Export reports for review.

## Current scope
Classic PCAP and basic PCAPNG, common Ethernet/VLAN/SLL/raw-IP link types, IPv4/IPv6, ARP, UDP and TCP; TCP fixed header, flags, AE, common Options, session-level evidence, bidirectional stream reassembly phase 1, bilingual UI and a committed TShark 4.6.6 Golden comparison.

## Active unreleased work
AccECN0/AccECN1 counter decoding; Fast Open option length and SYN-context checks; EOL padding and malformed/truncated Option byte preservation; explicit Starlette test dependency upper bound below 1.0.

## Limits
Stable field-ID/schema version is not frozen. Full TCP stream state-machine validation, IP fragment reassembly, application framing, real authorized corpus coverage and production parser-engine selection remain open. DNS/DHCP/SNMP/OSPF/BGP are not full analyzers. The demo is local-only and must not be exposed to untrusted networks.

TCP field identity: schema v1.0.0 (`netparse/field_schema.py`, `docs/TCP_FIELD_SCHEMA_V1.json`).

See docs/TCP_FIELD_COVERAGE.md, docs/TCP_FIELD_SCHEMA_V1.md and docs/IMPLEMENTATION_PLAN.md for current verified scope and acceptance gaps.
