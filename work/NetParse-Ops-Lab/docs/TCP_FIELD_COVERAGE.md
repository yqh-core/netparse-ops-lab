# TCP Field Coverage and Acceptance Contract

Baseline v0.3.1 Preview. Active review 2026-11-30. M1 status: IN_PROGRESS.

## Offset conventions
Offsets are absolute from captured-frame start; TCP-local offsets add link/network header length. Bit offset is zero-based from frame start, bit 0 the most significant bit. Multi-byte fields use network byte order. Each field should expose raw bytes, raw value, decoded value, width, byte/bit offset, status and normative source. Stable TCP field IDs are defined by Schema v1.0.0 in `netparse/field_schema.py`; machine-readable mirror: `docs/TCP_FIELD_SCHEMA_V1.json`. `FieldNode.id` is a field-type ID; repeated fields are distinguished by absolute byte offset and order.

## Fixed header
| TCP-local location | Field | Width | Implementation and rule |
|---|---|---:|---|
| 0 | Source Port | 16 | Implemented, unsigned network order |
| 2 | Destination Port | 16 | Implemented, unsigned network order |
| 4 | Sequence Number | 32 | Raw value; SYN consumes one sequence number |
| 8 | Acknowledgment Number | 32 | Raw value; meaningful when ACK is set |
| 12 bits 0–3 | Data Offset | 4 | 32-bit words; valid minimum 5 |
| 12 bits 4–6 | Reserved | 3 | Non-zero warning |
| 12 bit 7 | AE | 1 | Accurate ECN flag, formerly NS |
| 13 | CWR/ECE/URG/ACK/PSH/RST/SYN/FIN | 8×1 | Individual fields and bit-offset assertions |
| 14 | Window | 16 | Raw field; scaling is session-derived |
| 16 | Checksum | 16 | IPv4/IPv6 pseudo-header verification when complete |
| 18 | Urgent Pointer | 16 | Meaningful when URG is set |
| 20..Data Offset×4 | Options | variable | Kind/Length/Value, option-specific decoder |
| Data Offset×4..end | Payload | variable | Captured bytes/length; invalid header is not reclassified |

Reserved/AE and classic flag bit numbering is independently asserted; TShark byte positions are not used as a bit-offset oracle.

## IANA Option Kind inventory (reviewed 2026-11-30)
IANA is a living registry. The reviewed source snapshot was last updated 2026-11-12 and reviewed on 2026-11-30; the complete 0..255 classification is mirrored in `docs/TCP_OPTION_REGISTRY_2026-11-12.json` and must be refreshed during release preparation.

| Kind | Registry entry/range | Project state |
|---:|---|---|
| 0/1 | EOL/NOP | One-byte controls; EOL remainder retained as padding |
| 2/3/4/5/8 | MSS/Window Scale/SACK Permitted/SACK/Timestamps | Semantic decode with length/boundary checks |
| 6–7, 9–13 | Obsolete Echo, Partial Order and CC options | Named, raw-only |
| 14–15 | Alternate Checksum Request/Data | Named, raw-only |
| 16–18 | Skeeter, Bubba, Trailer Checksum | Named, raw-only |
| 19 | TCP MD5 Signature | Digest bytes extracted; no authentication verification |
| 20–24 | SCPS/SNE/Record Boundaries/Corruption/SNAP | Named, raw-only |
| 25 | Unassigned | Raw-only |
| 26–27 | TCP Compression Filter/Quick-Start | Named, raw-only |
| 28 | User Timeout | G + 15-bit timeout; zero warns; registry notes incompatible deployments |
| 29 | TCP-AO | KeyID/RNextKeyID/MAC bytes split; no verification without keys/context |
| 30 | MPTCP | Subtype/flags exposed; full MPTCP state not implemented |
| 31–33 | Reserved; known unauthorized use noted by IANA | Reserved, raw-only |
| 34 | TCP Fast Open | Length 2 empty request; even lengths 6–18 accepted; invalid/non-SYN warned |
| 35–68, 71–75, 79–171 | Reserved | Reserved, raw-only |
| 69 | TCP-ENO | Named, raw-only |
| 70, 76–78 | Reserved; known unauthorized use noted by IANA | Reserved, raw-only |
| 172/174 | AccECN0/AccECN1 | 24-bit counters in correct order; abbreviated forms/padding handled; initial SYN warned |
| 173, 175–252 | Reserved | Reserved, raw-only |
| 253–254 | RFC 3692 experimental use | Experimental, raw-only; not default deployment |
| 255 | Unassigned | Raw-only |

All well-formed options expose Kind, Length, registry status and raw Value. EOL/NOP are one-byte exceptions. Unknown/reserved/unassigned/experimental values remain raw-only.

## Stable field identity (Schema v1.0.0)

The stable schema covers the fixed header, all eight classic flags, AE, Option envelope fields, implemented semantic subfields, raw/truncated/padding values, AccECN counters, Fast Open cookie bytes, TCP derived values and session-derived effective Window. The schema separates wire, wire-decoded, raw, registry, padding, derived and session-derived categories. Display labels may change without changing field IDs.

## Semantic coverage
Semantic decoders cover EOL/NOP, MSS, Window Scale, SACK Permitted, SACK blocks, Timestamps, UTO, MD5 byte extraction, basic TCP-AO fields, MPTCP subtype/flags, Fast Open shape/length and AccECN counters. Other options are raw-only. A recognized option name does not prove semantic decoding.

## Malformed-input contract
- Missing Length, Length<2 and declared overrun: retain captured Kind/Length/value bytes, mark invalid/truncated and stop safely.
- Known option with unexpected length: retain raw data and warn; do not invent a value.
- Bytes after EOL: retain all as padding; non-zero bytes trigger an informational diagnostic.
- Unknown/reserved options: preserve bytes and continue using declared Length.
- Truncated/fragmented packets: checksum is incomplete; invalid Data Offset never converts header bytes into payload.

## Derived values and interpretation boundaries
Effective Window is directional and handshake-derived; MSS is not MTU; path MTU cannot be concluded from MSS or one arbitrary capture. Checksum findings retain offload/capture-point caveats. Retransmission/loss/duplicate ACK/fast-retransmit are evidence candidates, not automatic root causes. AccECN counters are 24-bit and need connection context for wrap interpretation.

## Verification scope
Committed TShark 4.6.6 baseline: 10 frames, 0 value mismatches, 0 byte-position mismatches, 0 frame mismatches; 22 engine-only coverage fields. Local active-workspace tests: 98 passed, 1 skipped (live TShark unavailable). The suite includes 65,024 Kind×Length combinations (254 length-coded Kinds × 256 Length octets), plus representative truncation boundaries for every length-coded Kind. Crafted tests check bit offsets and AccECN/Fast Open/malformed/EOL padding behavior.

This verifies only the committed sample and crafted unit cases. It does not establish full TCP conformance, semantic coverage of every IANA option, real-capture coverage, production readiness or engine selection.

## Open M1 acceptance
1. Expand versioned Golden PCAPs for flags, options, malformed boundaries and IPv4/IPv6.
2. Keep TShark value/byte offsets separate from independent bit assertions.
3. Verify clean installs for Python 3.10–3.13 and add authorized corpus evidence under docs/16.
4. Obtain a TShark-equipped environment for live oracle execution and record the result.

M1 remains IN_PROGRESS.


## IANA TCP Option Kind × Length verification (2026-11-30)

- Registry snapshot: IANA TCP Option Kind Numbers, registry last updated 2026-11-12; reviewed 2026-11-30. The 256 Kind octets (0..255) are represented in `docs/TCP_OPTION_REGISTRY_2026-11-12.json`.
- Classification tests independently assert the full 0..255 partition: Assigned, Assigned with known incompatible deployment (Kind 28), Reserved, Reserved with known unauthorized use (Kinds 31–33/70/76–78), Unassigned (Kinds 25/255), and RFC 3692 Experimental (Kinds 253/254).
- For every Length-coded Kind 2..255, every Length octet 0..255 is exercised: 65,024 combinations. Length 0/1 is rejected; 2..40 is parsed with raw value retention and fixed-length checks where IANA specifies a numeric length; 41..255 is treated as an overrun against the maximum 40-byte TCP option area.
- Representative truncated lengths 3/4/5/8/18/40 and missing Length are tested for each Kind 2..255. EOL/NOP one-octet handling and zero EOL padding have explicit cases.
- This verifies registry classification and parser boundary safety for the tested matrix; it does not implement semantic decoding for every assigned option or prove full TCP conformance.

M1 remains IN_PROGRESS.


## Registry deployment notes

The current IANA table includes more than a status label. Parsed Option records carry `iana_note` for the significant deployment caveats: Kinds 253/254 are only for explicitly configured experiments, must not ship as implementation defaults, and IANA notes improper use in shipping products; Kinds 31–33/70/76–78 are reserved despite known unauthorized deployments; Kind 28 is assigned but has incompatible deployments. These notes are source metadata, not a claim that a captured packet is malicious or non-compliant by itself.
