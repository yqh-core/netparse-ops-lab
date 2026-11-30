# TCP Field Schema v1.0.0

Status: active contract candidate, **not yet M1 accepted**. Runtime uses netparse/field_schema.py; machine-readable mirror: docs/TCP_FIELD_SCHEMA_V1.json. Tests assert both representations are identical.

## ID rules
- IDs are stable, lowercase, dot-separated namespaced identifiers. Display names, Chinese translations, help text and UI layout may change without changing IDs.
- id identifies a field type, not a unique occurrence. Repeated SACK blocks or repeated Options share a type ID; byte_offset and their order in fields disambiguate each occurrence.
- TCP wire fields, Option-decoded fields, raw-only values, registry metadata, padding, derived values and session-derived values are separate categories.
- schema_version is 1.0.0 for registered TCP fields. Non-TCP fields remain outside this TCP schema.
- Offsets are absolute from captured-frame start. Bit offset is zero-based, with the most significant bit of each byte at the lower bit index. TCP multi-byte fields use network byte order.

## Initial v1 coverage
The schema registers all TCP fixed-header fields, eight classic flags, AE, common Option envelope fields, currently semantically decoded Option subfields, raw/truncated/padding values, AccECN counters, Fast Open cookie bytes, TCP length/checksum derived fields and the negotiated effective receive window.

## Compatibility
New fields require additive schema entries and tests. Existing IDs must not be renamed or repurposed within v1. Breaking identity/semantic changes require a new major schema version and migration notes.

## Normative basis
RFC 9293, RFC 7323, RFC 2018, RFC 3168, RFC 2385, RFC 5482, RFC 5925, RFC 7413 (including verified Erratum 4239), RFC 8684, RFC 9768 and the IANA TCP Parameter registry. IANA registry status is versioned separately from field identity.
