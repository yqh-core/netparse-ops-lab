"""Versioned snapshot of the IANA TCP Option Kind registry.

Source: https://www.iana.org/assignments/tcp-parameters
IANA registry last updated: 2026-11-12
Snapshot reviewed: 2026-11-30

The registry is dynamic. Refresh this table during release preparation; do not
silently treat this snapshot as a live IANA lookup.
"""
from __future__ import annotations

IANA_TCP_OPTION_REGISTRY_LAST_UPDATED = "2026-11-12"
IANA_TCP_OPTION_REGISTRY_SNAPSHOT_DATE = "2026-11-30"
IANA_TCP_OPTION_REGISTRY_URL = "https://www.iana.org/assignments/tcp-parameters"

TCP_OPTION_NAMES = {
    0: "End of Option List",
    1: "No-Operation",
    2: "Maximum Segment Size",
    3: "Window Scale",
    4: "SACK Permitted",
    5: "Selective Acknowledgment",
    6: "Echo (obsolete)",
    7: "Echo Reply (obsolete)",
    8: "Timestamps",
    9: "Partial Order Connection Permitted (obsolete)",
    10: "Partial Order Service Profile (obsolete)",
    11: "CC (obsolete)",
    12: "CC.NEW (obsolete)",
    13: "CC.ECHO (obsolete)",
    14: "TCP Alternate Checksum Request (obsolete)",
    15: "TCP Alternate Checksum Data (obsolete)",
    16: "Skeeter (legacy assignment)",
    17: "Bubba (legacy assignment)",
    18: "Trailer Checksum Option",
    19: "MD5 Signature Option (obsoleted by TCP-AO)",
    20: "SCPS Capabilities",
    21: "Selective Negative Acknowledgements",
    22: "Record Boundaries",
    23: "Corruption Experienced",
    24: "SNAP",
    26: "TCP Compression Filter",
    27: "Quick-Start Response",
    28: "User Timeout Option (UTO)",
    29: "TCP Authentication Option (TCP-AO)",
    30: "Multipath TCP (MPTCP)",
    34: "TCP Fast Open Cookie",
    69: "Encryption Negotiation (TCP-ENO)",
    172: "Accurate ECN Order 0 (AccECN0)",
    174: "Accurate ECN Order 1 (AccECN1)",
    253: "RFC 3692 Experiment 1",
    254: "RFC 3692 Experiment 2",
}

TCP_OPTION_KNOWN_UNAUTHORIZED = frozenset({31, 32, 33, 70, 76, 77, 78})
TCP_OPTION_RESERVED_RANGES = (
    (31, 33), (35, 68), (70, 70), (71, 75), (76, 78),
    (79, 171), (173, 173), (175, 252),
)
TCP_OPTION_UNASSIGNED = frozenset({25, 255})
TCP_OPTION_EXPERIMENTAL = frozenset({253, 254})
TCP_OPTION_KNOWN_INCOMPATIBLE = frozenset({28})

# Numeric Length values explicitly listed by IANA. Kinds with an empty or N
# Length cell are intentionally not given a fabricated fixed length here.
TCP_OPTION_FIXED_LENGTHS = {
    2: 4, 3: 3, 4: 2, 6: 6, 7: 6, 8: 10, 9: 2, 10: 3,
    14: 3, 18: 3, 19: 18, 27: 8, 28: 4,
}
TCP_OPTION_VARIABLE_LENGTH_KINDS = frozenset({5, 15, 30, 69, 172, 174, 253, 254})
TCP_OPTION_LENGTH_RULES = {
    **{kind: str(length) for kind, length in TCP_OPTION_FIXED_LENGTHS.items()},
    **{kind: "N" for kind in TCP_OPTION_VARIABLE_LENGTH_KINDS},
    34: "variable",
    0: "single-octet",
    1: "single-octet",
}


def tcp_option_registry_entry(kind: int) -> dict:
    """Return the versioned IANA name/status/length rule for one Kind octet."""
    if isinstance(kind, bool) or not isinstance(kind, int) or not 0 <= kind <= 255:
        raise ValueError("TCP Option Kind must be an integer in range 0..255")

    if kind in TCP_OPTION_EXPERIMENTAL:
        status = "Experimental (RFC 3692; explicit experiments only; not for defaults)"
    elif kind in TCP_OPTION_KNOWN_INCOMPATIBLE:
        status = "Assigned (also known incompatible deployment)"
    elif kind in TCP_OPTION_KNOWN_UNAUTHORIZED:
        status = "Reserved (known unauthorized use)"
    elif any(start <= kind <= end for start, end in TCP_OPTION_RESERVED_RANGES):
        status = "Reserved"
    elif kind in TCP_OPTION_UNASSIGNED:
        status = "Unassigned"
    else:
        status = "Assigned"

    if kind in TCP_OPTION_NAMES:
        name = TCP_OPTION_NAMES[kind]
    elif status.startswith("Reserved"):
        suffix = " (known unauthorized deployment)" if kind in TCP_OPTION_KNOWN_UNAUTHORIZED else ""
        name = f"Reserved Option {kind}{suffix}"
    else:
        name = f"Unassigned Option {kind}"

    if kind in TCP_OPTION_EXPERIMENTAL:
        iana_note = (
            "IANA: use only for explicitly configured experiments; MUST NOT be shipped "
            "as an implementation default. IANA also records improper use of these "
            "codepoints in shipping products."
        )
    elif kind in TCP_OPTION_KNOWN_UNAUTHORIZED:
        iana_note = (
            "IANA records deployment without proper assignment; prefer an IANA-assigned "
            "codepoint to avoid future compatibility conflicts."
        )
    elif kind in TCP_OPTION_KNOWN_INCOMPATIBLE:
        iana_note = "IANA records deployments incompatible with this option's documented use."
    else:
        iana_note = None

    return {
        "kind": kind,
        "name": name,
        "iana_status": status,
        "length_rule": TCP_OPTION_LENGTH_RULES.get(kind),
        "iana_note": iana_note,
    }
