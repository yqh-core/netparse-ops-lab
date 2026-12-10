from __future__ import annotations

from typing import Any

MAX_DIAMETER_MESSAGE_BYTES = 1024 * 1024
MAX_DIAMETER_AVPS = 4096
MAX_AVP_NESTING = 8

_BASE_COMMANDS = {
    257: "CER/CEA", 258: "RAR/RAA", 271: "ACR/ACA",
    265: "AAR/AAA", 274: "ASR/ASA", 275: "STR/STA",
    280: "DWR/DWA", 282: "DPR/DPA",
}
_CX_COMMANDS = {
    300: "UAR/UAA", 301: "SAR/SAA", 302: "LIR/LIA", 303: "MAR/MAA",
}
_SH_COMMANDS = {
    306: "UDR/UDA", 307: "PUR/PUA", 308: "SNR/SNA", 309: "PNR/PNA",
}
_AVP_NAMES = {
    # IETF/base Diameter namespace (Vendor-Id absent or zero), synchronized
    # against the IANA AAA Parameters registry.
    1: "User-Name", 8: "Framed-IP-Address", 33: "Proxy-State",
    257: "Host-IP-Address", 258: "Auth-Application-Id", 259: "Acct-Application-Id",
    260: "Vendor-Specific-Application-Id", 261: "Redirect-Host-Usage",
    262: "Redirect-Max-Cache-Time", 263: "Session-Id", 264: "Origin-Host",
    265: "Supported-Vendor-Id", 266: "Vendor-Id", 267: "Firmware-Version",
    268: "Result-Code", 269: "Product-Name", 270: "Session-Binding",
    271: "Session-Server-Failover", 272: "Multi-Round-Time-Out",
    273: "Disconnect-Cause", 274: "Auth-Request-Type", 276: "Auth-Grace-Period",
    277: "Auth-Session-State", 278: "Origin-State-Id", 279: "Failed-AVP",
    280: "Proxy-Host", 281: "Error-Message", 282: "Route-Record",
    283: "Destination-Realm", 284: "Proxy-Info", 285: "Re-Auth-Request-Type",
    287: "Accounting-Sub-Session-Id", 291: "Authorization-Lifetime",
    292: "Redirect-Host", 293: "Destination-Host", 294: "Error-Reporting-Host",
    295: "Termination-Cause", 296: "Origin-Realm", 297: "Experimental-Result",
    298: "Experimental-Result-Code", 299: "Inband-Security-Id",
    300: "E2E-Sequence", 301: "DRMP",
    363: "Accounting-Input-Octets", 364: "Accounting-Output-Octets",
    365: "Accounting-Input-Packets", 366: "Accounting-Output-Packets",
    367: "MIP-MSA-Lifetime",
    368: "SIP-Accounting-Information", 369: "SIP-Accounting-Server-URI",
    370: "SIP-Credit-Control-Server-URI", 371: "SIP-Server-URI",
    372: "SIP-Server-Capabilities", 373: "SIP-Mandatory-Capability",
    374: "SIP-Optional-Capability", 375: "SIP-Server-Assignment-Type",
    376: "SIP-Auth-Data-Item", 377: "SIP-Authentication-Scheme",
    378: "SIP-Item-Number", 379: "SIP-Authenticate", 380: "SIP-Authorization",
    381: "SIP-Authentication-Info", 382: "SIP-Number-Auth-Items",
    383: "SIP-Deregistration-Reason", 384: "SIP-Reason-Code",
    385: "SIP-Reason-Info", 386: "SIP-Visited-Network-Id",
    387: "SIP-User-Authorization-Type", 388: "SIP-Supported-User-Data-Type",
    389: "SIP-User-Data", 390: "SIP-User-Data-Type",
    391: "SIP-User-Data-Contents", 392: "SIP-User-Data-Already-Available",
    393: "SIP-Method",
    480: "Accounting-Record-Type", 483: "Accounting-Realtime-Required",
    485: "Accounting-Record-Number",
}

# 3GPP Cx/Sh AVPs use Vendor-Id 10415. The AVP code must be
# interpreted together with this Vendor-Id; the same code in another vendor
# namespace must remain unknown.
_THREEGPP_AVP_NAMES = {
    600: "Visited-Network-Identifier", 601: "Public-Identity",
    602: "Server-Name", 603: "Server-Capabilities",
    604: "Mandatory-Capability", 605: "Optional-Capability",
    606: "User-Data", 607: "SIP-Number-Auth-Items",
    608: "SIP-Authentication-Scheme", 609: "SIP-Authenticate",
    610: "SIP-Authorization", 611: "SIP-Authentication-Context",
    612: "SIP-Auth-Data-Item", 613: "SIP-Item-Number",
    614: "Server-Assignment-Type", 615: "Deregistration-Reason",
    616: "Reason-Code", 617: "Reason-Info", 618: "Charging-Information",
    619: "Primary-Event-Charging-Function-Name",
    620: "Secondary-Event-Charging-Function-Name",
    621: "Primary-Charging-Collection-Function-Name",
    622: "Secondary-Charging-Collection-Function-Name",
    623: "User-Authorization-Type", 624: "User-Data-Already-Available",
    625: "Confidentiality-Key", 626: "Integrity-Key",
    627: "User-Data-Request-Type",
    700: "User-Identity", 701: "MSISDN", 702: "User-Data",
    703: "Data-Reference", 704: "Service-Indication",
    705: "Subs-Req-Type", 706: "Requested-Domain",
    707: "Current-Location", 708: "Identity-Set",
}


def _command_name(application_id: int, code: int) -> str | None:
    if application_id == 16777216:
        return _CX_COMMANDS.get(code)
    if application_id == 16777217:
        return _SH_COMMANDS.get(code)
    return _BASE_COMMANDS.get(code)


def _parse_avps(data: bytes, *, max_count: int = MAX_DIAMETER_AVPS) -> tuple[list[dict[str, Any]], str | None]:
    avps = []
    offset = 0
    while offset < len(data):
        if len(avps) >= max_count:
            return avps, "Diameter AVP count exceeds the parser limit"
        if len(data) - offset < 8:
            return avps, "Diameter AVP header is truncated"
        code = int.from_bytes(data[offset:offset + 4], "big")
        flags = data[offset + 4]
        length = int.from_bytes(data[offset + 5:offset + 8], "big")
        if length < 8:
            return avps, "Diameter AVP length is smaller than its header"
        has_vendor = bool(flags & 0x80)
        header_length = 12 if has_vendor else 8
        if length < header_length or offset + length > len(data):
            return avps, "Diameter AVP length exceeds its message boundary"
        vendor_id = int.from_bytes(data[offset + 8:offset + 12], "big") if has_vendor else None
        value_start = offset + header_length
        value_length = length - header_length
        avp: dict[str, Any] = {
            "code": code,
            "name": (_THREEGPP_AVP_NAMES.get(code, f"AVP-{code}") if has_vendor and vendor_id == 10415 else (_AVP_NAMES.get(code, f"AVP-{code}") if not has_vendor or vendor_id == 0 else f"AVP-{code}")),
            "flags": flags,
            "mandatory": bool(flags & 0x40),
            "protected": bool(flags & 0x20),
            "vendor_specific": has_vendor,
            "vendor_id": vendor_id,
            "length": length,
            "value_length": value_length,
        }
        # Do not return arbitrary AVP values: they may carry identities, session
        # identifiers, authentication material, or operator-specific subscriber data.
        if (not has_vendor or vendor_id == 0) and code in {268, 258, 266, 265, 278} and value_length == 4:
            avp["unsigned32"] = int.from_bytes(data[value_start:value_start + 4], "big")
        avps.append(avp)
        padded_length = (length + 3) & ~3
        if offset + padded_length > len(data):
            return avps, "Diameter AVP alignment padding exceeds its message boundary"
        offset += padded_length
    return avps, None


def parse_diameter_messages(payload: bytes, *, max_messages: int = 256) -> dict[str, Any]:
    """Split one SCTP user message into bounded Diameter messages by Message-Length.

    The returned objects contain decoded metadata only; raw Diameter bytes and AVP
    values are never retained in the result.
    """
    messages: list[dict[str, Any]] = []
    offset = 0
    error = None
    while offset < len(payload):
        remaining = len(payload) - offset
        if len(messages) >= max_messages:
            error = "Diameter message count exceeds the per-user-message limit"
            break
        if remaining < 20:
            error = "trailing Diameter bytes are shorter than the 20-byte base header"
            break
        if payload[offset] != 1:
            error = "Diameter version is not 1 at the next message boundary"
            break
        message_length = int.from_bytes(payload[offset + 1:offset + 4], "big")
        if message_length < 20:
            error = "Diameter Message-Length is smaller than 20"
            break
        if message_length > MAX_DIAMETER_MESSAGE_BYTES:
            error = "Diameter Message-Length exceeds the 1 MiB parser limit"
            break
        if message_length > remaining:
            error = "Diameter message is incomplete within the SCTP user message"
            break
        parsed = parse_diameter_message(payload[offset:offset + message_length])
        if parsed is None or parsed.get("status") != "ok":
            error = (parsed or {}).get("error") or "Diameter message could not be decoded"
            break
        messages.append({"offset": offset, "length": message_length, "message": parsed})
        offset += message_length
    return {
        "messages": messages,
        "message_count": len(messages),
        "consumed_bytes": offset,
        "remainder_bytes": len(payload) - offset,
        "error": error,
    }


def parse_diameter_message(payload: bytes) -> dict[str, Any] | None:
    """Parse a Diameter base header and AVP metadata; sensitive AVP values are discarded."""
    if len(payload) < 1 or payload[0] != 1:
        return None
    if len(payload) < 20:
        return {"status": "malformed", "error": "Diameter base header is shorter than 20 bytes"}
    message_length = int.from_bytes(payload[1:4], "big")
    if message_length < 20:
        return {"status": "malformed", "error": "Diameter message length is smaller than 20 bytes"}
    if message_length > MAX_DIAMETER_MESSAGE_BYTES:
        return {"status": "rejected", "error": "Diameter message exceeds the 1 MiB parser limit"}
    if message_length > len(payload):
        return {"status": "truncated", "error": "Diameter message is shorter than its header length"}
    if message_length < len(payload):
        trailing_length = len(payload) - message_length
    else:
        trailing_length = 0
    flags = payload[4]
    command_code = int.from_bytes(payload[5:8], "big")
    application_id = int.from_bytes(payload[8:12], "big")
    hop_by_hop = int.from_bytes(payload[12:16], "big")
    end_to_end = int.from_bytes(payload[16:20], "big")
    avps, error = _parse_avps(payload[20:message_length])
    status = "malformed" if error else "ok"
    result_codes = [
        item["unsigned32"] for item in avps
        if item["code"] == 268 and "unsigned32" in item
    ]
    return {
        "status": status,
        "error": error,
        "version": payload[0],
        "message_length": message_length,
        "trailing_data_length": trailing_length,
        "request": bool(flags & 0x80),
        "proxiable": bool(flags & 0x40),
        "error_flag": bool(flags & 0x20),
        "retransmitted": bool(flags & 0x10),
        "command_code": command_code,
        "command_name": _command_name(application_id, command_code),
        "application_id": application_id,
        "hop_by_hop": hop_by_hop,
        "end_to_end": end_to_end,
        "avp_count": len(avps),
        "avps": avps,
        "result_codes": result_codes,
    }
