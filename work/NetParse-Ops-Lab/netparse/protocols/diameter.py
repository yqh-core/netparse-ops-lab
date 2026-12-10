from __future__ import annotations

from typing import Any

MAX_DIAMETER_MESSAGE_BYTES = 1024 * 1024
MAX_DIAMETER_AVPS = 4096
MAX_AVP_NESTING = 8

_BASE_COMMANDS = {
    257: "CER/CEA", 258: "RAR/RAA", 271: "ACR/ACA",
    274: "ASR/ASA", 275: "STR/STA", 276: "AAR/AAA",
    280: "DWR/DWA", 282: "DPR/DPA", 300: "DER/DEA",
}
_CX_COMMANDS = {
    300: "UAR/UAA", 301: "SAR/SAA", 302: "LIR/LIA", 303: "MAR/MAA",
}
_SH_COMMANDS = {
    306: "UDR/UDA", 307: "PUR/PUA", 308: "SNR/SNA", 309: "PNR/PNA",
}
_AVP_NAMES = {
    1: "User-Name", 8: "Framed-IP-Address", 33: "Proxy-State",
    257: "Host-IP-Address", 258: "Auth-Application-Id", 260: "Vendor-Specific-Application-Id",
    263: "Session-Id", 264: "Origin-Host", 265: "Supported-Vendor-Id", 266: "Vendor-Id",
    267: "Firmware-Revision", 268: "Result-Code", 269: "Product-Name",
    270: "Session-Binding", 271: "Session-Server-Failover", 272: "Multi-Round-Time-Out",
    273: "Disconnect-Cause", 274: "Auth-Request-Type", 276: "Auth-Grace-Period",
    277: "Auth-Session-State", 278: "Origin-State-Id", 279: "Failed-AVP",
    280: "Proxy-Host", 281: "Error-Message", 282: "Route-Record",
    283: "Destination-Realm", 284: "Proxy-Info", 285: "Re-Auth-Request-Type",
    287: "Accounting-Record-Type", 288: "Accounting-Realtime-Required",
    291: "Authorization-Lifetime", 292: "Auth-Grace-Period",
    293: "Destination-Host", 294: "Error-Reporting-Host", 295: "Termination-Cause",
    296: "Origin-Realm", 297: "Experimental-Result", 298: "Experimental-Result-Code",
    299: "Inband-Security-Id", 300: "E2E-Sequence", 301: "Accounting-Record-Number",
    302: "Acct-Session-Id", 303: "Acct-Multi-Session-Id", 304: "Acct-Sub-Session-Id",
    480: "Accounting-Input-Octets", 485: "Accounting-Output-Octets",
    600: "SIP-Accounting-Information", 601: "SIP-Accounting-Server-URI",
    602: "SIP-Credit-Control-Server-URI", 603: "SIP-Server-URI",
    604: "SIP-Server-Capabilities", 605: "SIP-Mandatory-Capability",
    606: "SIP-Optional-Capability", 607: "SIP-Visited-Network-Id",
    608: "SIP-User-Authorization-Type", 609: "SIP-Supported-User-Data-Type",
    610: "SIP-User-Data", 611: "SIP-User-Data-Type",
    612: "SIP-User-Data-Contents", 613: "SIP-User-Data-Already-Available",
    614: "SIP-Method", 615: "SIP-Number-Auth-Items", 616: "SIP-Authentication-Scheme",
    617: "SIP-Item-Number", 618: "Server-Assignment-Type",
    619: "Deregistration-Reason", 620: " Reason-Code", 621: "Reason-Info",
    622: "Charging-Information", 623: "Primary-Event-Charging-Function-Name",
    624: "Secondary-Event-Charging-Function-Name", 625: "Primary-Charging-Collection-Function-Name",
    626: "Secondary-Charging-Collection-Function-Name", 627: "User-Authorization-Type",
    628: "Supported-Features", 629: "Feature-List-ID", 630: "Feature-List",
    631: "Session-Priority", 632: "Identity-with-Emergency-Registration",
    633: "Privileged-Sender-Indication", 634: "LIA-Flags", 635: "SCSCF-Restoration-Info",
    636: "Path", 637: "Contact", 638: "Subscription-Info", 639: "Call-ID-SIP-Header",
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
            "name": _AVP_NAMES.get(code, f"AVP-{code}"),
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
        if code in {268, 258, 266, 265, 278} and value_length == 4:
            avp["unsigned32"] = int.from_bytes(data[value_start:value_start + 4], "big")
        avps.append(avp)
        padded_length = (length + 3) & ~3
        if offset + padded_length > len(data):
            return avps, "Diameter AVP alignment padding exceeds its message boundary"
        offset += padded_length
    return avps, None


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
