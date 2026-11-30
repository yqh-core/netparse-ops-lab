from __future__ import annotations
import struct
import hashlib
from .common import add_field, diag, hx, checksum16
from ..models import FieldNode, Diagnostic

TCP_SPEC = "RFC 9293; RFC 7323; RFC 2018; RFC 3168; RFC 9768; IANA TCP Parameters"
FLAG_NAMES = [("CWR",0x80),("ECE",0x40),("URG",0x20),("ACK",0x10),("PSH",0x08),("RST",0x04),("SYN",0x02),("FIN",0x01)]


def parse_options(data: bytes, abs_offset: int, fields: list[FieldNode], diagnostics: list[Diagnostic], syn: bool = False, syn_ack: bool = False):
    options, off = [], 0
    while off < len(data):
        kind = data[off]
        if kind == 0:  # EOL
            add_field(fields, "Option Kind: End of Option List", "TCP Option", abs_offset, off, 8, data[off:off+1], 0, description="Terminates the TCP option list", spec="RFC 9293")
            options.append({"kind":0,"name":"EOL","length":1,"value":None,"iana_status":"Assigned","raw_hex":hx(data[off:off+1])})
            add_field(fields,"IANA Option Status","TCP Option",abs_offset,off,8,data[off:off+1],"Assigned",description="IANA registration status for TCP Option Kind 0",spec="IANA TCP Parameters")
            off += 1
            padding = data[off:]
            if padding:
                add_field(
                    fields, "Option Padding After EOL", "TCP Option", abs_offset,
                    off, len(padding) * 8, padding, hx(padding),
                    description="All bytes after End of Option List are retained as option-area padding; inspect non-zero bytes as malformed or non-canonical padding",
                    spec="RFC 9293 §3.1", status="padding",
                )
                options[-1]["padding_hex"] = hx(padding)
                if any(padding):
                    diag(diagnostics,"info","TCP_OPTION_PADDING_NONZERO","Non-zero bytes after EOL","Bytes after End of Option List are retained as padding but contain non-zero values; inspect as malformed or non-canonical option padding.")
            break
        if kind == 1:  # NOP
            add_field(fields, "Option: No-Operation", "TCP Option", abs_offset, off, 8, data[off:off+1], 1, description="One-byte alignment option", spec="RFC 9293")
            options.append({"kind":1,"name":"NOP","length":1,"value":None,"iana_status":"Assigned","raw_hex":hx(data[off:off+1])})
            add_field(fields,"IANA Option Status","TCP Option",abs_offset,off,8,data[off:off+1],"Assigned",description="IANA registration status for TCP Option Kind 1",spec="IANA TCP Parameters")
            off += 1; continue
        if off + 2 > len(data):
            add_field(fields,"Option Kind","TCP Option",abs_offset,off,8,data[off:off+1],kind,description="Option header is truncated",spec=TCP_SPEC,status="truncated")
            diag(diagnostics,"error","TCP_OPTION_HEADER_TRUNCATED","TCP option header is truncated",f"Option Kind {kind} has no following Length byte.","Check capture truncation or malformed packet construction.")
            break
        length = data[off+1]
        if length < 2:
            add_field(fields,"Option Kind","TCP Option",abs_offset,off,8,data[off:off+1],kind,description="Option Kind is present, but its Length is invalid",spec=TCP_SPEC,status="invalid")
            add_field(fields,"Option Length","TCP Option",abs_offset,off+1,8,data[off+1:off+2],length,description="Option length must be at least 2",spec=TCP_SPEC,status="invalid")
            diag(diagnostics,"error","TCP_OPTION_LENGTH_INVALID","Invalid TCP option length",f"Option Kind {kind} declares length {length}; minimum valid length is 2.")
            break
        end = off + length
        if end > len(data):
            raw = data[off:]
            add_field(fields,"Option Kind","TCP Option",abs_offset,off,8,raw[:1],kind,spec=TCP_SPEC)
            add_field(fields,"Option Length","TCP Option",abs_offset,off+1,8,raw[1:2],length,spec=TCP_SPEC,status="truncated")
            add_field(fields,"Option Value (truncated)","TCP Option",abs_offset,off+2,max(0,len(raw)-2)*8,raw[2:],hx(raw[2:]),description="Captured remainder of an option that extends beyond the declared TCP header",spec=TCP_SPEC,status="truncated")
            diag(diagnostics,"error","TCP_OPTION_OVERRUN","TCP option exceeds header boundary",f"Option Kind {kind} declares {length} bytes, but only {len(data)-off} remain.","Check Data Offset and capture truncation.")
            break
        raw = data[off:end]; value_bytes = raw[2:]
        names = {2:"Maximum Segment Size",3:"Window Scale",4:"SACK Permitted",5:"Selective Acknowledgment",6:"Echo (obsolete)",7:"Echo Reply (obsolete)",8:"Timestamps",9:"Partial Order Connection Permitted (obsolete)",10:"Partial Order Service Profile (obsolete)",11:"CC (obsolete)",12:"CC.NEW (obsolete)",13:"CC.ECHO (obsolete)",14:"TCP Alternate Checksum Request (obsolete)",15:"TCP Alternate Checksum Data (obsolete)",16:"Skeeter (legacy assignment)",17:"Bubba (legacy assignment)",18:"Trailer Checksum Option",19:"MD5 Signature (obsoleted by TCP-AO)",20:"SCPS Capabilities",21:"Selective Negative Acknowledgments",22:"Record Boundaries",23:"Corruption Experienced",24:"SNAP",26:"TCP Compression Filter",27:"Quick-Start Response",28:"User Timeout Option (UTO)",29:"TCP Authentication Option (TCP-AO)",30:"Multipath TCP (MPTCP)",34:"TCP Fast Open Cookie",69:"TCP Encryption Negotiation (TCP-ENO)",172:"Accurate ECN Order 0 (AccECN0)",174:"Accurate ECN Order 1 (AccECN1)",253:"RFC 3692 Experiment 1",254:"RFC 3692 Experiment 2"}
        reserved_ranges = [(31,33),(35,68),(71,75),(79,171),(173,173),(175,252)]
        known_unauthorized = {31,32,33,70,76,77,78}
        if kind in names:
            name = names[kind]
        elif kind in known_unauthorized:
            name = f"Reserved Option {kind} (known unauthorized deployment)"
        elif any(lo <= kind <= hi for lo,hi in reserved_ranges) or kind == 70:
            name = f"Reserved Option {kind}"
        else:
            name = f"Unassigned Option {kind}"

        if kind in (253, 254):
            iana_status = "Experimental (RFC 3692; explicit experiments only; not for defaults)"
        elif kind == 28:
            iana_status = "Assigned (also known incompatible deployment)"
        elif kind in known_unauthorized:
            iana_status = "Reserved (known unauthorized use)"
        elif any(lo <= kind <= hi for lo,hi in reserved_ranges) or kind == 70:
            iana_status = "Reserved"
        elif kind == 25 or kind == 255:
            iana_status = "Unassigned"
        else:
            iana_status = "Assigned"

        add_field(fields,"Option Kind", "TCP Option", abs_offset, off, 8, raw[:1], kind, description=name, spec=TCP_SPEC)
        add_field(fields,"Option Length", "TCP Option", abs_offset, off+1, 8, raw[1:2], length, unit="bytes", description="Total option length including Kind and Length", spec=TCP_SPEC)
        add_field(fields,"IANA Option Status","TCP Option",abs_offset,off,8,raw[:1],iana_status,description="Registry status of this TCP Option Kind; unknown payload bytes are preserved",spec="IANA TCP Parameters")
        decoded = None
        if kind == 2 and length == 4:
            decoded = struct.unpack("!H", value_bytes)[0]
            add_field(fields,"MSS Value", "TCP Option",abs_offset,off+2,16,value_bytes,decoded,unit="bytes",description="Maximum TCP data size advertised by this endpoint",spec="RFC 6691")
        elif kind == 3 and length == 3:
            decoded = value_bytes[0]
            add_field(fields,"Window Scale Shift", "TCP Option",abs_offset,off+2,8,value_bytes,decoded,unit="shift bits",description=f"Scale factor: 2^{decoded} (capped at 14 for effective window calculation)",spec="RFC 7323")
            if decoded > 14: diag(diagnostics,"warning","TCP_WS_SHIFT_GT14","Window scale shift exceeds 14",f"Advertised shift count is {decoded}; RFC 7323 limits the usable shift count to 14.")
        elif kind == 4 and length == 2:
            decoded = True
            add_field(fields,"SACK Permitted", "TCP Option",abs_offset,off+2,0,b"",True,description="Endpoint indicates SACK support",spec="RFC 2018")
        elif kind == 5:
            if length >= 10 and (length-2) % 8 == 0:
                blocks=[]
                for p in range(2,length,8):
                    left,right=struct.unpack("!II",raw[p:p+8]); blocks.append({"left":left,"right":right})
                    add_field(fields,f"SACK Block {len(blocks)} Left Edge","TCP Option",abs_offset,off+p,32,raw[p:p+4],left,spec="RFC 2018")
                    add_field(fields,f"SACK Block {len(blocks)} Right Edge","TCP Option",abs_offset,off+p+4,32,raw[p+4:p+8],right,spec="RFC 2018")
                decoded=blocks
            else:
                add_field(fields,"SACK Option Data","TCP Option",abs_offset,off+2,len(value_bytes)*8,value_bytes,hx(value_bytes),spec="RFC 2018",status="invalid")
                diag(diagnostics,"warning","TCP_SACK_LENGTH_INVALID","Invalid SACK option length","SACK length must be 10 bytes or more and contain an integral number of 8-byte blocks.")
        elif kind == 8 and length == 10:
            tsval,tsecr=struct.unpack("!II",value_bytes); decoded={"tsval":tsval,"tsecr":tsecr}
            add_field(fields,"Timestamp Value","TCP Option",abs_offset,off+2,32,value_bytes[:4],tsval,spec="RFC 7323")
            add_field(fields,"Timestamp Echo Reply","TCP Option",abs_offset,off+6,32,value_bytes[4:],tsecr,spec="RFC 7323")
        elif kind == 19 and length == 18:
            decoded={"signature_hex":hx(value_bytes)}
            add_field(fields,"TCP MD5 Signature", "TCP Option",abs_offset,off+2,128,value_bytes,decoded["signature_hex"],description="16-byte authentication digest; passive verification requires the shared key and connection context",spec="RFC 2385",status="raw")
        elif kind == 28 and length == 4:
            raw_uto=struct.unpack("!H",value_bytes)[0]; granularity=(raw_uto>>15)&1; timeout=raw_uto&0x7fff
            factor=60 if granularity else 1
            decoded={"granularity":"minutes" if granularity else "seconds","timeout_value":timeout,"timeout_seconds":timeout*factor if timeout else None}
            add_field(fields,"UTO Granularity","TCP Option",abs_offset,off+2,1,value_bytes,decoded["granularity"],description="G=0 means seconds; G=1 means minutes",spec="RFC 5482",bit_in_byte=0)
            add_field(fields,"UTO Timeout Value","TCP Option",abs_offset,off+2,15,value_bytes,timeout,unit="seconds" if not granularity else "minutes",spec="RFC 5482",bit_in_byte=1)
            if timeout==0:
                diag(diagnostics,"warning","TCP_UTO_ZERO_RESERVED","Zero TCP User Timeout value is reserved","RFC 5482 reserves a zero User Timeout value.")
        elif kind == 29 and length >= 4:
            decoded={"key_id":value_bytes[0],"rnext_key_id":value_bytes[1],"mac_hex":hx(value_bytes[2:])}
            add_field(fields,"TCP-AO Key ID","TCP Option",abs_offset,off+2,8,value_bytes[:1],value_bytes[0],spec="RFC 5925")
            add_field(fields,"TCP-AO RNextKeyID","TCP Option",abs_offset,off+3,8,value_bytes[1:2],value_bytes[1],spec="RFC 5925")
            add_field(fields,"TCP-AO MAC","TCP Option",abs_offset,off+4,len(value_bytes[2:])*8,value_bytes[2:],decoded["mac_hex"],description="Authentication MAC; key is not available to a passive parser",spec="RFC 5925")
        elif kind == 30 and len(value_bytes) >= 1:
            subtype=(value_bytes[0]>>4)&0x0f; subtypes={0:"MP_CAPABLE",1:"MP_JOIN",2:"DSS",3:"ADD_ADDR",4:"REMOVE_ADDR",5:"MP_PRIO",6:"MP_FAIL",7:"MP_FASTCLOSE",8:"MP_TCPRST"}
            decoded={"subtype":subtype,"subtype_name":subtypes.get(subtype,"Unknown/Reserved MPTCP subtype"),"data_hex":hx(value_bytes)}
            add_field(fields,"MPTCP Subtype","TCP Option",abs_offset,off+2,4,value_bytes[:1],decoded["subtype_name"],spec="RFC 8684",bit_in_byte=0)
            add_field(fields,"MPTCP Flags","TCP Option",abs_offset,off+2,4,value_bytes[:1],value_bytes[0]&0x0f,spec="RFC 8684",bit_in_byte=4)
            add_field(fields,"MPTCP Data","TCP Option",abs_offset,off+3,max(0,(len(value_bytes)-1)*8),value_bytes[1:],hx(value_bytes[1:]),spec="RFC 8684")
        elif kind in (172, 174):
            # RFC 9768 §3.2.3: 24-bit network-order counters; Kind selects order.
            order = 0 if kind == 172 else 1
            ordered_names = ["EE0B", "ECEB", "EE1B"] if order == 0 else ["EE1B", "ECEB", "EE0B"]
            whole_bytes = (len(value_bytes) // 3) * 3
            present = ordered_names[:whole_bytes // 3]
            counters = {}
            for index, counter_name in enumerate(present):
                start = index * 3
                counter_raw = value_bytes[start:start + 3]
                counter_value = int.from_bytes(counter_raw, "big")
                counters[counter_name] = counter_value
                add_field(fields, f"AccECN {counter_name}", "TCP Option", abs_offset, off + 2 + start, 24, counter_raw, counter_value,
                          description="24 least-significant bits of corresponding AccECN byte counter; wrap interpretation requires connection context",
                          spec="RFC 9768 §3.2.3", field_id=f"tcp.option.accecn.{counter_name.lower()}")
            padding = value_bytes[whole_bytes:]
            decoded = {"order": order, "counters": counters, "trailing_padding_hex": hx(padding)}
            if padding:
                add_field(fields,"AccECN Trailing Padding","TCP Option",abs_offset,off+2+whole_bytes,len(padding)*8,padding,hx(padding),description="Remainder that does not form a complete 24-bit counter; ignored as padding",spec="RFC 9768 §3.2.3",status="padding")
            if length not in (2, 5, 8, 11):
                diag(diagnostics,"info","TCP_ACCECN_NONCANONICAL_LENGTH","Non-canonical AccECN option length",f"Kind {kind} has Length {length}; complete 24-bit counters were decoded and remainder retained as padding (RFC 9768 §3.2.3).")
            if syn and not syn_ack:
                diag(diagnostics,"warning","TCP_ACCECN_ON_SYN","AccECN option observed on an initial SYN","RFC 9768 §3.2.3.2.1 says a client MUST NOT include an AccECN TCP Option on the SYN.")
        elif kind == 34:
            valid_length = length == 2 or (6 <= length <= 18 and length % 2 == 0)
            decoded = {
                "cookie_hex": hx(value_bytes),
                "is_cookie_request": length == 2,
                "length_valid": valid_length,
                "usable": bool(syn and valid_length),
            }
            field_status = "invalid" if not valid_length else "ok" if syn else "raw"
            add_field(fields,"Fast Open Cookie","TCP Option",abs_offset,off+2,len(value_bytes)*8,value_bytes,decoded["cookie_hex"],description="Opaque TCP Fast Open bytes; Length 2 is an empty-cookie request, otherwise valid cookie lengths are even 6..18; RFC 7413 requires non-SYN occurrences to be ignored",spec="RFC 7413 §4.1.1",status=field_status)
            if not valid_length:
                diag(diagnostics,"warning","TCP_FAST_OPEN_LENGTH_INVALID","Invalid TCP Fast Open option length",f"Kind 34 has Length {length}; RFC 7413 permits Length 2 or even lengths 6 through 18.")
            if not syn:
                diag(diagnostics,"warning","TCP_FAST_OPEN_OUTSIDE_SYN","TCP Fast Open option outside SYN","RFC 7413 requires Fast Open options without the SYN flag to be ignored.")
        else:
            add_field(fields,"Option Value","TCP Option",abs_offset,off+2,len(value_bytes)*8,value_bytes,hx(value_bytes),description="Raw option-specific data; decoder not yet implemented for this Kind/Length",spec=TCP_SPEC,status="raw")
        options.append({"kind":kind,"name":name,"length":length,"value":decoded,"raw_hex":hx(value_bytes),"iana_status":iana_status})
        expected = {2:4,3:3,4:2,6:6,7:6,8:10,9:2,10:3,14:3,18:3,19:18,27:8,28:4}
        if kind in expected and length != expected[kind]:
            diag(diagnostics,"warning","TCP_OPTION_LENGTH_UNEXPECTED","Unexpected TCP option length",f"{name} (Kind {kind}) requires length {expected[kind]}, observed {length}.")
        if kind in (2,3,4) and not syn:
            diag(diagnostics,"warning","TCP_SYN_OPTION_OUTSIDE_SYN","TCP negotiation option outside SYN",f"{name} (Kind {kind}) is defined for SYN negotiation; it appeared in a non-SYN segment.")
        off = end
    return options


def decode_tcp(segment: bytes, frame_offset: int, ip_info: dict, fields: list[FieldNode], diagnostics: list[Diagnostic], complete: bool):
    if len(segment) < 20:
        diag(diagnostics,"error","TCP_HEADER_TRUNCATED","TCP header is truncated",f"Only {len(segment)} bytes are available; fixed header requires 20 bytes.")
        return None, "TCP (truncated)"
    src,dst,seq,ack,off_res,flags,window,check,urgent = struct.unpack("!HHII BB HHH",segment[:20])
    data_offset = off_res >> 4
    header_len = data_offset * 4
    reserved = (off_res >> 1) & 0x07
    ae = bool(off_res & 0x01)
    valid_data_offset = data_offset >= 5 and header_len <= len(segment)
    payload_start = header_len if valid_data_offset else len(segment)
    values = [
        ("Source Port",0,16,segment[0:2],src,"port","Sender TCP port"),
        ("Destination Port",2,16,segment[2:4],dst,"port","Receiver TCP port"),
        ("Sequence Number",4,32,segment[4:8],seq,None,"Sequence number of first data octet; SYN consumes one sequence number"),
        ("Acknowledgment Number",8,32,segment[8:12],ack,None,"Next sequence number expected; meaningful when ACK is set"),
    ]
    for name,off,bits,raw,val,unit,desc in values:
        add_field(fields,name,"TCP",frame_offset,off,bits,raw,val,unit=unit,description=desc,spec="RFC 9293")
    add_field(fields,"Data Offset", "TCP",frame_offset,12,4,segment[12:13],data_offset,unit="32-bit words",description=f"TCP header length = {header_len} bytes",spec="RFC 9293",bit_in_byte=0)
    add_field(fields,"Reserved", "TCP",frame_offset,12,3,segment[12:13],reserved,description="Three currently reserved bits; non-zero should be flagged",spec="RFC 9293",bit_in_byte=4)
    add_field(fields,"AE (Accurate ECN)","TCP",frame_offset,12,1,segment[12:13],ae,description="Accurate ECN flag; formerly NS (Nonce Sum)",spec="RFC 9768 / IANA TCP Header Flags",bit_in_byte=7)
    if reserved:
        diag(diagnostics,"warning","TCP_RESERVED_NONZERO","TCP reserved bits are non-zero",f"Reserved bits value is {reserved}; inspect endpoint implementation or packet corruption.")
    if data_offset < 5:
        diag(diagnostics,"error","TCP_DATA_OFFSET_LT5","Invalid TCP Data Offset",f"Data Offset is {data_offset}; minimum is 5 (20 bytes).")
    if data_offset > 15:
        diag(diagnostics,"error","TCP_DATA_OFFSET_GT15","Invalid TCP Data Offset",f"Data Offset is {data_offset}; maximum representable value is 15.")
    if header_len > len(segment):
        diag(diagnostics,"error","TCP_HEADER_LENGTH_EXCEEDS_SEGMENT","TCP header exceeds captured segment",f"Data Offset declares {header_len} bytes but only {len(segment)} bytes are available.")
    flag_text=[]
    for name,mask in FLAG_NAMES:
        enabled=bool(flags & mask)
        flag_text.append(name if enabled else None)
        add_field(fields,f"Flag {name}","TCP Flags",frame_offset,13,1,segment[13:14],enabled,description={"CWR":"Congestion Window Reduced","ECE":"ECN Echo","URG":"Urgent Pointer significant","ACK":"Acknowledgment field significant","PSH":"Push function","RST":"Reset connection","SYN":"Synchronize sequence numbers","FIN":"No more data from sender"}[name],spec="RFC 9293",bit_in_byte=7-(mask.bit_length()-1),field_id=f"tcp.flags.{name.lower()}")
    for name,off,bits,raw,val,unit,desc in [
        ("Window",14,16,segment[14:16],window,"bytes (unscaled raw field)","Advertised receive window as carried on wire; scaling requires handshake context"),
        ("Checksum",16,16,segment[16:18],f"0x{check:04X}",None,"TCP checksum over TCP segment plus IP pseudo-header"),
        ("Urgent Pointer",18,16,segment[18:20],urgent,None,"Meaningful only when URG flag is set")]:
        add_field(fields,name,"TCP",frame_offset,off,bits,raw,val,unit=unit,description=desc,spec="RFC 9293")
    if window == 0 and not (flags & (0x04 | 0x02)):
        diag(diagnostics,"warning","TCP_ZERO_WINDOW","TCP Zero Window","The receiver currently advertises a zero receive window; sender may be blocked until a window update.","Inspect receiver application, socket receive buffer, memory pressure, and subsequent Window Update packets.")
    if flags & 0x04:
        diag(diagnostics,"warning","TCP_RST","TCP Reset (RST)","This segment resets the connection. Determine which endpoint sent it and inspect preceding handshake/data packets.")
    if flags & 0x03 == 0x03:
        diag(diagnostics,"warning","TCP_SYN_FIN_COMBINATION","SYN and FIN are both set","Unusual control-bit combination; verify capture and packet source.")
    if flags & 0x20 == 0 and urgent != 0:
        diag(diagnostics,"info","TCP_URGENT_POINTER_WITHOUT_URG","Urgent Pointer is non-zero while URG is clear","The Urgent Pointer field is not significant when URG is not set.")
    option_data = segment[20:header_len] if header_len >= 20 and header_len <= len(segment) else b""
    options = parse_options(option_data, frame_offset+20, fields, diagnostics, syn=bool(flags & 0x02), syn_ack=bool(flags & 0x02 and flags & 0x10)) if option_data else []
    payload = segment[payload_start:] if valid_data_offset else b""
    if not complete:
        diag(diagnostics,"warning","TCP_CHECKSUM_INCOMPLETE","TCP checksum not fully verifiable","Capture is truncated or packet is fragmented; checksum calculation is incomplete.")
        checksum_status = "incomplete"
    else:
        pseudo = b""
        if ip_info.get("version") == 4:
            pseudo = ip_info["src_packed"] + ip_info["dst_packed"] + b"\x00" + bytes([6]) + struct.pack("!H",len(segment))
        elif ip_info.get("version") == 6:
            pseudo = ip_info["src_packed"] + ip_info["dst_packed"] + struct.pack("!I",len(segment)) + b"\x00\x00\x00\x06"
        calc = checksum16(pseudo + segment) if pseudo else None
        checksum_status = "valid" if calc == 0 else "invalid_or_offload_suspected"
        if calc not in (None,0):
            diag(diagnostics,"warning","TCP_CHECKSUM_MISMATCH","TCP checksum mismatch",f"Checksum verification failed (computed residual 0x{calc:04X}). Host capture/offload can produce apparent invalid checksums.","Compare with a capture on the receiving side or disable checksum offload before concluding packet corruption.")
    add_field(fields,"TCP Header Length (derived)","TCP",frame_offset,12,0,segment[12:13],header_len,unit="bytes",description="Data Offset × 4; derived from the 4-bit Data Offset field",spec="RFC 9293",status="derived")
    declared_segment_length = max(0, int(ip_info.get("total_length", len(segment) + ip_info.get("header_length", 0))) - int(ip_info.get("header_length", 0)))
    add_field(fields,"TCP Segment Length (derived)","TCP",frame_offset,20,0,b"",len(segment),unit="bytes",description="TCP header plus bytes captured and passed to the TCP decoder; excludes link/network headers",spec="Derived",status="derived")
    add_field(fields,"TCP Segment Length (declared)","TCP",frame_offset,20,0,b"",declared_segment_length,unit="bytes",description="Declared by the IP-layer length after subtracting the IP header and extension headers",spec="Derived from IP Total Length / Payload Length",status="derived")
    add_field(fields,"TCP Segment Length (captured)","TCP",frame_offset,20,0,b"",len(segment),unit="bytes",description="Actual number of TCP bytes present in this capture record",spec="Capture metadata",status="derived")
    add_field(fields,"TCP Payload Offset (frame, derived)","TCP",frame_offset,payload_start,0,b"",frame_offset+payload_start,unit="frame byte offset",description="First payload byte in the captured frame; unavailable when Data Offset is invalid",spec="Derived",status="derived" if valid_data_offset else "unavailable")
    add_field(fields,"TCP Payload Length","TCP",frame_offset,header_len if valid_data_offset else 20,max(0,len(payload))*8,payload,len(payload),unit="bytes",description="Captured TCP payload length",spec="Derived from TCP header and IP payload")
    add_field(fields,"TCP Checksum Verification (derived)","TCP Verification",frame_offset,16,0,segment[16:18],checksum_status,description="Calculated with the IP pseudo-header when a complete, unfragmented segment is available",spec="RFC 9293",status="derived" if checksum_status=="valid" else "warning" if checksum_status=="invalid_or_offload_suspected" else "unavailable")
    meta={"src_port":src,"dst_port":dst,"seq":seq,"ack":ack,"data_offset_words":data_offset,"header_length":header_len,
          "reserved":reserved,"ae":ae,"flags":[n for n in flag_text if n],"flags_raw":flags,"window_raw":window,
          "checksum":check,"checksum_status":checksum_status,"urgent_pointer":urgent,"options":options,
          "payload_length":len(payload),"payload_hex":hx(payload[:256]),"payload_truncated_in_view":len(payload)>256,
                              "segment_length_captured":len(segment),"segment_length_declared":declared_segment_length,
          "segment_length_complete":bool(complete),"payload_sha256":hashlib.sha256(payload).hexdigest()}
    if data_offset == 0: diag(diagnostics,"error","TCP_ZERO_DATA_OFFSET","TCP Data Offset is zero","Header length cannot be zero.")
    return meta, "TCP" if not diagnostics else "TCP"
