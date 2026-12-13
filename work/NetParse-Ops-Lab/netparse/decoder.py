from __future__ import annotations
import ipaddress, struct, hashlib
from .models import ParsedPacket, CapturePacket
from .protocols.common import add_field, diag, checksum16, hx
from .protocols.tcp import decode_tcp
from .protocols.sip import parse_sip_datagram
from .protocols.rtp import parse_rtp_packet
from .protocols.rtcp import parse_rtcp_compound
from .protocols.sctp import parse_sctp_packet

DLT_EN10MB=1
DLT_RAW_VALUES={12,101,228,229}
DLT_LINUX_SLL=113
DLT_LINUX_SLL2=276

ETHERTYPES={0x0800:"IPv4",0x86DD:"IPv6",0x0806:"ARP",0x8100:"802.1Q VLAN",0x88A8:"802.1ad VLAN"}
IP_PROTOCOLS={1:"ICMP",2:"IGMP",6:"TCP",17:"UDP",41:"IPv6 encapsulation",47:"GRE",50:"ESP",51:"AH",58:"ICMPv6",89:"OSPF",112:"VRRP",132:"SCTP"}


def _mac(b: bytes) -> str: return ":".join(f"{x:02x}" for x in b)

def _ip4(b: bytes) -> str: return str(ipaddress.IPv4Address(b))
def _ip6(b: bytes) -> str: return str(ipaddress.IPv6Address(b))


def decode_packet(packet: CapturePacket, *, frame_preview_bytes: int = 4096) -> ParsedPacket:
    out=ParsedPacket(packet.index,packet.timestamp,packet.captured_len,packet.original_len,packet.link_type,
                     interface_id=packet.interface_id,
                     section_index=getattr(packet, "section_index", None),
                     data_offset=packet.data_offset,
                     timestamp_available=packet.timestamp_available)
    out.diagnostics.extend([])
    if packet.original_len > packet.captured_len:
        diag(out.diagnostics,"warning","CAPTURE_TRUNCATED","Captured frame is shorter than original frame",f"Capture stored {packet.captured_len} bytes while original frame length is {packet.original_len} bytes.","Increase snaplen or capture full packets on the source device.")
    for w in packet.capture_warnings:
        diag(out.diagnostics,"info","CAPTURE_METADATA", "Capture metadata notice", w)
    data=packet.data
    if frame_preview_bytes < 0:
        raise ValueError("frame_preview_bytes must be non-negative")
    out.frame_hex = hx(data[:frame_preview_bytes])
    out.frame_hex_truncated = len(data) > frame_preview_bytes
    try:
        ethertype, l3off = _decode_link(data,packet.link_type,out)
        if ethertype is None:
            out.summary=f"Unsupported link type {packet.link_type}"
            return out
        if ethertype == 0x0800:
            _decode_ipv4(data,l3off,out)
        elif ethertype == 0x86DD:
            _decode_ipv6(data,l3off,out)
        elif ethertype == 0x0806:
            _decode_arp(data,l3off,out)
        else:
            out.protocol_stack.append(ETHERTYPES.get(ethertype,f"EtherType 0x{ethertype:04X}"))
            out.summary=f"{out.protocol_stack[-1]} frame ({packet.captured_len} bytes)"
    except Exception as exc:
        out.error=str(exc)
        diag(out.diagnostics,"error","DECODER_INTERNAL_ERROR","Packet decoder stopped safely",str(exc),"Save the capture and report this packet as a parser bug.")
    out.fields.sort(key=lambda f:(f.bit_offset,f.bit_length,f.name))
    if not out.summary:
        out.summary=" / ".join(out.protocol_stack) or "Unclassified frame"
    return out


def _decode_link(data: bytes, link_type: int, out: ParsedPacket):
    if link_type == DLT_EN10MB:
        if len(data)<14:
            diag(out.diagnostics,"error","ETHERNET_HEADER_TRUNCATED","Ethernet header truncated",f"Only {len(data)} bytes available; need 14.")
            return None,None
        dst,src,et= data[:6],data[6:12],struct.unpack("!H",data[12:14])[0]
        out.protocol_stack.append("Ethernet II")
        add_field(out.fields,"Destination MAC","Ethernet",0,0,48,data[:6],_mac(dst),description="Destination hardware address",spec="IEEE 802.3")
        add_field(out.fields,"Source MAC","Ethernet",0,6,48,data[6:12],_mac(src),description="Source hardware address",spec="IEEE 802.3")
        add_field(out.fields,"EtherType","Ethernet",0,12,16,data[12:14],f"0x{et:04X} ({ETHERTYPES.get(et,'Unknown')})",description="Payload protocol identifier",spec="IEEE 802.3")
        off=14; vlan_index=0
        while et in (0x8100,0x88A8,0x9100):
            if len(data)<off+4:
                diag(out.diagnostics,"error","VLAN_HEADER_TRUNCATED","VLAN tag truncated","Ethernet VLAN tag is incomplete.")
                return None,None
            tci,inner=struct.unpack("!HH",data[off:off+4]); vlan_index+=1
            pcp=(tci>>13)&7; dei=(tci>>12)&1; vid=tci&0x0fff
            out.protocol_stack.append("VLAN")
            add_field(out.fields,f"VLAN {vlan_index} Tag Control Information","VLAN",0,off,16,data[off:off+2],tci,description="PCP, DEI and VLAN Identifier",spec="IEEE 802.1Q")
            add_field(out.fields,f"VLAN {vlan_index} PCP","VLAN",0,off,3,data[off:off+2],pcp,description="Priority Code Point",spec="IEEE 802.1Q",bit_in_byte=0)
            add_field(out.fields,f"VLAN {vlan_index} DEI","VLAN",0,off,1,data[off:off+2],dei,description="Drop Eligible Indicator",spec="IEEE 802.1Q",bit_in_byte=3)
            add_field(out.fields,f"VLAN {vlan_index} VID","VLAN",0,off,12,data[off:off+2],vid,description="VLAN Identifier",spec="IEEE 802.1Q",bit_in_byte=4)
            add_field(out.fields,f"VLAN {vlan_index} Inner EtherType","VLAN",0,off+2,16,data[off+2:off+4],f"0x{inner:04X}",spec="IEEE 802.1Q")
            et=inner; off+=4
        return et,off
    if link_type in DLT_RAW_VALUES:
        if not data: return None,None
        version=data[0]>>4
        if link_type==228 or version==4: return 0x0800,0
        if link_type==229 or version==6: return 0x86DD,0
        return None,None
    if link_type == DLT_LINUX_SLL:
        if len(data) < 16:
            diag(
                out.diagnostics, "error", "SLL_HEADER_TRUNCATED",
                "Linux cooked capture v1 header truncated",
                f"Only {len(data)} bytes available; need 16.",
                "Check snaplen and capture integrity before interpreting this frame.",
                category="format", confidence="high",
                standard="Linux cooked capture v1 (DLT_LINUX_SLL)",
            )
            return None, None

        packet_type, hardware_type, address_length, address, proto = struct.unpack(
            "!HHH8sH", data[:16]
        )
        hardware_type_names = {1: "ARPHRD_ETHER", 772: "ARPHRD_LOOPBACK"}
        packet_type_names = {
            0: "host", 1: "broadcast", 2: "multicast",
            3: "otherhost", 4: "outgoing",
        }
        hardware_type_name = hardware_type_names.get(hardware_type)
        packet_type_name = packet_type_names.get(packet_type)
        address_bytes = address[:min(address_length, len(address))]
        link_address = (
            _mac(address_bytes)
            if hardware_type == 1 and address_length == 6 else None
        )

        out.protocol_stack.append("Linux cooked capture (SLL)")
        out.link_metadata = {
            "sll": {
                "protocol": proto,
                "packet_type": packet_type,
                "packet_type_name": packet_type_name,
                "hardware_type": hardware_type,
                "hardware_type_name": hardware_type_name,
                "address_length": address_length,
                "address_hex": hx(address_bytes),
                "link_address": link_address,
            }
        }
        add_field(
            out.fields, "SLL Packet Type", "Linux SLL", 0, 0, 16, data[:2],
            packet_type, description=packet_type_name or "Unrecognized packet type",
            spec="Linux cooked capture v1",
        )
        add_field(
            out.fields, "SLL Hardware Type", "Linux SLL", 0, 2, 16, data[2:4],
            hardware_type,
            description=hardware_type_name or "Unrecognized ARPHRD value",
            spec="Linux cooked capture v1",
        )
        add_field(
            out.fields, "SLL Address Length", "Linux SLL", 0, 4, 16, data[4:6],
            address_length, unit="bytes", spec="Linux cooked capture v1",
        )
        add_field(
            out.fields, "SLL Address", "Linux SLL", 0, 6, 64, data[6:14],
            link_address if link_address else hx(address_bytes),
            description="Link-layer address bytes; interpret using ARPHRD and address length",
            spec="Linux cooked capture v1",
        )
        add_field(
            out.fields, "SLL Protocol", "Linux SLL", 0, 14, 16, data[14:16],
            f"0x{proto:04X}", spec="Linux cooked capture v1",
        )
        if address_length > len(address):
            diag(
                out.diagnostics, "warning", "SLL_ADDRESS_LENGTH_EXCEEDS_FIELD",
                "SLL address length exceeds available header address bytes",
                f"Header declares {address_length} address bytes; SLL carries at most {len(address)}.",
                "Use the raw address bytes only; do not infer a complete link-layer address.",
                category="format", confidence="high",
                standard="Linux cooked capture v1 (DLT_LINUX_SLL)",
            )
        return proto, 16
    if link_type == DLT_LINUX_SLL2:
        if len(data) < 20:
            diag(
                out.diagnostics, "error", "SLL2_HEADER_TRUNCATED",
                "Linux cooked capture v2 header truncated",
                f"Only {len(data)} bytes available; need 20.",
                "Check snaplen and capture integrity before interpreting this frame.",
                category="format", confidence="high", standard="Linux cooked capture v2 (DLT_LINUX_SLL2)",
            )
            return None, None

        proto, reserved, interface_index, hardware_type, packet_type, address_length, address = struct.unpack(
            "!HHIHBB8s", data[:20]
        )
        hardware_type_names = {1: "ARPHRD_ETHER", 772: "ARPHRD_LOOPBACK"}
        packet_type_names = {
            0: "host", 1: "broadcast", 2: "multicast",
            3: "otherhost", 4: "outgoing", 5: "loopback",
        }
        hardware_type_name = hardware_type_names.get(hardware_type)
        packet_type_name = packet_type_names.get(packet_type)
        address_bytes = address[:min(address_length, len(address))]
        link_address = _mac(address_bytes) if hardware_type == 1 and address_length == 6 else None

        out.protocol_stack.append("Linux cooked capture (SLL2)")
        out.link_metadata = {
            "sll2": {
                "protocol": proto,
                "reserved": reserved,
                "interface_index": interface_index,
                "hardware_type": hardware_type,
                "hardware_type_name": hardware_type_name,
                "packet_type": packet_type,
                "packet_type_name": packet_type_name,
                "address_length": address_length,
                "address_hex": hx(address_bytes),
                "link_address": link_address,
            }
        }
        add_field(out.fields, "SLL2 Protocol", "Linux SLL2", 0, 0, 16, data[:2],
                  f"0x{proto:04X}", spec="Linux cooked capture v2")
        add_field(out.fields, "SLL2 Reserved", "Linux SLL2", 0, 2, 16, data[2:4],
                  reserved, spec="Linux cooked capture v2")
        add_field(out.fields, "SLL2 Interface Index", "Linux SLL2", 0, 4, 32, data[4:8],
                  interface_index, description="Kernel interface index carried by the cooked header",
                  spec="Linux cooked capture v2")
        add_field(out.fields, "SLL2 Hardware Type", "Linux SLL2", 0, 8, 16, data[8:10],
                  hardware_type, description=hardware_type_name or "Unrecognized ARPHRD value",
                  spec="Linux cooked capture v2")
        add_field(out.fields, "SLL2 Packet Type", "Linux SLL2", 0, 10, 8, data[10:11],
                  packet_type, description=packet_type_name or "Unrecognized packet type",
                  spec="Linux cooked capture v2")
        add_field(out.fields, "SLL2 Address Length", "Linux SLL2", 0, 11, 8, data[11:12],
                  address_length, unit="bytes", spec="Linux cooked capture v2")
        add_field(out.fields, "SLL2 Address", "Linux SLL2", 0, 12, 64, data[12:20],
                  link_address if link_address else hx(address_bytes),
                  description="Link-layer address bytes; interpret using ARPHRD and address length",
                  spec="Linux cooked capture v2")
        if address_length > len(address):
            diag(
                out.diagnostics, "warning", "SLL2_ADDRESS_LENGTH_EXCEEDS_FIELD",
                "SLL2 address length exceeds available header address bytes",
                f"Header declares {address_length} address bytes; SLL2 carries at most {len(address)}.",
                "Use the raw address bytes only; do not infer a complete link-layer address.",
                category="format", confidence="high", standard="Linux cooked capture v2",
            )
        return proto, 20
    diag(out.diagnostics,"warning","LINKTYPE_NOT_SUPPORTED","Capture link type not yet supported",f"Link type {link_type} is not handled by this prototype.","Use Ethernet, raw IP, Linux SLL or SLL2 captures for this build.")
    return None,None


def _decode_ipv4(data: bytes, off: int, out: ParsedPacket):
    if len(data)<off+20:
        diag(out.diagnostics,"error","IPV4_HEADER_TRUNCATED","IPv4 header truncated","Not enough bytes for the minimum IPv4 header.")
        return
    first,ds,totlen,ident,frag,ttl,proto,check,src,dst=struct.unpack("!BBHHHBBH4s4s",data[off:off+20])
    ver=first>>4; ihl=first&0x0f; hlen=ihl*4
    if ver!=4: diag(out.diagnostics,"error","IPV4_VERSION_INVALID","Invalid IPv4 version",f"Version nibble is {ver}.")
    if ihl<5: diag(out.diagnostics,"error","IPV4_IHL_INVALID","Invalid IPv4 IHL",f"IHL is {ihl}; minimum is 5."); return
    if len(data)<off+hlen:
        diag(out.diagnostics,"error","IPV4_OPTIONS_TRUNCATED","IPv4 header/options truncated",f"IHL declares {hlen} bytes but fewer are captured."); return
    srcs,dsts=_ip4(src),_ip4(dst); flags=(frag>>13)&7; fragoff=frag&0x1fff; mf=bool(flags&1); df=bool(flags&2)
    out.protocol_stack.append("IPv4")
    fields=out.fields
    add_field(fields,"Version","IPv4",0,off,4,data[off:off+1],ver,spec="RFC 791",bit_in_byte=0)
    add_field(fields,"IHL","IPv4",0,off,4,data[off:off+1],ihl,unit="32-bit words",description=f"Header length = {hlen} bytes",spec="RFC 791",bit_in_byte=4)
    add_field(fields,"DSCP","IPv4",0,off+1,6,data[off+1:off+2],ds>>2,spec="RFC 2474",bit_in_byte=0)
    add_field(fields,"ECN","IPv4",0,off+1,2,data[off+1:off+2],ds&3,spec="RFC 3168",bit_in_byte=6)
    for name,p,bits,raw,val,unit,desc in [
        ("Total Length",2,16,data[off+2:off+4],totlen,"bytes","IPv4 datagram length including header"),
        ("Identification",4,16,data[off+4:off+6],ident,None,"Fragment reassembly identification"),
        ("Flags",6,3,data[off+6:off+8],flags,None,"Reserved, DF and MF flags"),
        # Display the encoded 8-byte units like TShark; structured IP metadata retains byte offsets.
    ("Fragment Offset",6,13,data[off+6:off+8],fragoff,"8-byte units","Fragment offset encoded in 8-byte units; byte offset = value × 8"),
        ("TTL",8,8,data[off+8:off+9],ttl,"hops","Time To Live"),
        ("Protocol",9,8,data[off+9:off+10],f"{proto} ({IP_PROTOCOLS.get(proto,'Unknown')})",None,"Next protocol"),
        ("Header Checksum",10,16,data[off+10:off+12],f"0x{check:04X}",None,"IPv4 header checksum")]:
        add_field(fields,name,"IPv4",0,off+p,bits,raw,val,unit=unit,description=desc,spec="RFC 791",bit_in_byte=3 if name=="Fragment Offset" else 0)
    add_field(fields,"Reserved Fragment Flag","IPv4",0,off+6,1,data[off+6:off+8],bool(flags&4),spec="RFC 791",bit_in_byte=0)
    add_field(fields,"Don't Fragment (DF)","IPv4",0,off+6,1,data[off+6:off+8],df,spec="RFC 791",bit_in_byte=1)
    add_field(fields,"More Fragments (MF)","IPv4",0,off+6,1,data[off+6:off+8],mf,spec="RFC 791",bit_in_byte=2)
    add_field(fields,"Source Address","IPv4",0,off+12,32,data[off+12:off+16],srcs,spec="RFC 791")
    add_field(fields,"Destination Address","IPv4",0,off+16,32,data[off+16:off+20],dsts,spec="RFC 791")
    ipv4_checksum_valid = checksum16(data[off:off+hlen]) == 0
    add_field(fields,"IPv4 Header Checksum Verification (derived)","IPv4 Verification",0,off+10,0,data[off+10:off+12],"valid" if ipv4_checksum_valid else "invalid",description="One's-complement checksum over the IPv4 header including options",spec="RFC 791",status="derived" if ipv4_checksum_valid else "warning")
    if not ipv4_checksum_valid:
        diag(out.diagnostics,"warning","IPV4_CHECKSUM_MISMATCH","IPv4 header checksum mismatch","IPv4 header checksum verification failed. Capture/offload effects should be considered.")
    if totlen < hlen:
        diag(out.diagnostics,"error","IPV4_TOTAL_LENGTH_LT_HEADER","IPv4 total length smaller than header",f"Total Length {totlen} is smaller than IHL {hlen}."); return
    if totlen > len(data)-off:
        diag(out.diagnostics,"warning","IPV4_PACKET_TRUNCATED","IPv4 datagram truncated in capture",f"IPv4 Total Length is {totlen} bytes; captured bytes from IP header are {len(data)-off}.")
    if df and mf: diag(out.diagnostics,"warning","IPV4_DF_AND_MF","DF and MF both set","Fragmentation flags form an unusual combination.")
    if flags&4: diag(out.diagnostics,"warning","IPV4_RESERVED_FLAG","IPv4 reserved fragment flag is set","Reserved IPv4 flag bit must be zero.")
    if mf or fragoff:
        diag(out.diagnostics,"info","IPV4_FRAGMENT","IPv4 fragmentation present",f"DF={df}, MF={mf}, fragment offset={fragoff*8} bytes. This prototype does not reassemble IPv4 fragments yet.")
    ipopt=data[off+20:off+hlen]
    if ipopt: _parse_ipv4_options(ipopt,off+20,out)
    ip_end=min(len(data),off+totlen)
    l4start=off+hlen
    payload=data[l4start:ip_end] if l4start<=ip_end else b""
    fragmented=bool(mf or fragoff)
    fragment=None
    if fragmented:
        fragment={
            "family":4,"identification":ident,"offset_bytes":fragoff*8,
            "more_fragments":mf,"dont_fragment":df,"protocol":proto,
            "declared_payload_length":max(0,totlen-hlen),
            "captured_payload_length":len(payload),
            "payload_sha256":hashlib.sha256(payload).hexdigest(),
            "truncated":off+totlen>len(data),"atomic":False,"fragmented":True,
        }
    complete=(off+totlen<=len(data) and not fragmented)
    out.ip={
        "version":4,"src":srcs,"dst":dsts,"src_packed":src,"dst_packed":dst,
        "header_length":hlen,"total_length":totlen,"ttl":ttl,"protocol":proto,
        "df":df,"mf":mf,"fragment_offset":fragoff*8,"complete":complete,
    }
    if fragment is not None:
        out.ip["fragment"]=fragment
    _dispatch_l4(proto,payload,l4start,out,complete,fragoff*8,fragmented=fragmented)


def _parse_ipv4_options(options: bytes, abs_off: int, out: ParsedPacket):
    off=0
    while off<len(options):
        kind=options[off]
        if kind==0:
            add_field(out.fields,"IPv4 Option: End", "IPv4 Option",0,abs_off+off,8,options[off:off+1],0,spec="RFC 791"); break
        if kind==1:
            add_field(out.fields,"IPv4 Option: NOP", "IPv4 Option",0,abs_off+off,8,options[off:off+1],1,spec="RFC 791"); off+=1; continue
        if off+2>len(options):
            diag(out.diagnostics,"warning","IPV4_OPTION_TRUNCATED","IPv4 option truncated","IPv4 option is missing its length byte."); break
        ln=options[off+1]
        if ln<2 or off+ln>len(options):
            diag(out.diagnostics,"warning","IPV4_OPTION_LENGTH_INVALID","IPv4 option length invalid",f"Option kind {kind}, length {ln}."); break
        add_field(out.fields,f"IPv4 Option Kind {kind}","IPv4 Option",0,abs_off+off,8,options[off:off+1],kind,spec="RFC 791")
        add_field(out.fields,"Option Length","IPv4 Option",0,abs_off+off+1,8,options[off+1:off+2],ln,unit="bytes",spec="RFC 791")
        add_field(out.fields,"Option Data","IPv4 Option",0,abs_off+off+2,(ln-2)*8,options[off+2:off+ln],hx(options[off+2:off+ln]),spec="RFC 791")
        off+=ln


def _decode_ipv6(data: bytes, off: int, out: ParsedPacket):
    if len(data)<off+40:
        diag(out.diagnostics,"error","IPV6_HEADER_TRUNCATED","IPv6 header truncated","Not enough bytes for the fixed 40-byte IPv6 header."); return
    first,plen,next_header,hop,src,dst=struct.unpack("!IHBB16s16s",data[off:off+40])
    ver=(first>>28)&15; tc=(first>>20)&255; flow=first&0xfffff
    srcs,dsts=_ip6(src),_ip6(dst)
    out.protocol_stack.append("IPv6")
    add_field(out.fields,"Version","IPv6",0,off,4,data[off:off+4],ver,spec="RFC 8200",bit_in_byte=0)
    add_field(out.fields,"Traffic Class","IPv6",0,off,8,data[off:off+4],tc,spec="RFC 8200",bit_in_byte=4)
    add_field(out.fields,"Flow Label","IPv6",0,off,20,data[off:off+4],flow,spec="RFC 8200",bit_in_byte=12)
    add_field(out.fields,"Payload Length","IPv6",0,off+4,16,data[off+4:off+6],plen,unit="bytes",spec="RFC 8200")
    add_field(out.fields,"Next Header","IPv6",0,off+6,8,data[off+6:off+7],f"{next_header} ({IP_PROTOCOLS.get(next_header,'Extension/Unknown')})",spec="RFC 8200")
    add_field(out.fields,"Hop Limit","IPv6",0,off+7,8,data[off+7:off+8],hop,spec="RFC 8200")
    add_field(out.fields,"Source Address","IPv6",0,off+8,128,data[off+8:off+24],srcs,spec="RFC 8200")
    add_field(out.fields,"Destination Address","IPv6",0,off+24,128,data[off+24:off+40],dsts,spec="RFC 8200")
    if plen==0:
        diag(out.diagnostics,"info","IPV6_JUMBOGRAM_UNSUPPORTED","IPv6 payload length is zero","Could be an IPv6 jumbogram; Jumbo Payload option parsing is not implemented in this prototype.")
    ip_end=min(len(data),off+40+plen) if plen else len(data)
    pos=off+40; nh=next_header; frag_offset=0; fragmented=False; fragment=None
    ext_names={0:"Hop-by-Hop Options",43:"Routing",60:"Destination Options",135:"Mobility",139:"HIP",140:"Shim6"}
    while nh in ext_names or nh in (44,51):
        if nh==44:
            declared_payload_end=off+40+plen if plen else len(data)
            if pos+8>declared_payload_end:
                diag(out.diagnostics,"error","IPV6_FRAGMENT_HEADER_EXCEEDS_PAYLOAD",
                     "IPv6 Fragment header exceeds the declared IPv6 payload",
                     f"Fragment header needs bytes through offset {pos+8-off-40}, but IPv6 Payload Length is {plen} bytes.",
                     "Verify the IPv6 Payload Length and Fragment Header bytes in the original frame.",
                     category="format",confidence="high",standard="RFC 8200",
                     evidence=[f"frame {out.index}"])
                return
            if len(data)<pos+8:
                diag(out.diagnostics,"error","IPV6_FRAGMENT_HEADER_TRUNCATED",
                     "IPv6 Fragment header truncated in capture",
                     f"Fragment header needs 8 bytes; only {max(0,len(data)-pos)} bytes are captured.",
                     "Check snap length and compare the original frame at the same observation point.",
                     category="capture_quality",confidence="high",standard="RFC 8200",
                     evidence=[f"frame {out.index}"],
                     caveats=["Capture truncation does not establish network packet loss."])
                return
            next_nh=data[pos]
            reserved_octet=data[pos+1]
            offbits=struct.unpack("!H",data[pos+2:pos+4])[0]
            offset_units=(offbits>>3)&0x1fff
            frag_offset=offset_units*8
            more_fragments=bool(offbits&1)
            identification=struct.unpack("!I",data[pos+4:pos+8])[0]
            atomic=(frag_offset==0 and not more_fragments)
            fragmented=not atomic
            fragment_start=pos+8
            fragment_end=min(len(data),ip_end)
            fragment_payload=data[fragment_start:fragment_end] if fragment_start<=fragment_end else b""
            fragment={
                "family":6,"identification":identification,"offset_bytes":frag_offset,
                "more_fragments":more_fragments,"dont_fragment":None,"protocol":next_nh,
                "declared_payload_length":max(0,off+40+plen-fragment_start),
                "captured_payload_length":len(fragment_payload),
                "payload_sha256":hashlib.sha256(fragment_payload).hexdigest(),
                "truncated":off+40+plen>len(data),"atomic":atomic,"fragmented":fragmented,
                "reserved_octet":reserved_octet,"reserved_bits":(offbits>>1)&0x3,
            }
            if reserved_octet != 0 or (offbits & 0x0006):
                diag(out.diagnostics,"warning","IPV6_FRAGMENT_RESERVED_BITS_NONZERO",
                     "IPv6 Fragment header reserved bits are non-zero",
                     f"Reserved octet={reserved_octet}; reserved offset/flags bits={(offbits >> 1) & 0x3}.",
                     "Check the original frame and verify the IPv6 Fragment header fields against RFC 8200.",
                     category="format",confidence="high",standard="RFC 8200",
                     evidence=[f"frame {out.index}"])
            out.protocol_stack.append("IPv6 Fragment")
            add_field(out.fields,"Fragment Next Header","IPv6 Fragment",0,pos,8,data[pos:pos+1],next_nh,spec="RFC 8200")
            add_field(out.fields,"Fragment Reserved Octet","IPv6 Fragment",0,pos+1,8,data[pos+1:pos+2],reserved_octet,spec="RFC 8200")
            add_field(out.fields,"Fragment Offset","IPv6 Fragment",0,pos+2,13,data[pos+2:pos+4],offset_units,unit="8-byte units",description="Byte offset = field value × 8",spec="RFC 8200",bit_in_byte=3)
            add_field(out.fields,"Fragment Reserved Bits","IPv6 Fragment",0,pos+2,2,data[pos+2:pos+4],(offbits>>1)&0x3,spec="RFC 8200",bit_in_byte=1)
            add_field(out.fields,"More Fragments","IPv6 Fragment",0,pos+2,1,data[pos+2:pos+4],more_fragments,spec="RFC 8200",bit_in_byte=15)
            add_field(out.fields,"Fragment Identification","IPv6 Fragment",0,pos+4,32,data[pos+4:pos+8],identification,spec="RFC 8200")
            nh=next_nh; pos+=8
            if frag_offset: break
            continue
        if nh==51:
            if len(data)<pos+2: diag(out.diagnostics,"error","IPV6_AH_TRUNCATED","IPv6 AH header truncated","AH header is incomplete."); return
            next_nh=data[pos]; extlen=(data[pos+1]+2)*4
        else:
            if len(data)<pos+2: diag(out.diagnostics,"error","IPV6_EXTENSION_TRUNCATED","IPv6 extension header truncated",f"{ext_names.get(nh,'Extension')} header is incomplete."); return
            next_nh=data[pos]; extlen=(data[pos+1]+1)*8
        if len(data)<pos+extlen: diag(out.diagnostics,"error","IPV6_EXTENSION_LENGTH_INVALID","IPv6 extension length exceeds capture",f"Extension length declares {extlen} bytes."); return
        out.protocol_stack.append(ext_names.get(nh,"AH" if nh==51 else "Extension"))
        add_field(out.fields,f"{ext_names.get(nh,'AH')} Header Length","IPv6 Extension",0,pos+1,8,data[pos+1:pos+2],extlen,unit="bytes",spec="RFC 8200 / RFC 4302")
        nh=next_nh; pos+=extlen
    if pos>ip_end: pos=ip_end
    payload=data[pos:ip_end]
    complete=(off+40+plen<=len(data) and not fragmented and plen>0)
    out.ip={
        "version":6,"src":srcs,"dst":dsts,"src_packed":src,"dst_packed":dst,
        "header_length":pos-off,"total_length":40+plen,"ttl":hop,"protocol":nh,
        "complete":complete,"fragment_offset":frag_offset,
    }
    if fragment is not None:
        out.ip["fragment"]=fragment
    _dispatch_l4(nh,payload,pos,out,complete,frag_offset,fragmented=fragmented)


def _dispatch_l4(proto: int, payload: bytes, abs_off: int, out: ParsedPacket, complete: bool, fragment_offset: int, fragmented: bool = False):
    name=IP_PROTOCOLS.get(proto,f"IP Protocol {proto}")
    if fragment_offset > 0:
        out.protocol_stack.append(f"{name} Fragment Payload")
        out.payload_hex=hx(payload[:256])
        out.summary=f"{out.ip['src']} → {out.ip['dst']} {name} non-initial fragment ({len(payload)} captured bytes)"
        diag(out.diagnostics,"info","NON_INITIAL_FRAGMENT_NOT_DECODED","Non-initial IP fragment not passed to transport decoder","This fragment starts after the beginning of the original IP payload, so it does not contain the TCP/UDP header. Fragment reassembly is not implemented in this prototype.","Analyze the complete fragment set or use a capture with reassembly support.")
        return
    if proto==6:
        out.protocol_stack.append("TCP")
        meta,tcp_label=decode_tcp(payload,abs_off,out.ip,out.fields,out.diagnostics,complete)
        if meta is None:
            out.protocol_stack[-1]=tcp_label
        out.tcp=meta; out.transport=meta
        if fragmented and meta:
            meta["ip_fragmented"]=True
            meta["payload_complete"]=False
            out.transport=meta
        if meta:
            out.summary=f"{out.ip['src']}:{meta['src_port']} → {out.ip['dst']}:{meta['dst_port']} [ {' '.join(meta['flags']) or 'no flags'} ] {meta['payload_length']} bytes"
            out.payload_hex=meta["payload_hex"]
            _hl=int(meta.get("header_length",0) or 0)
            out.payload_bytes=(payload[_hl:] if (complete and _hl<=len(payload)) else b"")
            _hl=int(meta.get("header_length",0) or 0)
            out.payload_bytes=(payload[_hl:] if (complete and _hl<=len(payload)) else b"")
            hints={20:"FTP Data",21:"FTP Control",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"TLS",465:"SMTPS",587:"SMTP Submission",993:"IMAPS",995:"POP3S",8080:"HTTP Alternate",8443:"TLS Alternate"}
            hint=hints.get(meta['dst_port']) or hints.get(meta['src_port'])
            if hint:
                out.protocol_stack.append(f"{hint} (port heuristic; payload not decoded)")
    elif proto==17:
        out.protocol_stack.append("UDP")
        if len(payload)<8:
            diag(out.diagnostics,"error","UDP_HEADER_TRUNCATED","UDP header truncated","UDP header needs 8 bytes."); return
        src,dst,ln,cs=struct.unpack("!HHHH",payload[:8])
        for n,o,b,r,v,u,d in [("Source Port",0,16,payload[:2],src,"port","Sender UDP port"),("Destination Port",2,16,payload[2:4],dst,"port","Receiver UDP port"),("Length",4,16,payload[4:6],ln,"bytes","UDP header plus payload length"),("Checksum",6,16,payload[6:8],f"0x{cs:04X}",None,"UDP checksum")]:
            add_field(out.fields,n,"UDP",0,abs_off+o,b,r,v,unit=u,description=d,spec="RFC 768")
        udp_payload=payload[8:min(len(payload),ln)] if ln>=8 else b""
        if ln<8: diag(out.diagnostics,"error","UDP_LENGTH_LT8","Invalid UDP length",f"UDP Length is {ln}; minimum is 8.")
        if ln>len(payload) and not fragmented: diag(out.diagnostics,"warning","UDP_TRUNCATED","UDP datagram truncated",f"UDP Length is {ln}, captured transport payload is {len(payload)}.")
        out.transport={"src_port":src,"dst_port":dst,"length":ln,"checksum":cs,"payload_length":len(udp_payload)}
        out.summary=f"{out.ip['src']}:{src} → {out.ip['dst']}:{dst} UDP {len(udp_payload)} bytes"
        out.payload_hex=hx(udp_payload[:256])
        if fragmented:
            out.transport.update({"ip_fragmented":True,"payload_complete":False})
            out.protocol_stack.append("IP Fragment – application payload pending")
            out.summary=f"{out.ip['src']}:{src} → {out.ip['dst']}:{dst} UDP first fragment ({len(udp_payload)} captured payload bytes)"
            diag(out.diagnostics,"info","IP_FRAGMENT_UPPER_LAYER_NOT_DECODED",
                 "Incomplete IP fragment not passed to application decoder",
                 "The UDP header is visible, but this IP fragment does not contain the complete original datagram. SIP/SDP/RTP/RTCP interpretation is intentionally withheld.",
                 "Collect the full fragment set and compare the observation-point capture before making an application-layer diagnosis.",
                 category="capture_quality",confidence="high",standard="RFC 791 / RFC 8200",
                 evidence=[f"frame {out.index}"],caveats=["No IP fragment reassembly is performed."])
            return
        sip_message = parse_sip_datagram(udp_payload)
        if sip_message is not None:
            out.application = {"protocol": "SIP", "message": sip_message}
            out.protocol_stack.append("SIP")
            if sip_message.get("sdp") is not None:
                out.protocol_stack.append("SDP")
            start_line = sip_message.get("start_line")
            if start_line:
                start_raw = start_line.encode("ascii", errors="replace")
                start_pos = udp_payload.find(start_raw)
                if start_pos >= 0:
                    add_field(out.fields, "SIP Start Line", "SIP", 0, abs_off + 8 + start_pos,
                              len(start_raw) * 8, start_raw, start_line, spec="RFC 3261")
            for span in sip_message.get("field_spans", []):
                field_offset = int(span.get("byte_offset", -1))
                field_length = int(span.get("raw_length", 0))
                if field_offset < 0 or field_length <= 0 or field_offset + field_length > len(udp_payload):
                    continue
                raw_field = udp_payload[field_offset:field_offset + field_length]
                add_field(out.fields, f"SIP {span['name']}", "SIP", 0, abs_off + 8 + field_offset,
                          len(raw_field) * 8, raw_field, span.get("value"), spec="RFC 3261")
            sdp = sip_message.get("sdp")
            if sdp:
                body_offset = int(sip_message.get("sdp_body_offset") or 0)
                for span in sdp.get("field_spans", []):
                    field_offset = body_offset + int(span.get("byte_offset", 0))
                    field_length = int(span.get("raw_length", 0))
                    if field_length <= 0 or field_offset + field_length > len(udp_payload):
                        continue
                    raw_field = udp_payload[field_offset:field_offset + field_length]
                    add_field(out.fields, span.get("name", "SDP Field"), "SDP", 0,
                              abs_off + 8 + field_offset, len(raw_field) * 8,
                              raw_field, span.get("value"), spec="RFC 8866")
            if sip_message.get("status") in {"malformed", "truncated", "rejected"}:
                diag(out.diagnostics, "warning", "SIP_MESSAGE_INCOMPLETE",
                     "SIP message is incomplete or malformed",
                     str(sip_message.get("error") or sip_message.get("status")),
                     "Verify UDP capture completeness, Content-Length and the original frame.",
                     category="application", confidence="high", standard="RFC 3261",
                     evidence=[f"frame {out.index}"], wireshark_filter="sip")
            sip_label = sip_message.get("method") or (
                f"{sip_message.get('status_code')} {sip_message.get('reason') or ''}".strip()
            )
            out.summary = f"{out.ip['src']}:{src} → {out.ip['dst']}:{dst} SIP {sip_label}"
        else:
            rtcp = parse_rtcp_compound(udp_payload)
            if isinstance(rtcp, dict):
                # RTCP packet/report-block offsets are relative to the UDP payload.
                # Preserve the payload base so evidence resolves against the captured
                # frame, never the PCAP file byte offset.
                rtcp["udp_payload_frame_offset"] = abs_off + 8
            rtp = parse_rtp_packet(udp_payload)
            if rtp is not None and rtcp is not None:
                # RTP marker + payload type values can overlap the RTCP packet-type
                # range. Preserve both candidates and use SDP tuple/PT evidence later.
                out.application = {"protocol": "RTP/RTCP candidate", "rtp": rtp, "rtcp": rtcp}
                out.protocol_stack.append("RTP/RTCP candidate")
            elif rtcp is not None:
                out.application = {"protocol": "RTCP", "rtcp": rtcp}
                out.protocol_stack.append("RTCP candidate")
            elif rtp is not None:
                out.application = {"protocol": "RTP", "rtp": rtp}
                out.protocol_stack.append("RTP candidate")
            if rtcp is not None:
                rtcp_packets = rtcp.get("packets") or []
                if rtcp_packets:
                    for rtcp_packet in rtcp_packets:
                        packet_type_offset = int(rtcp_packet.get("packet_offset", 0)) + 1
                        if 0 <= packet_type_offset < len(udp_payload):
                            add_field(
                                out.fields, "RTCP Packet Type Candidate", "RTCP", 0,
                                abs_off + 8 + packet_type_offset, 8,
                                udp_payload[packet_type_offset:packet_type_offset + 1],
                                int(rtcp_packet["type"]), spec="RFC 3550",
                            )
                        for report_block in rtcp_packet.get("report_blocks", []):
                            try:
                                report_offset = int(report_block["report_block_offset"])
                                report_index = int(report_block.get("report_block_index", 0)) + 1
                            except (KeyError, TypeError, ValueError):
                                continue
                            report_fields = (
                                ("Report Target SSRC", 0, 32, "ssrc", None),
                                ("Fraction Lost", 4, 8, "fraction_lost", "1/256"),
                                ("Cumulative Packets Lost", 5, 24, "cumulative_packets_lost", "packets"),
                                ("Highest Extended Sequence", 8, 32, "highest_sequence", "sequence number"),
                                ("Interarrival Jitter", 12, 32, "interarrival_jitter", "RTP clock ticks"),
                                ("Last SR Timestamp", 16, 32, "lsr", "compact NTP"),
                                ("Delay Since Last SR", 20, 32, "dlsr", "1/65536 seconds"),
                            )
                            for label, relative_offset, bit_length, value_key, unit in report_fields:
                                field_offset = report_offset + relative_offset
                                field_size = bit_length // 8
                                field_end = field_offset + field_size
                                if field_offset < 0 or field_end > len(udp_payload):
                                    continue
                                raw = udp_payload[field_offset:field_end]
                                add_field(
                                    out.fields,
                                    f"RTCP Report Block {report_index} {label}",
                                    "RTCP", 0, abs_off + 8 + field_offset,
                                    bit_length, raw, report_block.get(value_key),
                                    unit=unit, spec="RFC 3550",
                                )
                elif len(udp_payload) >= 2:
                    # Preserve the first packet-type candidate even when the
                    # compound parser rejects an incomplete/malformed datagram.
                    add_field(out.fields, "RTCP Packet Type Candidate", "RTCP", 0, abs_off + 9, 8,
                              udp_payload[1:2], udp_payload[1], spec="RFC 3550")
                if rtcp.get("status") == "malformed":
                    diag(out.diagnostics, "info", "RTCP_COMPOUND_CANDIDATE_MALFORMED",
                         "RTCP interpretation candidate has invalid compound boundaries",
                         str(rtcp.get("error")),
                         "Confirm the SDP media endpoint and rtcp-mux setting before classifying this datagram as RTCP.",
                         category="application", confidence="low", standard="RFC 3550",
                         evidence=[f"frame {out.index}"], wireshark_filter="rtcp")
            if rtp is not None:
                if rtp.get("status") == "candidate":
                    for name, offset, raw, value, bits in (
                        ("RTP Version", 0, udp_payload[0:1], rtp["version"], 2),
                        ("RTP Payload Type", 1, udp_payload[1:2], rtp["payload_type"], 7),
                        ("RTP Sequence Number", 2, udp_payload[2:4], rtp["sequence_number"], 16),
                        ("RTP Timestamp", 4, udp_payload[4:8], rtp["timestamp"], 32),
                        ("RTP SSRC", 8, udp_payload[8:12], rtp["ssrc"], 32),
                    ):
                        add_field(out.fields, name, "RTP", 0, abs_off + 8 + offset,
                                  bits, raw, value, spec="RFC 3550",
                                  bit_in_byte=(1 if name == "RTP Payload Type" else 0))
                else:
                    diag(out.diagnostics, "warning", "RTP_HEADER_MALFORMED",
                         "RTP candidate has an invalid header", str(rtp.get("error")),
                         "Check RTP header length, CSRC, extension and padding boundaries.",
                         category="format", confidence="high", standard="RFC 3550",
                         evidence=[f"frame {out.index}"], wireshark_filter="rtp")
            if src in (53,67,68,69,123,161,162) or dst in (53,67,68,69,123,161,162):
                hint={53:"DNS",67:"DHCP",68:"DHCP",69:"TFTP",123:"NTP",161:"SNMP",162:"SNMP Trap"}
                p=hint.get(dst) or hint.get(src)
                out.protocol_stack.append(f"{p} (identified by port; payload decoder pending)")
    elif proto==132:
        if fragmented:
            out.protocol_stack.append("SCTP Fragment – association payload pending")
            out.transport={"protocol":"SCTP","ip_fragmented":True,"payload_complete":False}
            diag(out.diagnostics,"info","IP_FRAGMENT_UPPER_LAYER_NOT_DECODED",
                 "Incomplete IP fragment not passed to SCTP decoder",
                 "The SCTP common header and chunks may be split across IP fragments. Association and Diameter analysis is withheld until complete datagram visibility is available.",
                 "Collect the complete fragment set and confirm the same capture interface and observation point.",
                 category="capture_quality",confidence="high",standard="RFC 791 / RFC 8200",
                 evidence=[f"frame {out.index}"],caveats=["No IP fragment reassembly is performed."])
            return
        sctp = parse_sctp_packet(payload)
        if sctp is None:
            out.protocol_stack.append("SCTP")
            diag(out.diagnostics, "warning", "SCTP_HEADER_TRUNCATED",
                 "SCTP common header is truncated",
                 "SCTP needs at least a 12-byte common header.",
                 "Capture the complete transport header at the network observation point.",
                 category="format", confidence="high", standard="RFC 4960",
                 evidence=[f"frame {out.index}"], wireshark_filter="sctp")
            return
        out.protocol_stack.append("SCTP")
        out.transport = {
            "src_port": sctp["src_port"], "dst_port": sctp["dst_port"],
            "verification_tag": sctp["verification_tag"],
            "checksum": sctp["checksum"], "checksum_status": sctp["checksum_status"],
        }
        add_field(out.fields, "SCTP Source Port", "SCTP", 0, abs_off, 16,
                  payload[0:2], sctp["src_port"], unit="port", spec="RFC 4960")
        add_field(out.fields, "SCTP Destination Port", "SCTP", 0, abs_off + 2, 16,
                  payload[2:4], sctp["dst_port"], unit="port", spec="RFC 4960")
        add_field(out.fields, "SCTP Verification Tag", "SCTP", 0, abs_off + 4, 32,
                  payload[4:8], sctp["verification_tag"], spec="RFC 4960")
        add_field(out.fields, "SCTP Checksum", "SCTP", 0, abs_off + 8, 32,
                  payload[8:12], f"0x{sctp['checksum']:08X}", spec="RFC 4960")
        diameter_messages = []
        for chunk in sctp.get("chunks", []):
            chunk_offset = int(chunk.get("offset", 0))
            chunk_abs = abs_off + chunk_offset
            if chunk["name"] == "DATA":
                add_field(out.fields, "SCTP DATA TSN", "SCTP", 0, chunk_abs + 4, 32,
                          payload[chunk_offset + 4:chunk_offset + 8], chunk.get("tsn"), spec="RFC 4960")
                add_field(out.fields, "SCTP Stream Identifier", "SCTP", 0, chunk_abs + 8, 16,
                          payload[chunk_offset + 8:chunk_offset + 10], chunk.get("stream_id"), spec="RFC 4960")
                add_field(out.fields, "SCTP Stream Sequence Number", "SCTP", 0, chunk_abs + 10, 16,
                          payload[chunk_offset + 10:chunk_offset + 12], chunk.get("stream_sequence"), spec="RFC 4960")
                add_field(out.fields, "SCTP Payload Protocol Identifier", "SCTP", 0, chunk_abs + 12, 32,
                          payload[chunk_offset + 12:chunk_offset + 16], chunk.get("ppid"), spec="RFC 4960")
                diameter = chunk.get("diameter")
                if diameter is not None:
                    chunk["diameter"] = diameter
                    diameter_messages.append({
                        "chunk_offset": chunk_offset,
                        "data_offset": chunk.get("data_offset"),
                        "message": diameter,
                    })
                    out.protocol_stack.append("Diameter")
                    diameter_offset = int(chunk.get("data_offset", 0))
                    message_length = int(diameter.get("message_length", 0))
                    if message_length >= 20 and diameter_offset + message_length <= len(payload):
                        add_field(out.fields, "Diameter Command Code", "Diameter", 0,
                                  abs_off + diameter_offset + 5, 24,
                                  payload[diameter_offset + 5:diameter_offset + 8],
                                  diameter.get("command_code"), spec="RFC 6733")
                        add_field(out.fields, "Diameter Application ID", "Diameter", 0,
                                  abs_off + diameter_offset + 8, 32,
                                  payload[diameter_offset + 8:diameter_offset + 12],
                                  diameter.get("application_id"), spec="RFC 6733")
                        add_field(out.fields, "Diameter Hop-by-Hop Identifier", "Diameter", 0,
                                  abs_off + diameter_offset + 12, 32,
                                  payload[diameter_offset + 12:diameter_offset + 16],
                                  diameter.get("hop_by_hop"), spec="RFC 6733")
            # Keep DATA bytes only within the in-process analysis lifecycle.
            # communications.py consumes them for TSN/stream reassembly; service.py
            # removes them before any report or API projection is serialized.
        out.application = {
            "protocol": "SCTP",
            "sctp": sctp,
            "diameter_messages": diameter_messages,
        }
        if sctp["status"] == "malformed":
            diag(out.diagnostics, "warning", "SCTP_PACKET_MALFORMED",
                 "SCTP packet has malformed chunk boundaries",
                 "; ".join(sctp["diagnostics"]),
                 "Verify chunk length, alignment and capture completeness.",
                 category="format", confidence="high", standard="RFC 4960",
                 evidence=[f"frame {out.index}"], wireshark_filter="sctp")
        if any(item.get("message", {}).get("status") in {"truncated", "malformed", "rejected"}
               for item in diameter_messages):
            diag(out.diagnostics, "warning", "DIAMETER_MESSAGE_INCOMPLETE",
                 "Diameter message is incomplete or malformed",
                 "The captured SCTP DATA payload does not contain one complete valid Diameter message.",
                 "Check SCTP DATA fragmentation/reassembly and Diameter message length.",
                 category="format", confidence="high", standard="RFC 6733",
                 evidence=[f"frame {out.index}"], wireshark_filter="diameter")
        command_names = [
            item["message"].get("command_name") or str(item["message"].get("command_code"))
            for item in diameter_messages
        ]
        suffix = ", ".join(command_names[:4]) if command_names else f"{sctp['chunk_count']} SCTP chunks"
        out.summary = (
            f"{out.ip['src']}:{sctp['src_port']} → {out.ip['dst']}:{sctp['dst_port']} "
            f"SCTP {suffix}"
        )
        out.payload_hex = hx(payload[:256])
    elif proto==89:
        out.protocol_stack.append("OSPF (payload decoder pending)")
        out.summary=f"{out.ip['src']} → {out.ip['dst']} OSPF ({len(payload)} bytes)"
        out.payload_hex=hx(payload[:256])
    elif proto==1: out.protocol_stack.append("ICMP (decoder pending)"); out.payload_hex=hx(payload[:128])
    elif proto==58: out.protocol_stack.append("ICMPv6 (decoder pending)"); out.payload_hex=hx(payload[:128])
    else:
        out.protocol_stack.append(name); out.payload_hex=hx(payload[:256])
        if not out.summary: out.summary=f"{out.ip['src']} → {out.ip['dst']} {name} ({len(payload)} bytes)"


def _decode_arp(data: bytes, off: int, out: ParsedPacket):
    if len(data)<off+8: diag(out.diagnostics,"error","ARP_HEADER_TRUNCATED","ARP header truncated","ARP fixed header needs 8 bytes."); return
    htype,ptype,hlen,plen,op=struct.unpack("!HHBBH",data[off:off+8])
    total=8+2*hlen+2*plen
    if len(data)<off+total: diag(out.diagnostics,"error","ARP_ADDRESS_FIELDS_TRUNCATED","ARP address fields truncated",f"Address lengths require {total} bytes."); return
    pos=off+8; sha=data[pos:pos+hlen]; pos+=hlen; spa=data[pos:pos+plen]; pos+=plen; tha=data[pos:pos+hlen]; pos+=hlen; tpa=data[pos:pos+plen]
    out.protocol_stack.append("ARP")
    add_field(out.fields,"Hardware Type","ARP",0,off,16,data[off:off+2],htype,description="Link-layer address type",spec="RFC 826")
    add_field(out.fields,"Protocol Type","ARP",0,off+2,16,data[off+2:off+4],f"0x{ptype:04X}",spec="RFC 826")
    add_field(out.fields,"Hardware Address Length","ARP",0,off+4,8,data[off+4:off+5],hlen,unit="bytes",spec="RFC 826")
    add_field(out.fields,"Protocol Address Length","ARP",0,off+5,8,data[off+5:off+6],plen,unit="bytes",spec="RFC 826")
    add_field(out.fields,"Operation","ARP",0,off+6,16,data[off+6:off+8],{1:"request",2:"reply"}.get(op,f"unknown ({op})"),spec="RFC 826")
    if hlen==6 and plen==4:
        vals=[("Sender MAC",off+8,sha,_mac(sha)),("Sender IPv4",off+14,spa,_ip4(spa)),("Target MAC",off+18,tha,_mac(tha)),("Target IPv4",off+24,tpa,_ip4(tpa))]
    else:
        vals=[("Sender Hardware Address",off+8,sha,hx(sha)),("Sender Protocol Address",off+8+hlen,spa,hx(spa)),("Target Hardware Address",off+8+hlen+plen,tha,hx(tha)),("Target Protocol Address",off+8+2*hlen+plen,tpa,hx(tpa))]
    for n,o,r,v in vals: add_field(out.fields,n,"ARP",0,o,len(r)*8,r,v,spec="RFC 826")
    out.transport={"arp_operation":op,"sender_mac":_mac(sha) if hlen==6 else hx(sha),"sender_ip":_ip4(spa) if plen==4 else hx(spa),"target_mac":_mac(tha) if hlen==6 else hx(tha),"target_ip":_ip4(tpa) if plen==4 else hx(tpa)}
    op_name={1:"request",2:"reply"}.get(op,f"operation {op}")
    out.summary=f"ARP {op_name} {out.transport['sender_ip']} → {out.transport['target_ip']}"
