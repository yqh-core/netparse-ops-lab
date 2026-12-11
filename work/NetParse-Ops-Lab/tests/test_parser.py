from pathlib import Path
import pytest
import struct
from netparse.pcap import read_capture, read_capture_file, iter_capture, CaptureError
from netparse.decoder import decode_packet
from netparse.sessions import analyze_sessions
from netparse.ip_fragments import analyze_ip_fragments

ROOT=Path(__file__).resolve().parents[1]


def packets():
    return [decode_packet(p) for p in read_capture_file(ROOT/'samples'/'tcp_ops_lab.pcap')]


def test_sample_capture_and_protocol_stack():
    ps=packets()
    assert len(ps)==10
    assert ps[0].protocol_stack == ['Ethernet II','IPv4','TCP','TLS (port heuristic; payload not decoded)']
    assert ps[8].protocol_stack[-1].startswith('DNS (identified by port')
    assert ps[9].protocol_stack[-1]=='ARP'


def test_tcp_complete_fixed_header_fields_and_offsets():
    p=packets()[0]
    f={x.name:x for x in p.fields}
    assert f['Source Port'].value==49152
    assert f['Destination Port'].value==443
    assert f['Sequence Number'].value==1000
    assert f['Data Offset'].value==10
    assert f['Data Offset'].bit_length==4
    assert f['Data Offset'].byte_offset==46  # Ethernet 14 + IPv4 20 + TCP offset 12
    assert f['Reserved'].bit_length==3
    assert f['AE (Accurate ECN)'].bit_length==1
    assert f['AE (Accurate ECN)'].bit_offset==46*8+7
    assert f['Window'].value==64240
    assert f['Checksum'].value == f"0x{p.tcp['checksum']:04X}"
    assert p.tcp['checksum_status']=='valid'


def test_tcp_options_all_common_options():
    p=packets()[0]
    opts=p.tcp['options']
    assert [(o['kind'],o['name']) for o in opts]==[(2,'Maximum Segment Size'),(3,'Window Scale'),(4,'SACK Permitted'),(1,'NOP'),(8,'Timestamps')]
    assert opts[0]['value']==1460
    assert opts[1]['value']==7
    assert opts[2]['value'] is True
    assert opts[4]['value']['tsval']==100000


def test_session_triage_and_contextual_window_scale():
    ps=packets()
    sessions=analyze_sessions(ps)
    assert len(sessions)==1
    s=sessions[0]
    assert s['handshake']=='complete'
    assert s['window_scaling_negotiated'] is True
    assert [e['packet'] for e in s['zero_window_events']]==[6]
    assert s['reset_packets']==[8]
    assert s['retransmission_candidates']==[5]
    # Window scale is negotiated in SYN for each sender and shown only as derived context.
    assert ps[2].tcp['window_effective']==501*(2**7)
    derived=[f for f in ps[2].fields if f.id=='tcp.session.effective_window']
    assert derived and derived[0].status=='derived'


def test_zero_window_and_rst_diagnostics():
    ps=packets()
    assert 'TCP_ZERO_WINDOW' in [d.code for d in ps[5].diagnostics]
    assert 'TCP_RST' in [d.code for d in ps[7].diagnostics]


def test_malformed_capture_is_rejected():
    try:
        read_capture(b'not a packet file')
    except CaptureError as e:
        assert 'Unrecognized' in str(e)
    else:
        assert False, 'expected CaptureError'


def test_iter_capture_is_lazy_and_matches_classic_pcap_list_api():
    data=(ROOT/'samples'/'tcp_ops_lab.pcap').read_bytes()
    packets=iter_capture(data)
    assert iter(packets) is packets
    streamed=list(packets)
    listed=read_capture(data)
    assert [(p.index,p.timestamp,p.link_type,p.data) for p in streamed] == [
        (p.index,p.timestamp,p.link_type,p.data) for p in listed
    ]


def test_pcapng_minimal_epb():
    # A little-endian section header, one Ethernet interface and one empty EPB frame.
    def block(t,body):
        n=12+len(body)
        return struct.pack('<II',t,n)+body+struct.pack('<I',n)
    shb_body=struct.pack('<IHHq',0x1A2B3C4D,1,0,-1)
    idb_body=struct.pack('<HHI',1,0,65535)
    frame=bytes.fromhex('00112233445566778899aabb0800')
    padded=frame+b'\0'*((-len(frame))%4)
    epb_body=struct.pack('<IIIII',0,0,1234567,len(frame),len(frame))+padded
    raw=block(0x0A0D0D0A,shb_body)+block(1,idb_body)+block(6,epb_body)
    ps=read_capture(raw)
    streamed=list(iter_capture(raw))
    assert len(ps)==1
    assert [(p.index,p.timestamp,p.link_type,p.data,p.interface_id) for p in streamed] == [
        (p.index,p.timestamp,p.link_type,p.data,p.interface_id) for p in ps
    ]
    assert ps[0].link_type==1
    assert ps[0].timestamp==1.234567
    assert ps[0].data==frame


def test_ae_flag_is_parsed_in_reserved_octet_not_flags_octet():
    raw=read_capture_file(ROOT/'samples'/'tcp_ops_lab.pcap')[0]
    frame=bytearray(raw.data)
    frame[14+20+12] |= 0x01
    raw.data=bytes(frame)
    p=decode_packet(raw)
    f={x.name:x for x in p.fields}
    assert f['AE (Accurate ECN)'].value is True
    assert f['AE (Accurate ECN)'].byte_offset==46
    assert f['AE (Accurate ECN)'].bit_offset==46*8+7


def test_invalid_data_offset_does_not_treat_header_bytes_as_payload():
    raw=read_capture_file(ROOT/'samples'/'tcp_ops_lab.pcap')[0]
    frame=bytearray(raw.data)
    frame[14+20+12] = 0x40  # Data Offset 4 words: invalid
    raw.data=bytes(frame)
    p=decode_packet(raw)
    assert 'TCP_DATA_OFFSET_LT5' in [d.code for d in p.diagnostics]
    assert p.tcp['payload_length']==0


def test_invalid_tcp_option_length_is_reported_safely():
    raw=read_capture_file(ROOT/'samples'/'tcp_ops_lab.pcap')[0]
    frame=bytearray(raw.data)
    frame[14+20+20+1] = 1  # MSS Length must be 4; 1 is invalid (< 2)
    raw.data=bytes(frame)
    p=decode_packet(raw)
    assert 'TCP_OPTION_LENGTH_INVALID' in [d.code for d in p.diagnostics]


def test_reserved_option_value_is_preserved_as_raw():
    raw=read_capture_file(ROOT/'samples'/'tcp_ops_lab.pcap')[0]
    frame=bytearray(raw.data)
    frame[14+20+20] = 253
    raw.data=bytes(frame)
    p=decode_packet(raw)
    assert p.tcp['options'][0]['kind']==253
    assert p.tcp['options'][0]['name']=='RFC 3692 Experiment 1'
    assert p.tcp['options'][0]['raw_hex']=='05 B4'


def test_non_initial_ipv4_fragment_is_not_misparsed_as_tcp_header():
    raw=read_capture_file(ROOT/'samples'/'tcp_ops_lab.pcap')[3]
    frame=bytearray(raw.data)
    frame[14+6:14+8]=struct.pack('!H',1)  # fragment offset 1 (8 bytes)
    raw.data=bytes(frame)
    p=decode_packet(raw)
    assert p.tcp is None
    assert p.protocol_stack[-1]=='TCP Fragment Payload'
    assert 'NON_INITIAL_FRAGMENT_NOT_DECODED' in [d.code for d in p.diagnostics]



def _ipv4_fragment_packet(index, offset_units, more, payload, *, identification=0x4242,
                          interface_id=None, declared_payload_length=None,
                          source="192.0.2.10", destination="192.0.2.20", protocol=17):
    from netparse.models import CapturePacket
    from netparse.protocols.common import checksum16
    import ipaddress
    src=ipaddress.IPv4Address(source).packed
    dst=ipaddress.IPv4Address(destination).packed
    declared=len(payload) if declared_payload_length is None else declared_payload_length
    header=struct.pack("!BBHHHBBH4s4s",0x45,0,20+declared,identification,
                       (0x2000 if more else 0)|offset_units,64,protocol,0,src,dst)
    header=header[:10]+struct.pack("!H",checksum16(header))+header[12:]
    frame=bytes.fromhex("66778899aabb0011223344550800")+header+payload
    return CapturePacket(index,float(index),len(frame),len(frame)+max(0,declared-len(payload)),1,frame,interface_id=interface_id)


def _ipv6_fragment_packet(index, offset_units, more, payload, *, identification=0x12345678,
                          declared_payload_length=None, padding=b""):
    from netparse.models import CapturePacket
    import ipaddress
    src=ipaddress.IPv6Address("2001:db8::10").packed
    dst=ipaddress.IPv6Address("2001:db8::20").packed
    fh=bytes([17,0])+struct.pack("!H",(offset_units<<3)|int(bool(more)))+struct.pack("!I",identification)
    declared=len(fh)+len(payload) if declared_payload_length is None else declared_payload_length
    ipv6=struct.pack("!IHBB16s16s",6<<28,declared,44,64,src,dst)
    frame=bytes.fromhex("66778899aabb00112233445586dd")+ipv6+fh+payload+padding
    return CapturePacket(index,float(index),len(frame),len(frame),1,frame)


def test_ipv4_first_fragment_does_not_parse_partial_sip():
    from netparse.models import PacketSessionFact
    sip=b"INVITE sip:dispatch@example.invalid SIP/2.0\\r\\n"
    udp=struct.pack("!HHHH",5060,5060,8+len(sip),0)+sip
    packet=decode_packet(_ipv4_fragment_packet(1,0,True,udp[:16]))
    assert packet.ip["fragment"]["identification"]==0x4242
    assert packet.ip["fragment"]["offset_bytes"]==0
    assert packet.transport["ip_fragmented"] is True
    assert "identification" not in packet.ip
    assert "fragmented" not in packet.ip
    assert packet.application is None
    assert "SIP" not in packet.protocol_stack

    # On-demand mode transfers the IP dictionary by reference; fragment facts
    # must remain available after ParsedPacket becomes a compact PacketSessionFact.
    fact=PacketSessionFact.from_parsed(packet)
    report=analyze_ip_fragments([fact])
    assert report["summary"]["fragmented_packets"]==1
    assert report["groups"][0]["identification"]==0x4242


def test_ipv6_first_fragment_does_not_parse_partial_sip_and_atomic_is_not_fragmented():
    sip=b"OPTIONS sip:dispatch@example.invalid SIP/2.0\r\nVia: SIP/2.0/UDP host;branch=z9hG4bK-a\r\nFrom: <sip:a@example.invalid>;tag=a\r\nTo: <sip:b@example.invalid>\r\nCall-ID: atom-1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
    udp=struct.pack("!HHHH",5060,5060,8+len(sip),0)+sip
    first=decode_packet(_ipv6_fragment_packet(1,0,True,udp[:16]))
    assert first.ip["fragment"]["identification"]==0x12345678
    assert first.ip["fragment"]["protocol"]==17
    assert first.application is None
    atomic=decode_packet(_ipv6_fragment_packet(2,0,False,udp))
    assert atomic.ip["fragment"]["atomic"] is True
    assert atomic.ip["fragment"]["fragmented"] is False
    assert "fragmented" not in atomic.ip
    assert atomic.ip["complete"] is True
    assert atomic.application["protocol"]=="SIP"


def test_ip_fragment_analysis_detects_complete_duplicate_overlap_and_gap_candidates():
    a=bytes(range(16)); b=bytes(range(16,32))
    complete=[decode_packet(_ipv4_fragment_packet(1,0,True,a,identification=10)),
              decode_packet(_ipv4_fragment_packet(2,2,False,b,identification=10))]
    result=analyze_ip_fragments(complete,capture_point="edge")
    assert result["groups"][0]["complete_candidate"] is True
    assert result["groups"][0]["fragment_roles"]==["FIRST","LAST"]
    repeated=[decode_packet(_ipv4_fragment_packet(1,0,True,a,identification=11)),
              decode_packet(_ipv4_fragment_packet(2,0,True,a,identification=11)),
              decode_packet(_ipv4_fragment_packet(3,2,False,b,identification=11))]
    duplicate=analyze_ip_fragments(repeated)["groups"][0]
    assert duplicate["duplicate_candidate_frames"]==[2]
    assert duplicate["complete_candidate"] is True
    overlap=[decode_packet(_ipv4_fragment_packet(1,0,True,a,identification=12)),
             decode_packet(_ipv4_fragment_packet(2,1,False,b,identification=12))]
    assert analyze_ip_fragments(overlap)["groups"][0]["overlap_candidates"]
    gap=[decode_packet(_ipv4_fragment_packet(1,0,True,a,identification=13)),
         decode_packet(_ipv4_fragment_packet(2,3,False,b[:8],identification=13))]
    assert analyze_ip_fragments(gap)["groups"][0]["gap_ranges"]==[[16,24]]


def test_ip_fragment_analysis_separates_interfaces_and_marks_capture_truncation():
    a=decode_packet(_ipv4_fragment_packet(1,0,True,b"A"*16,identification=21,interface_id=0))
    b=decode_packet(_ipv4_fragment_packet(2,2,False,b"B"*16,identification=21,interface_id=1))
    assert analyze_ip_fragments([a,b])["summary"]["fragment_groups"]==2
    truncated=decode_packet(_ipv4_fragment_packet(3,0,True,b"C"*8,identification=22,declared_payload_length=24))
    report=analyze_ip_fragments([truncated])
    assert report["summary"]["truncated_fragments"]==1
    assert "IP_FRAGMENT_TRUNCATED" in [x.code for x in truncated.diagnostics]


def test_fragmented_tcp_first_packet_is_not_admitted_to_tcp_sessions():
    from netparse.models import CapturePacket
    from netparse.protocols.common import checksum16
    import ipaddress
    src=ipaddress.IPv4Address("192.0.2.10").packed
    dst=ipaddress.IPv4Address("192.0.2.20").packed
    tcp=struct.pack("!HHIIBBHHH",5060,5060,100,0,0x50,0x18,4096,0,0)+b"fragment-data"
    iph=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(tcp),33,0x2000,64,6,0,src,dst)
    iph=iph[:10]+struct.pack("!H",checksum16(iph))+iph[12:]
    frame=bytes.fromhex("66778899aabb0011223344550800")+iph+tcp
    packet=decode_packet(CapturePacket(1,1.0,len(frame),len(frame),1,frame))
    assert packet.tcp is not None and packet.ip["fragment"]["fragmented"] is True
    assert "fragmented" not in packet.ip
    assert analyze_sessions([packet])==[]

def test_tcp_port_hint_is_explicitly_heuristic_not_decoder():
    p=packets()[0]
    assert p.protocol_stack[-1]=='TLS (port heuristic; payload not decoded)'


def test_window_scale_not_applied_unless_both_endpoints_negotiate():
    raw=read_capture_file(ROOT/'samples'/'tcp_ops_lab.pcap')
    # Replace server's Window Scale Kind (3) with an unknown Kind in its SYN/ACK.
    frame=bytearray(raw[1].data)
    options_start=14+20+20
    frame[options_start+4]=253
    raw[1].data=bytes(frame)
    ps=[decode_packet(x) for x in raw]
    sess=analyze_sessions(ps)[0]
    assert sess['window_scaling_negotiated'] is False
    assert ps[2].tcp['window_effective'] is None


def test_user_timeout_option_decodes_granularity_in_seconds():
    from netparse.protocols.tcp import parse_options
    from netparse.models import FieldNode, Diagnostic
    fields=[]; diagnostics=[]
    # Kind 28, Length 4; G is the top bit (1=minutes), followed by a 15-bit value of 5.
    opts=bytes([28,4])+struct.pack('!H',(1<<15)|5)
    result=parse_options(opts,0,fields,diagnostics)
    assert result[0]['value']['timeout_seconds']==300
    assert not diagnostics


def _ipv6_tcp_capture_packet(with_destination_options=False):
    import ipaddress
    from netparse.models import CapturePacket
    from netparse.protocols.common import checksum16
    src=ipaddress.IPv6Address('2001:db8::10').packed
    dst=ipaddress.IPv6Address('2001:db8::20').packed
    tcp0=struct.pack('!HHIIBBHHH',12345,443,0x10203040,0,0x50,0x02,32768,0,0)
    pseudo=src+dst+struct.pack('!I',len(tcp0))+b'\x00\x00\x00\x06'
    tcpc=bytearray(tcp0)
    struct.pack_into('!H',tcpc,16,checksum16(pseudo+tcp0))
    if with_destination_options:
        ext=bytes([6,0])+b'\x01\x00\x00\x00\x00\x00'  # 8-byte Destination Options header
        ipv6_payload=ext+bytes(tcpc)
        next_header=60
    else:
        ipv6_payload=bytes(tcpc)
        next_header=6
    first=(6<<28)|(0x2a<<20)|0x12345
    ipv6=struct.pack('!IHBB16s16s',first,len(ipv6_payload),next_header,64,src,dst)+ipv6_payload
    eth=bytes.fromhex('00112233445566778899aabb86dd')
    frame=eth+ipv6
    return CapturePacket(1,1.0,len(frame),len(frame),1,frame)


def test_ipv6_tcp_and_checksum_are_decoded():
    p=decode_packet(_ipv6_tcp_capture_packet())
    assert p.protocol_stack==['Ethernet II','IPv6','TCP','TLS (port heuristic; payload not decoded)']
    assert p.tcp['src_port']==12345
    assert p.tcp['checksum_status']=='valid'
    fields={x.name:x for x in p.fields}
    assert fields['Source Address'].value=='2001:db8::10'
    assert fields['TCP Header Length (derived)'].value==20
    assert fields['Data Offset'].byte_offset==66


def test_ipv6_extension_chain_is_preserved_before_tcp():
    p=decode_packet(_ipv6_tcp_capture_packet(with_destination_options=True))
    assert p.protocol_stack==['Ethernet II','IPv6','Destination Options','TCP','TLS (port heuristic; payload not decoded)']
    assert p.tcp['checksum_status']=='valid'
    assert p.fields[[x.name for x in p.fields].index('Data Offset')].byte_offset==74


def test_ipv6_non_initial_fragment_is_not_misparsed_as_tcp():
    from netparse.models import CapturePacket
    import ipaddress
    src=ipaddress.IPv6Address('2001:db8::10').packed
    dst=ipaddress.IPv6Address('2001:db8::20').packed
    frag=bytes([6,0])+struct.pack('!H',8)+struct.pack('!I',0x12345678)
    payload=frag+b'not-a-tcp-header'
    first=6<<28
    ipv6=struct.pack('!IHBB16s16s',first,len(payload),44,64,src,dst)+payload
    frame=bytes.fromhex('00112233445566778899aabb86dd')+ipv6
    p=decode_packet(CapturePacket(1,1.0,len(frame),len(frame),1,frame))
    assert p.tcp is None
    assert p.protocol_stack[-1]=='TCP Fragment Payload'
    assert 'NON_INITIAL_FRAGMENT_NOT_DECODED' in [d.code for d in p.diagnostics]


def test_rst_with_zero_window_field_is_not_misreported_as_zero_window():
    p=packets()[7]
    assert "TCP_RST" in [d.code for d in p.diagnostics]
    assert "TCP_ZERO_WINDOW" not in [d.code for d in p.diagnostics]


def test_classic_pcap_big_endian_nanosecond_timestamp_and_linktype_extra_bits():
    # Classic PCAP v2.4, big-endian nanosecond magic; LinkType is the low 16 bits.
    frame=bytes.fromhex('00112233445566778899aabb0800')
    global_header=bytes.fromhex('a1b23c4d')+struct.pack('>HHiiII',2,4,0,0,65535,0x00010001)
    packet_header=struct.pack('>IIII',10,123456789,len(frame),len(frame))
    packets_read=read_capture(global_header+packet_header+frame)
    assert len(packets_read)==1
    assert packets_read[0].link_type==1
    assert abs(packets_read[0].timestamp-10.123456789)<1e-9


def test_all_eight_tcp_flags_are_exposed_individually_with_bit_offsets():
    raw=read_capture_file(ROOT/'samples'/'tcp_ops_lab.pcap')[0]
    frame=bytearray(raw.data)
    tcp_start=14+20
    frame[tcp_start+13]=0xff
    raw.data=bytes(frame)
    p=decode_packet(raw)
    assert set(p.tcp['flags'])=={'CWR','ECE','URG','ACK','PSH','RST','SYN','FIN'}
    fields={x.name:x for x in p.fields}
    expected=['CWR','ECE','URG','ACK','PSH','RST','SYN','FIN']
    for bit,name in enumerate(expected):
        f=fields[f'Flag {name}']
        assert f.bit_length==1
        assert f.bit_offset==(tcp_start+13)*8+bit
        assert f.value is True


def test_extended_tcp_options_sack_uto_ao_mptcp_fast_open_and_unknown_are_preserved():
    from netparse.protocols.tcp import parse_options
    # SACK, UTO (5 minutes), TCP-AO, MPTCP MP_JOIN, Fast Open cookie, then an unknown Kind.
    opts=(bytes([5,10])+struct.pack('!II',123,456)
          +bytes([28,4])+struct.pack('!H',(1<<15)|5)
          +bytes([29,8,1,2,10,20,30,40])
          +bytes([30,4,0x10,0x20])
          +bytes([34,6,1,2,3,4])
          +bytes([99,4,0xaa,0xbb]))
    fields=[]; diagnostics=[]
    result=parse_options(opts,100,fields,diagnostics,syn=True)
    assert [o['kind'] for o in result]==[5,28,29,30,34,99]
    assert result[0]['value']==[{'left':123,'right':456}]
    assert result[1]['value']['timeout_seconds']==300
    assert result[2]['value']=={'key_id':1,'rnext_key_id':2,'mac_hex':'0A 14 1E 28'}
    assert result[3]['value']['subtype_name']=='MP_JOIN'
    assert result[4]['value']['cookie_hex']=='01 02 03 04'
    assert result[5]['raw_hex']=='AA BB'
    assert any(f.name=='SACK Block 1 Left Edge' and f.byte_offset==102 for f in fields)
    assert not diagnostics


def test_tcp_header_capture_truncated_is_reported_as_truncated_layer():
    raw=read_capture_file(ROOT/'samples'/'tcp_ops_lab.pcap')[0]
    frame=raw.data[:14+20+12]
    from netparse.models import CapturePacket
    p=decode_packet(CapturePacket(1,raw.timestamp,len(frame),len(raw.data),raw.link_type,frame))
    assert p.tcp is None
    assert p.protocol_stack[-1]=='TCP (truncated)'
    assert 'TCP_HEADER_TRUNCATED' in [d.code for d in p.diagnostics]
    assert 'IPV4_PACKET_TRUNCATED' in [d.code for d in p.diagnostics]


def test_tcp_checksum_mismatch_is_reported_without_crashing():
    raw=read_capture_file(ROOT/'samples'/'tcp_ops_lab.pcap')[3]
    frame=bytearray(raw.data)
    frame[14+20+40] ^= 0x01
    raw.data=bytes(frame)
    p=decode_packet(raw)
    assert p.tcp['checksum_status']=='invalid_or_offload_suspected'
    assert 'TCP_CHECKSUM_MISMATCH' in [d.code for d in p.diagnostics]


def test_tcp_declared_header_longer_than_segment_is_not_decoded_as_payload():
    raw=read_capture_file(ROOT/'samples'/'tcp_ops_lab.pcap')[0]
    frame=bytearray(raw.data)
    frame[14+20+12]=(11<<4) | (frame[14+20+12]&0x0f)
    raw.data=bytes(frame)
    p=decode_packet(raw)
    assert 'TCP_HEADER_LENGTH_EXCEEDS_SEGMENT' in [d.code for d in p.diagnostics]
    assert p.tcp['payload_length']==0


def test_tcp_md5_option_is_explicitly_exposed_without_claiming_verification():
    from netparse.protocols.tcp import parse_options
    fields=[]; diagnostics=[]
    signature=bytes(range(16))
    opts=bytes([19,18])+signature
    result=parse_options(opts,0,fields,diagnostics)
    assert result[0]['value']['signature_hex']=='00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F'
    md5=next(f for f in fields if f.name=='TCP MD5 Signature')
    assert md5.bit_length==128 and md5.status=='raw'
    assert not diagnostics


def test_tcp_option_registry_status_and_unknown_option_preservation():
    from netparse.protocols.tcp import parse_options
    from netparse.models import FieldNode, Diagnostic
    fields = []; diagnostics = []
    # Kind 2 MSS, Kind 253 experimental, Kind 70 reserved with known unauthorized use, Kind 25 unassigned.
    opts = bytes([2,4,0x05,0xB4,253,4,0xAA,0x55,70,4,0x12,0x34,25,4,0xAB,0xCD,28,4,0x00,0x05])
    parsed = parse_options(opts, 100, fields, diagnostics, syn=True)
    assert [x['iana_status'] for x in parsed] == [
        'Assigned', 'Experimental (RFC 3692; explicit experiments only; not for defaults)',
        'Reserved (known unauthorized use)', 'Unassigned', 'Assigned (also known incompatible deployment)'
    ]
    status_fields = [x for x in fields if x.name == 'IANA Option Status']
    assert [x.value for x in status_fields] == [x['iana_status'] for x in parsed]
    assert status_fields[1].to_dict()['value_zh'].startswith('实验用途')
    assert parsed[1]['raw_hex'] == 'AA 55'
    assert parsed[-1]['kind'] == 28


def test_current_wireshark_window_scale_filter_name_is_used():
    from netparse.triage import CATALOG, decorate_finding
    assert CATALOG['TCP_WINDOW_SCALE_CONTEXT']['filter'] == 'tcp.options.wscale.shift'
    finding = decorate_finding({'code':'TCP_SYN_RETRANSMISSION','title':'SYN repeated','detail':'candidate','severity':'warning'})
    assert finding['caveats']['en']
    assert finding['caveats']['zh']


def test_fallback_diagnostic_localization_is_used_in_session_findings():
    from netparse.triage import decorate_finding
    finding = decorate_finding({
        "severity": "warning", "code": "IPV4_FRAGMENT", "title": "IPv4 fragmentation observed",
        "detail": "A fragment was observed.", "recommendation": "Collect all fragments."
    })
    assert finding["title_zh"] == "发现 IPv4 分片"
    assert finding["detail_zh"]
    assert finding["recommendation_zh"]
    assert finding["category"] == "format"


def test_accecn_options_decode_both_orders_and_abbreviated_lengths():
    from netparse.protocols.tcp import parse_options
    counters = bytes.fromhex("01 02 03 04 05 06 07 08 09")
    for kind, expected in (
        (172, {"EE0B": 0x010203, "ECEB": 0x040506, "EE1B": 0x070809}),
        (174, {"EE1B": 0x010203, "ECEB": 0x040506, "EE0B": 0x070809}),
    ):
        fields = []; diagnostics = []
        result = parse_options(bytes([kind, 11]) + counters, 100, fields, diagnostics)
        assert result[0]["value"]["counters"] == expected
        counter_fields = [f for f in fields if f.name.startswith("AccECN ") and f.bit_length == 24]
        assert [f.byte_offset for f in counter_fields] == [102, 105, 108]
        assert not diagnostics
    for length, count in ((2, 0), (5, 1), (8, 2), (11, 3)):
        fields = []; diagnostics = []
        payload = bytes(range(1, length - 1))
        parsed = parse_options(bytes([172, length]) + payload, 0, fields, diagnostics)
        assert len(parsed[0]["value"]["counters"]) == count
        assert not diagnostics


def test_accecn_noncanonical_padding_and_initial_syn_warning():
    from netparse.protocols.tcp import parse_options
    fields = []; diagnostics = []
    parsed = parse_options(bytes([172, 6, 1, 2, 3, 0xAA]), 0, fields, diagnostics, syn=True)
    assert parsed[0]["value"]["counters"] == {"EE0B": 0x010203}
    assert parsed[0]["value"]["trailing_padding_hex"] == "AA"
    assert any(x.name == "AccECN Trailing Padding" and x.raw_hex == "AA" for x in fields)
    assert {d.code for d in diagnostics} == {"TCP_ACCECN_NONCANONICAL_LENGTH", "TCP_ACCECN_ON_SYN"}


def test_accecn_is_allowed_on_syn_ack():
    from netparse.protocols.tcp import parse_options
    fields = []; diagnostics = []
    parse_options(bytes([174, 2]), 0, fields, diagnostics, syn=True, syn_ack=True)
    assert not diagnostics


def test_fast_open_accepts_empty_request_and_even_cookie_lengths():
    from netparse.protocols.tcp import parse_options
    for length in (2, 6, 8, 18):
        fields = []; diagnostics = []
        parsed = parse_options(bytes([34, length]) + bytes(length - 2), 0, fields, diagnostics, syn=True)
        assert parsed[0]["value"]["length_valid"] is True
        assert not diagnostics


@pytest.mark.parametrize("length", [3, 4, 5, 7, 19])
def test_fast_open_rejects_invalid_lengths(length):
    from netparse.protocols.tcp import parse_options
    fields = []; diagnostics = []
    parsed = parse_options(bytes([34, length]) + bytes(max(0, length - 2)), 0, fields, diagnostics, syn=True)
    assert parsed[0]["value"]["length_valid"] is False
    assert "TCP_FAST_OPEN_LENGTH_INVALID" in {d.code for d in diagnostics}
    assert any(f.name == "Fast Open Cookie" and f.status == "invalid" for f in fields)


def test_fast_open_outside_syn_is_reported_and_preserved():
    from netparse.protocols.tcp import parse_options
    fields = []; diagnostics = []
    parsed = parse_options(bytes([34, 6, 1, 2, 3, 4]), 0, fields, diagnostics, syn=False)
    assert parsed[0]["value"]["cookie_hex"] == "01 02 03 04"
    assert parsed[0]["value"]["usable"] is False
    assert any(f.name == "Fast Open Cookie" and f.status == "raw" for f in fields)
    assert "TCP_FAST_OPEN_OUTSIDE_SYN" in {d.code for d in diagnostics}


def test_malformed_option_length_and_overrun_preserve_captured_bytes():
    from netparse.protocols.tcp import parse_options
    fields = []; diagnostics = []
    parse_options(bytes([2, 1]), 10, fields, diagnostics)
    assert any(f.name == "Option Kind" and f.value == 2 and f.status == "invalid" for f in fields)
    fields = []; diagnostics = []
    parse_options(bytes([2, 8, 0x05, 0xB4]), 10, fields, diagnostics)
    assert any(f.name == "Option Value (truncated)" and f.raw_hex == "05 B4" for f in fields)


def test_eol_retains_all_option_area_padding_bytes():
    from netparse.protocols.tcp import parse_options
    fields = []; diagnostics = []
    parsed = parse_options(bytes([0, 0, 1, 0xAA]), 40, fields, diagnostics)
    assert parsed[0]["kind"] == 0
    assert parsed[0]["padding_hex"] == "00 01 AA"
    padding = next(f for f in fields if f.name == "Option Padding After EOL")
    assert padding.byte_offset == 41
    assert padding.raw_hex == "00 01 AA"
    assert padding.bit_length == 24
    assert padding.status == "padding"
    assert "TCP_OPTION_PADDING_NONZERO" in {d.code for d in diagnostics}



def test_iana_tcp_option_registry_classification_covers_all_256_kinds():
    from netparse.protocols.tcp_option_registry import tcp_option_registry_entry

    known_unauthorized = {31, 32, 33, 70, 76, 77, 78}
    reserved = set(range(31, 34)) | set(range(35, 69)) | {70} | set(range(71, 76))
    reserved |= set(range(76, 79)) | set(range(79, 172)) | {173} | set(range(175, 253))
    unassigned = {25, 255}
    experimental = {253, 254}
    incompatible = {28}

    assert len({*range(256)}) == 256
    for kind in range(256):
        entry = tcp_option_registry_entry(kind)
        if kind in experimental:
            expected = "Experimental (RFC 3692; explicit experiments only; not for defaults)"
        elif kind in incompatible:
            expected = "Assigned (also known incompatible deployment)"
        elif kind in known_unauthorized:
            expected = "Reserved (known unauthorized use)"
        elif kind in reserved:
            expected = "Reserved"
        elif kind in unassigned:
            expected = "Unassigned"
        else:
            expected = "Assigned"
        assert entry["kind"] == kind
        assert entry["iana_status"] == expected, (kind, entry)
        if kind in {253, 254}:
            assert "MUST NOT be shipped" in entry["iana_note"]
            assert "improper use" in entry["iana_note"]
        elif kind in known_unauthorized:
            assert "without proper assignment" in entry["iana_note"]
        elif kind == 28:
            assert "incompatible" in entry["iana_note"]
        else:
            assert entry["iana_note"] is None

    assert known_unauthorized <= reserved
    assert reserved | unassigned | experimental | incompatible | (set(range(256)) - reserved - unassigned - experimental - incompatible) == set(range(256))
    import pytest
    for invalid in (-1, 256, True, 1.5, "34"):
        with pytest.raises(ValueError):
            tcp_option_registry_entry(invalid)


def test_experimental_and_conflicting_tcp_option_notes_reach_parsed_option_records():
    from netparse.protocols.tcp import parse_options

    for kind, expected_phrase in (
        (253, "MUST NOT be shipped"),
        (254, "improper use"),
        (31, "without proper assignment"),
        (28, "incompatible"),
    ):
        fields = []
        diagnostics = []
        parsed = parse_options(bytes((kind, 2)), 0, fields, diagnostics)
        assert parsed[0]["kind"] == kind
        assert expected_phrase in parsed[0]["iana_note"]


def test_versioned_iana_tcp_option_registry_json_mirror_is_complete():
    import json
    from netparse.protocols.tcp_option_registry import (
        IANA_TCP_OPTION_REGISTRY_LAST_UPDATED,
        IANA_TCP_OPTION_REGISTRY_SNAPSHOT_DATE,
        tcp_option_registry_entry,
    )
    path = ROOT / "docs" / "TCP_OPTION_REGISTRY_2026-11-12.json"
    snapshot = json.loads(path.read_text(encoding="utf-8"))
    assert snapshot["iana_last_updated"] == IANA_TCP_OPTION_REGISTRY_LAST_UPDATED == "2026-11-12"
    assert snapshot["snapshot_date"] == IANA_TCP_OPTION_REGISTRY_SNAPSHOT_DATE == "2026-11-30"
    assert snapshot["kind_space"] == {"first": 0, "last": 255, "count": 256}
    assert snapshot["entries"] == [tcp_option_registry_entry(kind) for kind in range(256)]


def test_exhaustive_tcp_option_kind_by_length_matrix_is_bounded_and_lossless():
    from netparse.protocols.tcp import parse_options
    from netparse.protocols.tcp_option_registry import TCP_OPTION_FIXED_LENGTHS, tcp_option_registry_entry

    # For each length-coded Kind (2..255), exercise every possible one-octet
    # Length value. The maximum TCP option area is 40 bytes; larger declarations
    # are tested as bounded overruns with only 40 captured bytes available.
    for kind in range(2, 256):
        expected_status = tcp_option_registry_entry(kind)["iana_status"]
        for length in range(256):
            captured_total = min(max(length, 2), 40)
            if length < 2:
                option = bytes((kind, length))
            else:
                option = bytes((kind, length)) + bytes((0xA5,)) * (captured_total - 2)
            fields = []
            diagnostics = []
            parsed = parse_options(option, 1000, fields, diagnostics)
            codes = {item.code for item in diagnostics}

            if length < 2:
                assert not parsed, (kind, length, parsed)
                assert "TCP_OPTION_LENGTH_INVALID" in codes, (kind, length, codes)
                continue
            if length > 40:
                assert not parsed, (kind, length, parsed)
                assert "TCP_OPTION_OVERRUN" in codes, (kind, length, codes)
                truncated = next(field for field in fields if field.name == "Option Value (truncated)")
                assert truncated.raw_hex == " ".join(["A5"] * 38)
                continue

            assert len(parsed) == 1, (kind, length, parsed, codes)
            assert parsed[0]["kind"] == kind
            assert parsed[0]["length"] == length
            assert parsed[0]["iana_status"] == expected_status
            assert parsed[0]["raw_hex"] == " ".join(["A5"] * (length - 2))
            assert "TCP_OPTION_OVERRUN" not in codes
            if kind in TCP_OPTION_FIXED_LENGTHS and length != TCP_OPTION_FIXED_LENGTHS[kind]:
                assert "TCP_OPTION_LENGTH_UNEXPECTED" in codes, (kind, length, codes)
            if kind in TCP_OPTION_FIXED_LENGTHS and length == TCP_OPTION_FIXED_LENGTHS[kind]:
                assert "TCP_OPTION_LENGTH_UNEXPECTED" not in codes, (kind, length, codes)


def test_all_option_kinds_handle_representative_truncation_boundaries():
    from netparse.protocols.tcp import parse_options

    for kind in range(2, 256):
        for declared_length in (3, 4, 5, 8, 18, 40):
            captured = bytes((kind, declared_length)) + bytes((0x5A,)) * max(0, declared_length - 3)
            fields = []
            diagnostics = []
            parsed = parse_options(captured, 200, fields, diagnostics)
            assert not parsed, (kind, declared_length, parsed)
            assert "TCP_OPTION_OVERRUN" in {item.code for item in diagnostics}, (kind, declared_length)
            assert any(field.name == "Option Value (truncated)" for field in fields)

        fields = []
        diagnostics = []
        parse_options(bytes((kind,)), 200, fields, diagnostics)
        assert "TCP_OPTION_HEADER_TRUNCATED" in {item.code for item in diagnostics}, kind


def test_eol_zero_padding_and_nop_are_one_octet_options():
    from netparse.protocols.tcp import parse_options

    fields = []
    diagnostics = []
    parsed = parse_options(bytes((0, 0, 0, 0)), 10, fields, diagnostics)
    assert parsed[0]["kind"] == 0
    assert parsed[0]["padding_hex"] == "00 00 00"
    assert "TCP_OPTION_PADDING_NONZERO" not in {item.code for item in diagnostics}

    fields = []
    diagnostics = []
    parsed = parse_options(bytes((1, 1, 0)), 10, fields, diagnostics)
    assert [item["kind"] for item in parsed] == [1, 1, 0]
    assert not diagnostics

def test_tcp_field_schema_v1_is_registered_for_every_exposed_tcp_field():
    import json
    from netparse.field_schema import TCP_FIELD_SCHEMA, TCP_FIELD_SCHEMA_VERSION
    schema_path = ROOT / "docs" / "TCP_FIELD_SCHEMA_V1.json"
    persisted = json.loads(schema_path.read_text(encoding="utf-8"))
    assert persisted["schema_version"] == TCP_FIELD_SCHEMA_VERSION == "1.0.0"
    assert persisted["fields"] == TCP_FIELD_SCHEMA
    for packet in packets():
        for field in packet.fields:
            if field.layer in {"TCP", "TCP Flags", "TCP Option", "TCP Verification", "TCP Session Context"}:
                assert field.id in TCP_FIELD_SCHEMA, (field.layer, field.name, field.id)
                assert field.schema_version == TCP_FIELD_SCHEMA_VERSION


def test_tcp_field_schema_v1_uses_stable_ids_not_display_slugs():
    from netparse.field_schema import TCP_FIELD_SCHEMA
    by_name = {f.name: f for f in packets()[0].fields}
    assert by_name["Source Port"].id == "tcp.source_port"
    assert by_name["Destination Port"].id == "tcp.destination_port"
    assert by_name["Sequence Number"].id == "tcp.sequence_number"
    assert by_name["Data Offset"].id == "tcp.data_offset"
    assert by_name["AE (Accurate ECN)"].id == "tcp.ae"
    assert by_name["Flag SYN"].id == "tcp.flags.syn"
    assert by_name["Window"].id == "tcp.window"
    assert by_name["Checksum"].id == "tcp.checksum"
    assert set(TCP_FIELD_SCHEMA) == {x for x in TCP_FIELD_SCHEMA if x.startswith("tcp.")}


def test_repeated_sack_and_accecn_subfields_use_shared_typed_ids():
    from netparse.protocols.tcp import parse_options
    options = (bytes([5, 18]) + struct.pack("!IIII", 100, 200, 300, 400)
               + bytes([172, 11]) + bytes.fromhex("01 02 03 04 05 06 07 08 09"))
    fields = []; diagnostics = []
    parse_options(options, 100, fields, diagnostics)
    ids = [field.id for field in fields]
    assert ids.count("tcp.option.sack.block.left_edge") == 2
    assert ids.count("tcp.option.sack.block.right_edge") == 2
    assert ids.count("tcp.option.accecn.ee0b") == 1
    assert ids.count("tcp.option.accecn.eceb") == 1
    assert ids.count("tcp.option.accecn.ee1b") == 1
    assert all(field.schema_version == "1.0.0" for field in fields if field.id.startswith("tcp."))
    assert not diagnostics


def test_all_semantically_decoded_tcp_option_subfields_are_schema_registered():
    from netparse.field_schema import TCP_FIELD_SCHEMA, TCP_FIELD_SCHEMA_VERSION
    from netparse.protocols.tcp import parse_options
    options = (
        bytes([2, 4, 0x05, 0xB4]) + bytes([3, 3, 7]) + bytes([4, 2])
        + bytes([5, 10]) + struct.pack("!II", 100, 200)
        + bytes([8, 10]) + struct.pack("!II", 1234, 5678)
        + bytes([19, 18]) + bytes(range(16))
        + bytes([28, 4]) + struct.pack("!H", 5)
        + bytes([29, 8, 1, 2, 10, 20, 30, 40])
        + bytes([30, 4, 0x10, 0x20]) + bytes([34, 6, 1, 2, 3, 4])
        + bytes([172, 11]) + bytes.fromhex("01 02 03 04 05 06 07 08 09")
        + bytes([99, 4, 0xAA, 0xBB]) + bytes([0, 0, 1])
    )
    fields = []; diagnostics = []
    parse_options(options, 100, fields, diagnostics, syn=True)
    tcp_ids = [field.id for field in fields if field.layer == "TCP Option"]
    assert set(tcp_ids) <= set(TCP_FIELD_SCHEMA)
    assert all(field.schema_version == TCP_FIELD_SCHEMA_VERSION for field in fields if field.layer == "TCP Option")
    expected = {
        "tcp.option.kind", "tcp.option.length", "tcp.option.iana_status",
        "tcp.option.mss.value", "tcp.option.window_scale.shift", "tcp.option.sack.permitted",
        "tcp.option.sack.block.left_edge", "tcp.option.sack.block.right_edge",
        "tcp.option.timestamp.value", "tcp.option.timestamp.echo_reply",
        "tcp.option.md5.signature", "tcp.option.uto.granularity", "tcp.option.uto.timeout_value",
        "tcp.option.ao.key_id", "tcp.option.ao.rnext_key_id", "tcp.option.ao.mac",
        "tcp.option.mptcp.subtype", "tcp.option.mptcp.flags", "tcp.option.mptcp.data",
        "tcp.option.fast_open.cookie", "tcp.option.accecn.ee0b", "tcp.option.accecn.eceb",
        "tcp.option.accecn.ee1b", "tcp.option.value.raw", "tcp.option.padding.after_eol",
    }
    assert expected <= set(tcp_ids)
    # Two diagnostics are expected from this synthetic block:
    #  * RFC 9768 §3.2.3.2.1 - a client MUST NOT include an AccECN option on an
    #    initial SYN; the block carries AccECN (Kind 172) and is parsed with syn=True.
    #  * the block ends with EOL followed by a non-zero byte, which is reported as
    #    non-zero padding behind the end-of-option-list marker.
    assert [(d.severity, d.code) for d in diagnostics] == [
        ("warning", "TCP_ACCECN_ON_SYN"),
        ("info", "TCP_OPTION_PADDING_NONZERO"),
    ]


def test_ip_fragment_analysis_reports_per_group_budget_omissions():
    import netparse.ip_fragments as fragment_module
    previous=fragment_module.MAX_FRAGMENTS_PER_GROUP
    fragment_module.MAX_FRAGMENTS_PER_GROUP=2
    try:
        packets=[
            decode_packet(_ipv4_fragment_packet(1,0,True,b"A"*8,identification=90)),
            decode_packet(_ipv4_fragment_packet(2,1,True,b"B"*8,identification=90)),
            decode_packet(_ipv4_fragment_packet(3,2,False,b"C"*8,identification=90,declared_payload_length=16)),
        ]
        report=fragment_module.analyze_ip_fragments(packets)
    finally:
        fragment_module.MAX_FRAGMENTS_PER_GROUP=previous

    group=report["groups"][0]
    assert group["observed_fragment_count"]==3
    assert group["fragment_count"]==2
    assert group["omitted_fragment_count"]==1
    assert group["omitted_frame_indices_sample"]==[3]
    assert group["budget_limited"] is True
    assert report["summary"]["fragmented_packets"]==3
    assert report["summary"]["analyzed_fragment_packets"]==2
    assert report["summary"]["omitted_fragment_packets"]==1
    assert report["summary"]["truncated_fragments"]==1
    assert packets[2].ip["fragment"]["assessment"]["analysis_status"]=="omitted_resource_limit"


def test_ip_fragment_analysis_reports_groups_skipped_by_global_group_limit():
    import netparse.ip_fragments as fragment_module
    previous=fragment_module.MAX_FRAGMENT_GROUPS
    fragment_module.MAX_FRAGMENT_GROUPS=1
    try:
        packets=[
            decode_packet(_ipv4_fragment_packet(4,0,True,b"A"*8,identification=91)),
            decode_packet(_ipv4_fragment_packet(5,0,True,b"B"*8,identification=92)),
        ]
        report=fragment_module.analyze_ip_fragments(packets)
    finally:
        fragment_module.MAX_FRAGMENT_GROUPS=previous

    assert report["summary"]["fragmented_packets"]==2
    assert report["summary"]["analyzed_fragment_packets"]==1
    assert report["summary"]["omitted_fragment_packets"]==1
    assert report["summary"]["fragment_groups"]==1
    assert report["summary"]["observed_candidate_fragment_groups"]==2
    assert report["summary"]["omitted_fragment_groups"]==1
    assert report["resource_limit_events"][0]["omitted_group_count"]==1
    assert packets[1].ip["fragment"]["assessment"]["analysis_status"]=="not_analyzed_resource_limit"


def test_ipv6_fragment_nonzero_reserved_fields_are_reported():
    raw=_ipv6_fragment_packet(1,0,False,b"12345678")
    frame=bytearray(raw.data)
    fragment_header_offset=14+40
    frame[fragment_header_offset+1]=1
    frame[fragment_header_offset+2:fragment_header_offset+4]=struct.pack("!H",0x0002)
    raw.data=bytes(frame)
    packet=decode_packet(raw)
    diagnostics=[item for item in packet.diagnostics
                 if item.code=="IPV6_FRAGMENT_RESERVED_BITS_NONZERO"]
    assert len(diagnostics)==1
    assert diagnostics[0].severity=="warning"
    fields={item.name:item for item in packet.fields}
    assert fields["Fragment Reserved Octet"].value==1
    assert fields["Fragment Reserved Bits"].value==1


def test_ipv6_fragment_header_truncation_and_declared_payload_bounds():
    from netparse.models import CapturePacket

    full=_ipv6_fragment_packet(1,0,True,b"abcdefgh")
    truncated_frame=full.data[:14+40+5]
    truncated=decode_packet(CapturePacket(
        1,1.0,len(truncated_frame),len(full.data),full.link_type,truncated_frame
    ))
    codes={item.code for item in truncated.diagnostics}
    assert "IPV6_FRAGMENT_HEADER_TRUNCATED" in codes
    assert truncated.application is None
    assert "UDP" not in truncated.protocol_stack

    undersized=decode_packet(_ipv6_fragment_packet(
        2,0,True,b"abcdefgh",declared_payload_length=7
    ))
    codes={item.code for item in undersized.diagnostics}
    assert "IPV6_FRAGMENT_HEADER_EXCEEDS_PAYLOAD" in codes
    assert undersized.application is None
    assert "UDP" not in undersized.protocol_stack


def test_ip_fragment_groups_are_independent_of_arrival_order():
    last=decode_packet(_ipv4_fragment_packet(1,2,False,b"B"*16,identification=81))
    first=decode_packet(_ipv4_fragment_packet(2,0,True,b"A"*16,identification=81))
    report=analyze_ip_fragments([last,first])
    group=report["groups"][0]
    assert group["packet_indices"]==[1,2]
    assert group["fragment_roles"]==["LAST","FIRST"]
    assert group["complete_candidate"] is True


def test_ip_fragment_missing_first_and_missing_last_are_distinguished():
    middle=decode_packet(_ipv4_fragment_packet(1,2,True,b"M"*8,identification=82))
    last=decode_packet(_ipv4_fragment_packet(2,3,False,b"L"*8,identification=82))
    no_first=analyze_ip_fragments([middle,last])["groups"][0]
    assert no_first["complete_candidate"] is False
    assert "first_fragment_not_observed" in no_first["incomplete_reasons"]

    first=decode_packet(_ipv4_fragment_packet(3,0,True,b"F"*16,identification=83))
    middle_only=decode_packet(_ipv4_fragment_packet(4,2,True,b"M"*8,identification=83))
    no_last=analyze_ip_fragments([first,middle_only])["groups"][0]
    assert no_last["complete_candidate"] is False
    assert "last_fragment_not_observed" in no_last["incomplete_reasons"]


def test_ip_fragment_grouping_separates_tuple_and_observation_window():
    a=decode_packet(_ipv4_fragment_packet(
        1,0,True,b"A"*16,identification=84,source="192.0.2.10"
    ))
    b=decode_packet(_ipv4_fragment_packet(
        2,0,True,b"B"*16,identification=84,source="192.0.2.11"
    ))
    separated=analyze_ip_fragments([a,b])
    assert separated["summary"]["fragment_groups"]==2

    first1=decode_packet(_ipv4_fragment_packet(3,0,True,b"1"*16,identification=85))
    last1=decode_packet(_ipv4_fragment_packet(4,2,False,b"1"*16,identification=85))
    first2=decode_packet(_ipv4_fragment_packet(5,0,True,b"2"*16,identification=85))
    last2=decode_packet(_ipv4_fragment_packet(6,2,False,b"2"*16,identification=85))
    first1.timestamp=1.0
    last1.timestamp=2.0
    first2.timestamp=63.0
    last2.timestamp=64.0
    split=analyze_ip_fragments([first1,last1,first2,last2])
    assert split["summary"]["fragment_groups"]==2
    assert all(group["complete_candidate"] for group in split["groups"])


def test_non_fragmented_ipv4_packet_keeps_fragment_metadata_out_of_hot_ip_dict():
    packet=packets()[0]
    assert packet.ip is not None
    assert "identification" not in packet.ip
    assert "fragmented" not in packet.ip
    assert packet.ip["fragment_offset"]==0
