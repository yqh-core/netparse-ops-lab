from __future__ import annotations
import struct, socket
from pathlib import Path


def csum(data):
    if len(data)&1: data+=b'\0'
    s=sum((data[i]<<8)|data[i+1] for i in range(0,len(data),2))
    while s>>16: s=(s&0xffff)+(s>>16)
    return (~s)&0xffff

def tcp(src,dst,seq,ack,flags,window,opts=b'',payload=b'',ae=0,urgent=0):
    off=(20+len(opts))//4
    if (20+len(opts))%4: raise ValueError('TCP options not aligned')
    of=(off<<4)|(ae&1)
    h=struct.pack('!HHIIBBHHH',src,dst,seq,ack,of,flags,window,0,urgent)+opts
    pseudo=socket.inet_aton('10.0.0.10')+socket.inet_aton('203.0.113.20')+b'\0\x06'+struct.pack('!H',len(h)+len(payload))
    check=csum(pseudo+h+payload)
    return struct.pack('!HHIIBBHHH',src,dst,seq,ack,of,flags,window,check,urgent)+opts+payload

def tcp6(src_ip,dst_ip,src,dst,seq,ack,flags,window,opts=b'',payload=b''):
    off=(20+len(opts))//4; of=off<<4
    h=struct.pack('!HHIIBBHHH',src,dst,seq,ack,of,flags,window,0,0)+opts
    s=socket.inet_pton(socket.AF_INET6,src_ip); d=socket.inet_pton(socket.AF_INET6,dst_ip)
    pseudo=s+d+struct.pack('!I',len(h)+len(payload))+b'\0\0\0\x06'
    check=csum(pseudo+h+payload)
    return struct.pack('!HHIIBBHHH',src,dst,seq,ack,of,flags,window,check,0)+opts+payload

def ip4(src,dst,proto,payload,ident):
    s=socket.inet_aton(src); d=socket.inet_aton(dst)
    h=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),ident,0x4000,64,proto,0,s,d)
    check=csum(h)
    h=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),ident,0x4000,64,proto,check,s,d)
    return h+payload

def ip6(src,dst,proto,payload):
    s=socket.inet_pton(socket.AF_INET6,src); d=socket.inet_pton(socket.AF_INET6,dst)
    return struct.pack('!IHBB16s16s',6<<28, len(payload), proto, 64, s, d)+payload

def eth(payload,et=0x0800):
    return bytes.fromhex('001122334455')+bytes.fromhex('66778899aabb')+struct.pack('!H',et)+payload

def options_syn(mss=1460,ws=7,ts=100000):
    return bytes([2,4])+struct.pack('!H',mss)+bytes([3,3,ws,4,2,1,8,10])+struct.pack('!II',ts,0)
def options_ts(ts,echo): return bytes([1,1,8,10])+struct.pack('!II',ts,echo)
def frame_tcp(srcip,dstip,sport,dport,seq,ack,flags,window,opts=b'',payload=b'',ident=1,ae=0):
    # Pseudo-header for the sample flow is based on the actual endpoints.
    s=socket.inet_aton(srcip); d=socket.inet_aton(dstip)
    off=(20+len(opts))//4; of=(off<<4)|(ae&1)
    h=struct.pack('!HHIIBBHHH',sport,dport,seq,ack,of,flags,window,0,0)+opts
    pseudo=s+d+b'\0\x06'+struct.pack('!H',len(h)+len(payload))
    check=csum(pseudo+h+payload)
    h=struct.pack('!HHIIBBHHH',sport,dport,seq,ack,of,flags,window,check,0)+opts
    return eth(ip4(srcip,dstip,6,h+payload,ident))


def main():
    packets=[]; t=1730000000
    A='10.0.0.10'; B='203.0.113.20'; ap=49152; bp=443
    packets.append((t,frame_tcp(A,B,ap,bp,1000,0,0x02,64240,options_syn(),ident=1))); t+=0.001
    packets.append((t,frame_tcp(B,A,bp,ap,5000,1001,0x12,65160,options_syn(1380,8,200000),ident=2))); t+=0.001
    packets.append((t,frame_tcp(A,B,ap,bp,1001,5001,0x10,501,options_ts(100010,200001),ident=3))); t+=0.001
    req=b'GET /health HTTP/1.1\r\nHost: demo.example\r\n\r\n'
    client_data=frame_tcp(A,B,ap,bp,1001,5001,0x18,501,options_ts(100011,200001),req,ident=4)
    packets.append((t,client_data)); t+=0.002
    packets.append((t,client_data)); t+=0.002  # deliberate duplicate for retransmission-candidate testing
    packets.append((t,frame_tcp(B,A,bp,ap,5001,1001+len(req),0x10,0,options_ts(200010,100011),ident=5))); t+=0.001
    packets.append((t,frame_tcp(A,B,ap,bp,1001+len(req),5001,0x10,501,options_ts(100012,200010),ident=6))); t+=0.001
    packets.append((t,frame_tcp(B,A,bp,ap,5001,1001+len(req),0x14,0,options_ts(200011,100012),ident=7))); t+=0.001
    # DNS/UDP flow (identified, payload decode not yet part of current slice)
    dns=struct.pack('!HHHHHH',0x1234,0x0100,1,0,0,0)+b'\x07example\x03com\x00'+struct.pack('!HH',1,1)
    udp=struct.pack('!HHHH',53000,53,8+len(dns),0)+dns
    packets.append((t,eth(ip4(A,'8.8.8.8',17,udp,8)))); t+=0.001
    # ARP request
    arp=struct.pack('!HHBBH',1,0x0800,6,4,1)+bytes.fromhex('66778899aabb')+socket.inet_aton(A)+bytes(6)+socket.inet_aton('10.0.0.1')
    packets.append((t,eth(arp,0x0806)))
    out=bytearray(b'\xd4\xc3\xb2\xa1')
    out+=struct.pack('<HHiiii',2,4,0,0,65535,1)
    for ts,frame in packets:
        sec=int(ts); usec=int(round((ts-sec)*1_000_000))
        out+=struct.pack('<IIII',sec,usec,len(frame),len(frame))+frame
    target=Path(__file__).resolve().parents[1]/'samples'/'tcp_ops_lab.pcap'
    target.write_bytes(out)
    print(f'Wrote {target} ({len(packets)} packets, {len(out)} bytes)')

if __name__=='__main__': main()
