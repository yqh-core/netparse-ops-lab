from __future__ import annotations
import argparse,ipaddress,json,struct
from pathlib import Path
from netparse.protocols.common import checksum16

SM=bytes.fromhex("001122334455"); DM=bytes.fromhex("66778899aabb")
S4=ipaddress.IPv4Address("192.0.2.10").packed; D4=ipaddress.IPv4Address("192.0.2.20").packed
S6=ipaddress.IPv6Address("2001:db8::10").packed; D6=ipaddress.IPv6Address("2001:db8::20").packed

def eth(t,p): return DM+SM+struct.pack("!H",t)+p
def v4(p,ident,off,more):
    h=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(p),ident,(0x2000 if more else 0)|off,64,17,0,S4,D4)
    h=h[:10]+struct.pack("!H",checksum16(h))+h[12:]
    return eth(0x0800,h+p)
def v6(p,ident,off,more):
    fh=bytes([17,0])+struct.pack("!H",(off<<3)|int(more))+struct.pack("!I",ident)
    h=struct.pack("!IHBB16s16s",6<<28,len(fh)+len(p),44,64,S6,D6)
    return eth(0x86dd,h+fh+p)
def pcap(frames):
    out=bytearray(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,262144,1))
    for n,frame in enumerate(frames,1):
        out.extend(struct.pack("<IIII",1,n*100000,len(frame),len(frame))); out.extend(frame)
    return bytes(out)
def build_corpus(directory:Path):
    directory.mkdir(parents=True,exist_ok=True)
    udp=struct.pack("!HHHH",5060,5060,40,0)+bytes(range(32)); first=udp[:16]; last=udp[16:]
    files={
      "ipv4_fragments.pcap":[v4(first,0x1234,0,True),v4(last,0x1234,2,False)],
      "ipv6_fragments_and_atomic.pcap":[v6(first,0x12345678,0,True),v6(last,0x12345678,2,False),v6(udp,0x87654321,0,False)]
    }
    manifest={"schema_version":1,"description":"Synthetic IP fragment facts only; no reassembly.",
              "addressing":"RFC 5737 IPv4 and RFC 3849 IPv6 documentation prefixes.","captures":[]}
    for name,frames in files.items():
        raw=pcap(frames); (directory/name).write_bytes(raw)
        manifest["captures"].append({"file":name,"format":"pcap","link_type":1,"packet_count":len(frames),"bytes":len(raw)})
    (directory/"manifest.json").write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    return manifest
def main():
    parser=argparse.ArgumentParser(description="Generate deterministic IPv4/IPv6 fragment oracle PCAPs.")
    parser.add_argument("--output-dir",required=True,type=Path); args=parser.parse_args()
    print(json.dumps(build_corpus(args.output_dir),indent=2,ensure_ascii=False)); return 0
if __name__=="__main__": raise SystemExit(main())
