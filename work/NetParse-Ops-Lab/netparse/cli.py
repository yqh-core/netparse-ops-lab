from __future__ import annotations
import argparse,json
from pathlib import Path
from .service import analyze_capture
from .engines.tshark import available,parse_pdml,TSharkUnavailable,TSharkExecutionTimeout

def main():
    ap=argparse.ArgumentParser(prog="netparse",description="Ops-focused PCAP/PCAPNG protocol parser prototype")
    sub=ap.add_subparsers(dest="command",required=True)
    p=sub.add_parser("analyze",help="Parse a PCAP/PCAPNG capture")
    p.add_argument("capture"); p.add_argument("-o","--output"); p.add_argument("--pretty",action="store_true")
    p.add_argument("--tcp-mode",choices=("full","diagnostics_only"),default="full",
                   help="full stream reassembly (default) or TCP diagnosis without byte-stream reconstruction")
    t=sub.add_parser("tshark",help="Export TShark PDML field/offset reference data")
    t.add_argument("capture"); t.add_argument("-o","--output")
    sub.add_parser("check",help="Show local parser/tool availability")
    args=ap.parse_args()
    if args.command=="check":
        print(json.dumps({"python_reference_decoder":"available","tshark_available":available()},indent=2)); return
    if args.command=="tshark":
        try: result=parse_pdml(args.capture)
        except (TSharkUnavailable, TSharkExecutionTimeout) as e: ap.error(str(e))
    else:
        path=Path(args.capture)
        result=analyze_capture(path.read_bytes(),path.name,tcp_mode=args.tcp_mode)
    output=json.dumps(result,ensure_ascii=False,indent=2 if getattr(args,"pretty",False) else None)
    if args.output: Path(args.output).write_text(output,encoding="utf-8")
    else: print(output)

if __name__=="__main__": main()
