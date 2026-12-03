from __future__ import annotations
import os, shutil, subprocess, xml.etree.ElementTree as ET
from pathlib import Path

class TSharkUnavailable(RuntimeError): pass


class TSharkExecutionTimeout(TimeoutError):
    """TShark did not complete an offline operation within its configured timeout."""


def find_executable() -> str | None:
    """Locate tshark, including PATH variants and default Windows locations."""
    found = shutil.which("tshark") or shutil.which("tshark.exe")
    if found:
        return found
    for candidate in (r"C:\Program Files\Wireshark\tshark.exe",
                      r"C:\Program Files (x86)\Wireshark\tshark.exe"):
        if os.path.exists(candidate):
            return candidate
    return None


def available() -> bool:
    return find_executable() is not None

def parse_pdml(path: str | Path, timeout: int = 120) -> dict:
    """Run the locally installed TShark dissectors and return field offsets/raw values.

    PDML is chosen because it exposes field name, display value, byte position and size.
    It is intended for offline differential testing, not as the primary API schema.
    """
    exe=find_executable()
    if not exe: raise TSharkUnavailable("tshark executable was not found on PATH")
    p=Path(path)
    try:
        proc=subprocess.run([exe,"-n","-r",str(p),"-T","pdml"],capture_output=True,text=True,
                            encoding="utf-8",errors="replace",timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        # subprocess.run terminates and waits for its direct child before
        # propagating TimeoutExpired. This adapter does not claim process-group
        # cancellation for arbitrary descendants.
        raise TSharkExecutionTimeout(
            f"TShark PDML decode exceeded {timeout} seconds for {p.name}"
        ) from exc
    if proc.returncode:
        raise RuntimeError(f"TShark failed ({proc.returncode}): {proc.stderr[-2000:]}")
    root=ET.fromstring(proc.stdout)
    packets=[]
    for frame in root.findall("packet"):
        protocols=[]; fields=[]
        for proto in frame.findall("proto"):
            pname=proto.get("name") or "unknown"
            protocols.append(pname)
            # PDML container fields can nest child fields. Flatten recursively so
            # flag sub-bits and option details are not silently omitted.
            for f in proto.iter("field"):
                fields.append({"protocol":pname,"name":f.get("name"),"showname":f.get("showname"),
                    "show":f.get("show"),"value":f.get("value"),"pos":int(f.get("pos")) if f.get("pos") else None,
                    "size":int(f.get("size")) if f.get("size") else None,"unmaskedvalue":f.get("unmaskedvalue")})
        packets.append({"protocols":protocols,"fields":fields})
    try:
        version_proc = subprocess.run([exe,"--version"],capture_output=True,text=True,
                                      encoding="utf-8",errors="replace",timeout=10)
    except subprocess.TimeoutExpired:
        # Version lookup is metadata only. The PDML decode already succeeded,
        # so retain its packet result and make the unavailable version explicit.
        version = f"TShark at {exe} (version query timed out after 10 seconds)"
    else:
        version_lines = (version_proc.stdout or "").splitlines()
        version = version_lines[0].strip() if version_lines else f"TShark at {exe} (version unavailable)"
    return {"engine":"tshark-pdml","tshark_version":version,"packets":packets}
