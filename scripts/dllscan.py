#!/usr/bin/env python3
"""Scan every assembly RimWorld would load from a workshop mod tree.

For each mod folder, walks any directory named ``Assemblies`` (that is where
RimWorld loads code from) and records SHA-256, size, PE/CLR status, Shannon
entropy and indicator-string hits. String hits are *signals*, not proof: a
single hit is usually an unused BCL reference. Only combinations matter.

Usage:
    python dllscan.py --root "D:/Steam/steamapps/workshop/content/294100" --out dll_scan.json
"""
import argparse
import hashlib
import json
import math
import os
import struct
import sys
from collections import Counter

INDICATORS = {
    "net": ["System.Net.WebClient", "System.Net.Http", "HttpClient", "HttpWebRequest",
            "WebRequest", "DownloadFile", "DownloadData", "DownloadString",
            "UploadFile", "ftp://", "System.Net.Sockets"],
    "proc": ["System.Diagnostics.Process", "ProcessStartInfo", "cmd.exe",
             "powershell", "WScript.Shell", "ShellExecute"],
    "reg": ["Microsoft.Win32.Registry", "RegistryKey", "CurrentVersion\\Run"],
    "decode": ["FromBase64String", "Assembly.Load", "RijndaelManaged", "AesManaged",
               "AesCryptoServiceProvider", "CryptoStream", "DESCryptoServiceProvider"],
    "obf": ["ConfuserEx", "Eazfuscator", "SmartAssembly", "Dotfuscator",
            ".NET Reactor", "Babel Obfuscator", "Agile.NET"],
    "steal": ["SteamLoginSecure", "ssfn", "loginusers.vdf", "config.vdf", "LoginUsers",
              "Browser\\User Data", "Cookies", "leveldb"],
    "persist": ["\\Startup", "AppData\\Roaming", "schtasks", "vssadmin",
                "Add-MpPreference"],
}
# Capability pairs that matter: fetch -> execute is the only real RCE shape.
FETCH = [b"DownloadString", b"DownloadFile", b"DownloadData", b"GetByteArrayAsync",
         b"ReadAsByteArrayAsync", b"DownloadAsync", b"GetBytesAsync", b"WriteAllBytes"]
EXEC = [b"Assembly.Load", b"LoadFrom(", b"LoadFile", b"Process.Start",
        b"ProcessStartInfo", b"LoadLibrary", b"GetModuleHandle",
        b"CompileAssemblyFromSource", b"Reflection.Emit"]


def pe_status(data):
    """Return (machine, has_clr) or None if not a PE file."""
    try:
        if data[:2] != b"MZ":
            return None
        off = struct.unpack("<I", data[0x3C:0x40])[0]
        if data[off:off + 4] != b"PE\0\0":
            return None
        machine = struct.unpack("<H", data[off + 4:off + 6])[0]
        opt = off + 24
        magic = struct.unpack("<H", data[opt:opt + 2])[0]
        dd = opt + (96 if magic == 0x10B else 112)
        _rva, size = struct.unpack("<II", data[dd + 14 * 8:dd + 14 * 8 + 8])
        return (hex(machine), size > 0)
    except Exception:
        return None


def entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(v / n * math.log2(v / n) for v in counts.values())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", default="dll_scan.json")
    args = ap.parse_args()
    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        sys.exit(f"not a directory: {root}")

    rows = []
    for mod in sorted(os.listdir(root)):
        mp = os.path.join(root, mod)
        if not os.path.isdir(mp):
            continue
        for dp, _dn, fn in os.walk(mp):
            if "Assemblies" not in os.path.relpath(dp, mp).split(os.sep):
                continue
            for f in fn:
                if not f.lower().endswith(".dll"):
                    continue
                fp = os.path.join(dp, f)
                try:
                    data = open(fp, "rb").read()
                except OSError:
                    continue
                text = data.decode("latin-1")
                hits = {k: [s for s in v if s in text] for k, v in INDICATORS.items()}
                rows.append({
                    "id": mod,
                    "dll": f,
                    "path": os.path.relpath(fp, root),
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "pe": pe_status(data),
                    "entropy": round(entropy(data), 2),
                    "hits": {k: v for k, v in hits.items() if v},
                    "fetch": [x.decode() for x in FETCH if x in data],
                    "exec": [x.decode() for x in EXEC if x in data],
                })

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, ensure_ascii=False, indent=1)

    native = [r for r in rows if r["pe"] and not r["pe"][1]]
    print(f"assemblies: {len(rows)}  unique sha256: {len({r['sha256'] for r in rows})}")
    print(f"non-.NET PE files inside Assemblies (inspect every one): {len(native)}")
    for r in native:
        print(f"   {r['id']} {r['path']} {r['size']}B {r['pe'][0]}")
    bad = [r for r in rows if r["pe"] is None]
    print(f"not PE: {len(bad)}")
    for k in INDICATORS:
        sel = [r for r in rows if k in r["hits"]]
        print(f"  {k:8} {len(sel):4} dlls / {len({r['id'] for r in sel}):3} mods")
    rce = [r for r in rows if r["fetch"] and r["exec"]]
    print(f"fetch+exec capable: {len(rce)} dlls")
    for r in rce:
        print(f"   {r['id']} {r['dll']} {r['size']}B "
              f"fetch={r['fetch']} exec={r['exec']}")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
