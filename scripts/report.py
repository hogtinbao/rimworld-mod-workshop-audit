#!/usr/bin/env python3
"""Turn dll_scan.json + mods_meta.json into a ranked, noise-filtered report.

Kills the two noise sources that make raw string scans useless:
  * library duplicates — the same binary shipped by N mods (Harmony & friends)
  * legitimate opt-in endpoints — author homepages, Steam, CDNs, .NET metadata

Usage:
    python report.py --scan dll_scan.json --meta mods_meta.json --root <workshop dir> --out report.md
"""
import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

URL_RE = re.compile(rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{6,160}")
NOISE = re.compile(
    r"(steamcommunity|steamstatic|steamusercontent|github|gitlab|patreon|ko-fi|"
    r"discord|youtube|nexusmods|nuget|microsoft|schemas|w3\.org|xmlsoap|"
    r"json-schema|unity3d|rimworldgame|newtonsoft|digicert|symantec|sectigo|"
    r"globalsign|verisign|entrust|ocsp\.|crl[0-9]?\.|localhost|127\.0\.0\.1)", re.I)
WEIGHTS = {"net": 2, "proc": 2, "reg": 3, "decode": 1, "steal": 6, "persist": 4, "obf": 5}
# Third-party runtime/framework binaries every mod may legally bundle. Different
# builds have different hashes, so hash-frequency dedupe alone does not hide them.
KNOWN_LIBS = re.compile(
    r"^(0?Harmony|0*MonoMod\..*|0MultiplayerAPI|HugsLib|Mono\.Cecil|netstandard|"
    r"mscorlib|System\..*|Microsoft\..*|Newtonsoft\..*|JetBrains\..*|NAudio.*|"
    r"MCS|UnityEngine.*|Assembly-CSharp|Ionic\.Zip|SevenZip|SharpZipLib|"
    r"0PrepatcherAPI|KCSG|AlienRace|Prepatcher.*|Cecil.*)\.dll$", re.I)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", default="dll_scan.json")
    ap.add_argument("--meta", default="mods_meta.json")
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", default="report.md")
    ap.add_argument("--lib-threshold", type=int, default=3,
                    help="same sha256 in >= N mods == library, ignore for ranking")
    args = ap.parse_args()

    scan = json.load(open(args.scan, encoding="utf-8"))
    meta_raw = json.load(open(args.meta, encoding="utf-8"))
    meta = {m["id"]: m for m in meta_raw["mods"]}
    root = os.path.abspath(args.root)
    count = Counter(r["sha256"] for r in scan)
    lib = {s for s, c in count.items() if c >= args.lib_threshold}

    def name(mid):
        m = meta.get(mid, {})
        nm_ = m.get("name") or "?"
        au = m.get("author") or ""
        return f"{nm_} ({au})" if au else nm_

    # --- URLs, pulled from the files themselves (not the scan cache) ---
    urls = defaultdict(set)
    for r in scan:
        fp = os.path.join(root, r["path"])
        try:
            data = open(fp, "rb").read()
        except OSError:
            continue
        for m in URL_RE.findall(data):
            urls[r["id"]].add(m.decode("latin-1"))
        for m in re.findall(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{6,160}",
                            data.decode("utf-16-le", errors="ignore")):
            urls[r["id"]].add(m)

    def score(r):
        return sum(WEIGHTS.get(k, 1) for k in r["hits"]) + (3 if r.get("fetch") and r.get("exec") else 0)

    ranked = sorted((r for r in scan
                     if r["sha256"] not in lib and not KNOWN_LIBS.match(r["dll"])),
                    key=score, reverse=True)
    framework = [r for r in scan if KNOWN_LIBS.match(r["dll"])]

    lines = ["# Workshop mod static audit", ""]
    lines.append(f"- mods: {len(meta)}")
    lines.append(f"- assemblies scanned: {len(scan)} "
                 f"({len(set(r['sha256'] for r in scan))} unique binaries, "
                 f"{len(lib)} library hashes ignored)")
    lines.append(f"- known framework binaries excluded from ranking: {len(framework)}")
    lines.append("")
    lines.append("## Ranked non-library assemblies")
    lines.append("")
    lines.append("| score | mod | assembly | size | signals |")
    lines.append("|---|---|---|---|---|")
    for r in ranked[:30]:
        if score(r) < 2:
            break
        lines.append(f"| {score(r)} | {name(r['id'])} | `{r['dll']}` | "
                     f"{r['size']//1024} KB | {', '.join(r['hits'])} |")
    lines.append("")
    lines.append("## Non-obvious endpoints (noise filtered)")
    lines.append("")
    for mid, us in sorted(urls.items()):
        keep = sorted(u for u in us if not NOISE.search(u))
        if keep:
            lines.append(f"**{name(mid)}** — `{mid}`")
            for u in keep[:8]:
                lines.append(f"- {u[:140]}")
            lines.append("")
    text = "\n".join(lines)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(text)
    print(f"\nwrote {args.out}")


if __name__ == "__main__":
    main()
