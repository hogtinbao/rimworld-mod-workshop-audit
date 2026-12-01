#!/usr/bin/env python3
"""Inventory a Steam Workshop content folder for one game.

Collects per-mod metadata (About.xml name/author/packageId), a file-extension
histogram, folders without About.xml, duplicate packageIds, and every
executable/script artefact found inside mod folders.

Usage:
    python inventory.py --root "D:/Steam/steamapps/workshop/content/294100" --out mods_meta.json
"""
import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

EXEC_EXTS = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".hta", ".lnk", ".url", ".msi", ".jar", ".py",
    ".sh", ".reg", ".msc", ".cpl", ".dll",  # dll listed separately, dev noise
}
SCRIPT_ONLY = EXEC_EXTS - {".dll"}


def read_text(path):
    for enc in ("utf-8-sig", "utf-8", "utf-16", "latin-1"):
        try:
            with open(path, encoding=enc, errors="replace") as fh:
                return fh.read()
        except Exception:
            continue
    return ""


def tag(text, name):
    m = re.search(r"<%s>(.*?)</%s>" % (name, name), text, re.S | re.I)
    if not m:
        return ""
    return re.sub(r"<[^>]+>", "", m.group(1)).strip()


def parse_about(path):
    text = read_text(path)
    vers = []
    m = re.search(r"<supportedVersions>(.*?)</supportedVersions>", text, re.S | re.I)
    if m:
        vers = [re.sub(r"<[^>]+>", "", x).strip()
                for x in re.findall(r"<li>(.*?)</li>", m.group(1), re.S)]

    def clean(value):
        return re.sub(r"\s+", " ", value).strip()

    return {
        "name": clean(tag(text, "name")),
        "author": clean(tag(text, "author")),
        "packageId": clean(tag(text, "packageId")),
        "url": clean(tag(text, "url")),
        "versions": vers,
        "about_path": path,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", default="mods_meta.json")
    args = ap.parse_args()
    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        sys.exit(f"not a directory: {root}")

    mods, exts = [], Counter()
    for d in sorted(os.listdir(root)):
        mp = os.path.join(root, d)
        if not os.path.isdir(mp):
            continue
        ab, files, size, exe = [], 0, 0, []
        for dp, _dn, fn in os.walk(mp):
            for f in fn:
                fp = os.path.join(dp, f)
                try:
                    size += os.path.getsize(fp)
                except OSError:
                    pass
                files += 1
                e = os.path.splitext(f)[1].lower()
                exts[e] += 1
                if e in SCRIPT_ONLY:
                    exe.append((os.path.relpath(fp, root), e))
                if f.lower() == "about.xml":
                    ab.append(fp)
        ab.sort(key=lambda p: p.count(os.sep))
        rec = {"id": d, "size": size, "files": files, "executables": exe}
        rec.update(parse_about(ab[0]) if ab else
                   {"name": "", "author": "", "packageId": "", "url": "",
                    "versions": [], "about_path": ""})
        mods.append(rec)

    dup = defaultdict(list)
    for m in mods:
        if m["packageId"]:
            dup[m["packageId"].lower()].append(m["id"])

    out = {
        "root": root,
        "mods": mods,
        "no_about": [m["id"] for m in mods if not m["about_path"]],
        "duplicate_packageIds": {k: v for k, v in dup.items() if len(v) > 1},
        "extensions": exts.most_common(40),
        "executables": [e for m in mods for e in m["executables"]],
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=1)

    print(f"mods: {len(mods)}  files: {sum(m['files'] for m in mods)}  "
          f"size: {sum(m['size'] for m in mods)/1e9:.1f} GB")
    print(f"no About.xml: {len(out['no_about'])} {out['no_about'][:10]}")
    dups = {k: v for k, v in out["duplicate_packageIds"].items()}
    print(f"duplicate packageIds: {len(dups)} "
          f"(multi-version packs legitimately share one — verify each)")
    for k, v in list(dups.items())[:12]:
        print(f"   {k}: {v}")
    print(f"executables/scripts: {len(out['executables'])}")
    for p, e in out["executables"][:20]:
        print(f"   {e:6} {p}")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
