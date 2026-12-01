#!/usr/bin/env python3
"""Pull the strings that matter out of one suspicious DLL or EXE.

Use after dllscan.py flags something. Strings are grouped by capability so you
can answer the only questions that matter: what does it fetch, what does it
write, what does it execute, and where does it write it.

Usage:
    python deep_strings.py <file.dll> [more files...]
"""
import re
import sys

GROUPS = {
    "network": r"(HttpClient|WebRequest|WebClient|DownloadString|DownloadFile|"
               r"PostAsync|GetAsync|BaseAddress|Bearer|apiKey|api_key|token|UploadValues)",
    "filesystem": r"(WriteAllBytes|WriteAllText|FileStream|CreateDirectory|"
                  r"Path\.Combine|persistentDataPath|GetFolderPath|AppData|GetTempFileName)",
    "execution": r"(Assembly\.Load|LoadFrom|Process\.Start|ProcessStartInfo|cmd\.exe|"
                 r"powershell|Reflection\.Emit|DllImport|LoadLibrary|kernel32)",
    "identity": r"(CSteamID|SteamID|GetSteamID|ssfn|config\.vdf|LoginUsers|username|hwid|machine)",
    "paths": r"(\.dll$|\.exe$|\.zip$|\.bat$|\.ps1$|RimWorld|Mods[\\/]|steamapps|userdata)",
}


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    for path in sys.argv[1:]:
        try:
            data = open(path, "rb").read()
        except OSError as exc:
            print(f"!! {path}: {exc}")
            continue
        ascii_text = data.decode("latin-1")
        utf16_text = data.decode("utf-16-le", errors="ignore")
        print("=" * 72)
        print(f"{path}  {len(data)} bytes")
        for group, pattern in GROUPS.items():
            hits = set()
            rx = re.compile(pattern)
            for src in (ascii_text, utf16_text):
                for token in re.findall(r"[ -~]{4,90}", src):
                    if rx.search(token):
                        hits.add(token.strip()[:100])
            if hits:
                print(f"--- {group} ({len(hits)}) ---")
                for h in sorted(hits)[:30]:
                    print("   ", h)


if __name__ == "__main__":
    main()
