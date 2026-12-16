"""Builds app/src/main/assets/threat_domains.bin: sorted 64-bit FNV-1a hashes of known phishing domains.
Source: https://github.com/Phishing-Database/Phishing.Database (MIT licence).
Usage: python build_threat_list.py phishing-domains-ACTIVE.txt ../app/src/main/assets/threat_domains.bin"""
import sys
import numpy as np

def fnv(s):
    h = 0xcbf29ce484222325
    for b in s.encode():
        h = ((h ^ b) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h - (1 << 64) if h >> 63 else h

lines = {l.strip().lower() for l in open(sys.argv[1], encoding="utf-8", errors="ignore")}
hashes = np.array(sorted({fnv(l) for l in lines if "." in l and not l.startswith("#")}), dtype=">i8")
hashes.tofile(sys.argv[2])
print(len(hashes), "domains")
