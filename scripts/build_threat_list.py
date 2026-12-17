"""Turns a domain list into sorted 64-bit FNV-1a hashes for the app. Accepts plain lists and hosts files.
  threat_domains.bin   github.com/Phishing-Database/Phishing.Database, phishing-domains-ACTIVE.txt (MIT)
  ads.bin              github.com/StevenBlack/hosts, hosts (MIT)
  popular.bin          github.com/zakird/crux-top-lists, global, rank up to 50000 (CC-BY-SA 4.0)
Usage: python build_threat_list.py LIST.txt OUTPUT.bin"""
import sys
import numpy as np

def fnv(s):
    h = 0xcbf29ce484222325
    for b in s.encode():
        h = ((h ^ b) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h - (1 << 64) if h >> 63 else h


def domain(line):
    """Plain lists hold "site"; hosts files hold "0.0.0.0 site". Must match DomainHashes.fromText."""
    name = line.split("#")[0].strip().lower().split(" ")[-1]
    return name if "." in name and name != "0.0.0.0" else None


names = {domain(l) for l in open(sys.argv[1], encoding="utf-8", errors="ignore")} - {None}
hashes = np.array(sorted({fnv(n) for n in names}), dtype=">i8")
hashes.tofile(sys.argv[2])
print(len(hashes), "domains")
