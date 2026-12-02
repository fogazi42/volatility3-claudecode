#!/usr/bin/env python3
"""rawscan.py FILE LABEL=STRINGFILE ... : count byte-exact occurrences (ASCII/UTF-8 and UTF-16LE) of
strings read from files (so control strings are never on the command line or in output).
Prints only counts and the sha256[:12] of each needle."""

import hashlib
import mmap
import sys

path = sys.argv[1]
needles = []
for spec in sys.argv[2:]:
    label, f = spec.split("=", 1)
    s = open(f).read().strip()
    needles.append((label, s))
with open(path, "rb") as fh:
    mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
    for label, s in needles:
        h = hashlib.sha256(s.encode()).hexdigest()[:12]
        for enc in ("utf-8", "utf-16-le"):
            pat = s.encode(enc)
            n = 0
            i = mm.find(pat)
            while i >= 0:
                n += 1
                i = mm.find(pat, i + 1)
            print(f"{path}\t{label}\t{h}\t{enc}\t{n}")
