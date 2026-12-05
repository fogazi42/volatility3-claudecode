#!/usr/bin/env python3
"""zeropages.py IMAGE... : number of all-zero 4 KiB pages in each image (ELF headers included, negligible)."""

import mmap, sys

Z = bytes(4096)
for p in sys.argv[1:]:
    with open(p, "rb") as fh:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        n = sum(1 for i in range(0, len(mm) - 4095, 4096) if mm[i : i + 4096] == Z)
        print(f"{p.rsplit('/', 1)[-1]}\t{n}\t{n * 4096 / 2**20:.0f} MiB\tof {len(mm) / 2**30:.1f} GiB")
