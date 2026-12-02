#!/usr/bin/env python3
# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""ccf-carve: run the linux.claudecode scanner over any file (swap file, raw disk image, raw memory).

Uses exactly the same scanner, JSON extractor, redactor and timeline builder as the Volatility
plugins (``plugins/claudecode_core.py``). Output is redacted; there is no option to print secrets.

Usage:
  ccf_carve.py IMAGE [--dump-dir DIR] [--chunk MiB]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mmap
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "plugins"))

import claudecode_core as core  # noqa: E402


def iter_hits(mm, chunk: int, overlap: int = core.DEFAULT_FWD):
    """Scan an mmap in chunks; anchors are only reported in the non-overlap part of each chunk."""
    n = len(mm)
    pos = 0
    seen = set()
    while pos < n:
        end = min(n, pos + chunk)
        for h in core.scan_buffer(memoryview(mm)[pos : min(n, end + overlap)].tobytes(), base=pos):
            key = (h.offset, h.encoding)
            if key in seen:
                continue
            seen.add(key)
            yield h
        pos = end


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image")
    ap.add_argument("--dump-dir", help="write transcript.redacted.jsonl + manifest.json here")
    ap.add_argument("--chunk", type=int, default=256, help="chunk size in MiB (default 256)")
    a = ap.parse_args(argv)
    t0 = time.time()
    red = core.Redactor()
    recs, hits = [], []
    with open(a.image, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        for h in iter_hits(mm, a.chunk << 20):
            r = core.record_from_hit(h, f"file {h.offset:#x}", red)
            if r:
                recs.append(r)
                hits.append(h)
    tl = core.build_timeline(core.merge(recs))
    print("Timestamp\tType\tUUID\tParentUUID\tTools\tSummary\tState\tCopies\tFirstSource")
    for _d, r, _pm in tl:
        print(
            "\t".join(
                str(x)
                for x in (
                    r.timestamp,
                    r.rtype,
                    r.uuid,
                    r.parent,
                    ",".join(r.tools),
                    r.summary,
                    "complete" if r.complete else "fragment",
                    len(r.sources),
                    r.sources[0],
                )
            )
        )
    if a.dump_dir:
        os.makedirs(a.dump_dir, mode=0o700, exist_ok=True)
        lines = [
            json.dumps(
                r.raw if r.complete else {"_fragment": True, "uuid": r.uuid, "text": r.text},
                ensure_ascii=False,
                separators=(",", ":"),
            )
            for _d, r, _pm in tl
        ]
        body = ("\n".join(lines) + "\n").encode()
        _write(os.path.join(a.dump_dir, "transcript.redacted.jsonl"), body)
        man = {
            "tool": "ccf-carve",
            "image": os.path.abspath(a.image),
            "records": len(lines),
            "jsonl_sha256": hashlib.sha256(body).hexdigest(),
            "hits": [
                {
                    "where": f"file {h.offset:#x}",
                    "offset": h.offset,
                    "length": h.length,
                    "encoding": h.encoding,
                    "complete": h.complete,
                    "uuid": (
                        (h.obj or {}).get("uuid") if h.complete else core.fragment_fields(h.text).get("uuid")
                    ),
                    "raw_sha256": hashlib.sha256(h.text.encode("utf-8", "surrogatepass")).hexdigest(),
                }
                for h in hits
            ],
            "secrets_redacted": {k: n for k, (n, _h) in red.counts().items()},
            "seconds": round(time.time() - t0, 1),
        }
        _write(os.path.join(a.dump_dir, "manifest.json"), json.dumps(man, indent=1).encode())
    print(f"# {len(tl)} records, {time.time() - t0:.1f}s", file=sys.stderr)
    return 0


def _write(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


if __name__ == "__main__":
    sys.exit(main())
