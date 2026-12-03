#!/usr/bin/env python3
# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""ccf-carve: run the linux.claudecode scanner over any file (swap file, raw disk image, raw memory).

Uses exactly the same scanner, JSON extractor, redactor and timeline builder as the Volatility
plugins (``plugins/claudecode_core.py``). Output is redacted; there is no option to print secrets.

Usage:
  ccf_carve.py IMAGE [--dump-dir DIR] [--chunk MiB]     transcript records
  ccf_carve.py IMAGE --prompts [--injected]             prompts, answers and tool calls

Offsets are file offsets. A raw file has no process owner: treat every row like a ``phys`` row.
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
    ap.add_argument("--prompts", action="store_true", help="list prompts, answers and tool calls instead")
    ap.add_argument("--injected", action="store_true", help="with --prompts: include text Claude Code injects")
    a = ap.parse_args(argv)
    if a.prompts:
        return prompts(a)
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
    print("Timestamp\tType\tUUID\tParentUUID\tTools\tSummary\tState\tIntegrity\tConflict\tCopies\tFirstSource")
    for _d, r, _pm in tl:
        for v, conflict in [(r, "yes" if r.conflict else "no")] + [(x, f"variant of {r.uuid}") for x in r.variants]:
            print(
                "\t".join(
                    str(x)
                    for x in (
                        v.timestamp,
                        v.rtype,
                        v.uuid,
                        v.parent or "-",
                        ",".join(v.tools),
                        v.summary,
                        "complete" if v.complete else "fragment",
                        v.integrity,
                        conflict,
                        len(v.sources),
                        v.sources[0],
                    )
                )
            )
    if a.dump_dir:
        os.makedirs(a.dump_dir, mode=0o700, exist_ok=True)
        lines = []
        for _d, r, _pm in tl:
            for v, of in [(r, None)] + [(x, r.uuid) for x in r.variants]:
                obj = dict(v.raw) if v.complete and v.raw is not None else {"_fragment": True, "uuid": v.uuid, "text": v.text}
                if of or r.variants:
                    obj["_conflict"] = {"variant_of": of} if of else {"variants": len(r.variants)}
                if v.integrity != "ok":
                    obj["_integrity"] = v.integrity
                obj["_sources"] = v.sources
                lines.append(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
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


def prompts(a) -> int:
    """Prompts/answers/tool calls in a raw file, same rules as linux.claudecode.Prompts."""
    red = core.Redactor()
    agg = {}
    with open(a.image, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        n, pos, chunk = len(mm), 0, a.chunk << 20
        covered = {}
        while pos < n:
            end = min(n, pos + chunk)
            buf = memoryview(mm)[max(0, pos - core.DEFAULT_BACK) : min(n, end + core.DEFAULT_FWD)].tobytes()
            base = max(0, pos - core.DEFAULT_BACK)

            def read(off, length, buf=buf, base=base):
                o = max(0, off - base)
                return buf[o : o + length - max(0, base - off)]

            found = []
            for pat, anc, enc in core.anchor_patterns(core.PROMPT_ANCHORS):
                i = buf.find(pat, pos - base)
                while 0 <= i < end - base:
                    found.append((base + i, anc, enc))
                    i = buf.find(pat, i + 1)
            for off, anc, enc in sorted(found):
                if off < covered.get(enc, -1):
                    continue
                h = core.extract_at(read, off, anc, enc, want_record=False)
                if h is None or not h.complete:
                    continue
                covered[enc] = max(covered.get(enc, -1), h.end)
                if core.embedded_in_source(read(h.offset - 2, 2), enc):
                    continue
                for m in core.messages_from_obj(h.obj):
                    e = agg.setdefault((m.role, m.kind, m.text), {"m": m, "copies": 0, "first": h.offset})
                    e["copies"] += 1
            pos = end
    hist = {t for (_r, k, t) in agg if k == "history"}
    print("When\tRole\tKind\tTyped\tSessionID\tProject\tCopies\tFirstOffset\tText(redacted)")
    rows = sorted(agg.values(), key=lambda e: (0 if e["m"].when else 1, e["m"].when, e["first"]))
    for e in rows:
        m = e["m"]
        if m.kind == "injected" and not a.injected:
            continue
        typed = m.kind in core.TYPED_KINDS or (m.role == "user" and m.kind == "text" and m.text in hist)
        print(
            "\t".join(
                [m.when or "-", m.role, m.kind, "yes" if typed else "no", m.session or "-", m.project or "-",
                 str(e["copies"]), f"{e['first']:#x}", red.redact(m.text).replace("\n", " / ")[:4000]]
            )
        )
    return 0


def _write(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


if __name__ == "__main__":
    sys.exit(main())
