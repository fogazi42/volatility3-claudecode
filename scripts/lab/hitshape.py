#!/usr/bin/env python3
"""hitshape.py IMAGE STRINGFILE LABEL [MAX]

For every copy of the string (read from a file, never printed) in UTF-8 or UTF-16LE, show the SHAPE of
the data around it without its content:
  - the JSON keys of the innermost object(s) around the hit (key names only) and its "type" value
  - a masked 80-char window: the hit is <LABEL>, letters become a, digits 9, other text kept only
    for punctuation/whitespace, so structure (quotes, braces, escapes, ANSI codes) is visible
    but no words, ids or tokens are.
Groups identical shapes and prints counts, most common first.
"""

import collections
import mmap
import re
import sys

KEY = re.compile(rb'"([A-Za-z_][A-Za-z0-9_]{0,30})"\s*:')
TYPE = re.compile(rb'"type"\s*:\s*"([a-z_\-]{1,24})"')


def mask(b: bytes) -> str:
    out = []
    for c in b:
        ch = chr(c)
        if ch.isalpha():
            out.append("a")
        elif ch.isdigit():
            out.append("9")
        elif c == 0x1B:
            out.append("^[")
        elif 32 <= c < 127:
            out.append(ch)
        elif c in (9, 10, 13):
            out.append("\\n")
        else:
            out.append(".")
    s = "".join(out)
    return re.sub(r"a{4,}", "a+", re.sub(r"9{3,}", "9+", s))


def main():
    image, sf, label = sys.argv[1:4]
    limit = int(sys.argv[4]) if len(sys.argv) > 4 else 15
    s = open(sf).read().strip()
    shapes = collections.Counter()
    with open(image, "rb") as fh:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        for enc in ("utf-8", "utf-16-le"):
            for v in {s, s.lower(), s.upper()}:
                pat = v.encode(enc)
                i = mm.find(pat)
                while i >= 0:
                    lo, hi = max(0, i - 2000), min(len(mm), i + len(pat) + 2000)
                    before, after = mm[lo:i], mm[i + len(pat) : hi]
                    if enc == "utf-16-le":
                        before, after = before.replace(b"\x00", b""), after.replace(b"\x00", b"")
                    keys = sorted(set(k.decode() for k in KEY.findall(before[-600:] + after[:600])))[:14]
                    t = TYPE.findall(before[-600:] + after[:600])
                    win = mask(before[-40:]) + "<" + label + ">" + mask(after[:40])
                    shapes[
                        (
                            enc,
                            ",".join(keys) or "-",
                            ",".join(sorted(set(x.decode() for x in t)))[:40] or "-",
                            win,
                        )
                    ] += 1
                    i = mm.find(pat, i + 1)
    for (enc, keys, t, win), n in shapes.most_common(limit):
        print(f"{n:4d} {enc:9s} type={t}\n     keys={keys}\n     {win}")


if __name__ == "__main__":
    main()
