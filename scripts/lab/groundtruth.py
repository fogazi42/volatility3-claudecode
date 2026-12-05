#!/usr/bin/env python3
"""groundtruth.py IMAGE MARKERFILE CONTROLFILE [SESSIONID]

Ground truth for one memory image, independent of Volatility and of the plugins: every copy of each
marker (and the never-typed control string) anywhere in the file, in UTF-8 and UTF-16LE, any letter
case, with the kind of data around it. Prints counts only (labels M1, M2, M3, CTL, SID), never the
strings, as TSV: label, encoding, context, count.

Context (first rule that matches in a window around the hit):
  history       a prompt-history entry   ("display": ... before the hit)
  tool-call     a Bash/Write tool call    ("command": / "tool_use" / "file_path" near)
  record        a transcript record       ("parentUuid" / "sessionId" near)
  api-message   an API message body       ("role": / "content": near)
  screen        terminal output           (ESC[ escape codes near)
  wrapper       the Bash tool's shell line ("eval '" / "pwd -P" near)
  json          other JSON                ('":"' near)
  other         anything else (heap strings, file data, ...)
"""

import collections
import mmap
import sys

RULES = (
    ("history", (b'"display":',), 300, 0),
    ("tool-call", (b'"command":', b'"tool_use"', b'"file_path":'), 200, 200),
    ("record", (b'"parentUuid":', b'"sessionId":'), 1500, 1500),
    ("api-message", (b'"role":', b'"content":'), 600, 600),
    ("screen", (b"\x1b[",), 80, 80),
    ("wrapper", (b"eval '", b"pwd -P", b'eval "'), 200, 200),
    ("json", (b'":"',), 100, 100),
)


def classify(mm, start, end, enc):
    w = 2 if enc == "utf-16-le" else 1
    for name, needles, before, after in RULES:
        lo, hi = max(0, start - before * w), min(len(mm), end + after * w)
        win = mm[lo:hi]
        if enc == "utf-16-le":
            win = win.replace(b"\x00", b"")
        if any(n in win for n in needles):
            return name
    return "other"


def main():
    image, markerfile, controlfile = sys.argv[1:4]
    labels = {}
    for i, m in enumerate(open(markerfile).read().split()):
        labels[m.lower()] = f"M{i + 1}"
    labels[open(controlfile).read().strip().lower()] = "CTL"
    if len(sys.argv) > 4:
        labels[sys.argv[4].lower()] = "SID"
    counts = collections.Counter()
    with open(image, "rb") as fh:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        for needle, lab in labels.items():
            for enc in ("utf-8", "utf-16-le"):
                # all letter-case variants that occur: search lower and upper prefix forms
                variants = {needle.encode(enc), needle.upper().encode(enc)}
                if needle.startswith("ccfv-"):
                    head, tail = needle[:10], needle[10:]  # "ccfv-xxxx-" + hex
                    variants.add((head.upper() + tail).encode(enc))
                seen = set()
                for v in variants:
                    i = mm.find(v)
                    while i >= 0:
                        if i not in seen:
                            seen.add(i)
                            counts[(lab, enc, classify(mm, i, i + len(v), enc))] += 1
                        i = mm.find(v, i + 1)
    for (lab, enc, ctx), n in sorted(counts.items()):
        print(f"{lab}\t{enc}\t{ctx}\t{n}")
    if not counts:
        print("none\t-\t-\t0")


if __name__ == "__main__":
    main()
