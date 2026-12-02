#!/usr/bin/env python3
"""markerctx.py DUMP MARKERFILE : classify every raw marker hit by its surrounding bytes (counts only)."""

import collections
import mmap
import re
import sys

m = open(sys.argv[2]).read().strip()
f = open(sys.argv[1], "rb")
mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
rules = [
    ("transcript-record", rb'"parentUuid"'),
    ("api-request-body", rb'"messages":\[|"max_tokens"|"system":\['),
    ("api-sse-stream", rb'event: content_block|"type":"content_block_delta"|"text_delta"'),
    ("history.jsonl", rb'"display":"'),
    ("bash -c argv", rb"eval '|builtin shopt"),
    ("tool_use json", rb'"type":"tool_use"|"input":\{"command"'),
    ("tool_result json", rb'"tool_result"|"tool_use_id"'),
    ("file-content (notes.txt)", rb"Memory forensics is"),
    ("terminal/VTE escape", rb"\x1b\["),
]
c = collections.Counter()
for enc in ("utf-8", "utf-16-le"):
    pat = m.encode(enc)
    i = mm.find(pat)
    while i >= 0:
        win = mm[max(0, i - 2048) : i + 2048]
        if enc != "utf-8":
            win = win.decode("utf-16-le", "ignore").encode("utf-8", "ignore")
        cat = next((n for n, r in rules if re.search(r, win)), "other")
        c[(enc, cat)] += 1
        i = mm.find(pat, i + 1)
for (enc, cat), n in sorted(c.items()):
    print(f"{sys.argv[1].split('/')[-1]}\t{enc}\t{cat}\t{n}")
