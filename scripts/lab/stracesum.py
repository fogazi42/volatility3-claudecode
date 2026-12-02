#!/usr/bin/env python3
"""stracesum.py STRACE [regex] : print strace lines touching ~/.claude (or matching regex), redacted by
the plugin's Redactor; long write() payloads are truncated to 60 chars."""

import re
import sys

sys.path.insert(0, "/home/bassel/ccf-vol/plugin/plugins")
import claudecode_core as cc

red = cc.Redactor()
pat = re.compile(sys.argv[2] if len(sys.argv) > 2 else r"\.claude")
for line in open(sys.argv[1], errors="replace"):
    if not pat.search(line):
        continue
    line = red.redact(line.rstrip("\n"))
    line = re.sub(r'(write\(\d+, ")([^"]{60})[^"]*(")', r"\1\2...\3", line)
    print(line[:260])
