#!/usr/bin/env python3
"""sanitize_dump.py IN OUT TRUTH_DIR [EXTRA_SECRET_FILE...] : make a shareable COPY of a memory image.

Overwrites, in place in the copy and with same-length filler (so offsets stay valid):
 - every occurrence of the run's OAuth access/refresh tokens (from TRUTH_DIR/.claude/.credentials.json) and of
   every 20-byte window of them (catches truncated copies), in UTF-8 and UTF-16LE;
 - every `sk-ant-<kind>-<chars>` run (any token, full or partial);
 - the account's e-mail, full name, display name, organisation name, account and organisation UUIDs
   (from TRUTH_DIR/.claude.json), UTF-8 and UTF-16LE, also URL-encoded and upper-case.
Then re-scans the copy and prints counts only. Never prints a secret. Exit 1 if anything remains.
"""

import json
import mmap
import re
import shutil
import sys
import urllib.parse


def main():
    src, dst, tdir = sys.argv[1:4]
    extra = [open(x).read().strip() for x in sys.argv[4:]]  # extra secret files, e.g. the guest password
    cred = json.load(open(f"{tdir}/.claude/.credentials.json"))
    oauth = cred.get("claudeAiOauth", cred)
    toks = [
        v
        for k, v in oauth.items()
        if isinstance(v, str) and k in ("accessToken", "refreshToken") and len(v) > 20
    ]
    acct = json.load(open(f"{tdir}/.claude.json")).get("oauthAccount", {}) or {}
    ids = [
        v
        for k, v in acct.items()
        if isinstance(v, str)
        and len(v) >= 6
        and k
        in ("emailAddress", "fullName", "displayName", "organizationName", "accountUuid", "organizationUuid")
    ]
    needles = set()
    for t in toks:
        needles.add(t)
        needles.update(t[i : i + 20] for i in range(0, len(t) - 19))
    needles.update(ids)
    # other spellings of the same values: URL-encoded (e-mail in OAuth URLs) and upper-case uuids
    needles.update(urllib.parse.quote(v, safe="") for v in ids)
    needles.update(v.upper() for v in ids)
    needles.update(e for e in extra if e)
    pats = []
    for n in sorted(needles, key=len, reverse=True):
        for enc in ("utf-8", "utf-16-le"):
            pats.append(n.encode(enc))
    shutil.copyfile(src, dst)
    f = open(dst, "r+b")
    mm = mmap.mmap(f.fileno(), 0)
    rx = re.compile(rb"sk-ant-[A-Za-z0-9]{2,10}-[A-Za-z0-9_\-]+")
    rx16 = re.compile(rb"s\x00k\x00-\x00a\x00n\x00t\x00-\x00(?:[A-Za-z0-9_\-]\x00)+")
    n_replaced = 0
    for r in (rx, rx16):
        for m in list(r.finditer(mm)):
            mm[m.start() : m.end()] = b"X" * (m.end() - m.start())
            n_replaced += 1
    for p in pats:
        i = mm.find(p)
        while i >= 0:
            mm[i : i + len(p)] = (b"X" if b"\x00" not in p else b"X\x00") * (
                len(p) // (2 if b"\x00" in p else 1)
            )
            n_replaced += 1
            i = mm.find(p, i + len(p))
    mm.flush()
    left = sum(1 for _ in rx.finditer(mm)) + sum(1 for _ in rx16.finditer(mm))
    for p in pats:
        left += mm.count(p) if hasattr(mm, "count") else 0
        i = mm.find(p)
        while i >= 0:
            left += 1
            i = mm.find(p, i + 1)
    print(
        f"tokens {len(toks)}, identity fields {len(ids)}, needles {len(pats)}; replacements {n_replaced}; remaining {left}"
    )
    sys.exit(1 if left else 0)


if __name__ == "__main__":
    main()
