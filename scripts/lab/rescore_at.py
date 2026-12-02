#!/usr/bin/env python3
"""rescore_at.py : Prompts / Commands recovery counting only items that existed when each dump started.

Reads the plugin outputs saved by promptscore.sh / cmdscore.sh (work/promptscore, work/cmdscore),
the ground-truth transcript of each run (evidence/<run>/truth/.claude/projects/*/*.jsonl) and the
dump start time from evidence/custody.csv. An item exists at capture if its transcript record's
timestamp is earlier than the dump start. Exact string match only. DEMO has no pre-purge transcript
(its truth copy is post-purge): both prompts and the command were issued before D1 (screenshot +
LOG.md), so all are counted for D1 and D2.
Prints TSV: kind run dump recovered/existing sources.
"""

import csv
import glob
import json
import os
import re

E = "/srv/ccf/ccfv-vol/evidence"
W = "/srv/ccf/ccfv-vol/work"


def starts():
    out = {}
    for row in csv.reader(open(f"{E}/custody.csv")):
        if len(row) > 2:
            m = re.match(r"memdump (\S+) start=(\S+?)(?:\.\d+)?Z", row[2])
            if m:
                out[(row[1], m.group(1))] = m.group(2) + "Z"
    return out


def truth(run):
    p = sorted(glob.glob(f"{E}/{run}/truth/.claude/projects/*/*.jsonl"))
    if not p:
        return None
    prompts, cmds = [], []
    for line in open(p[0]):
        try:
            o = json.loads(line)
        except ValueError:
            continue
        ts = o.get("timestamp", "")
        msg = o.get("message") if isinstance(o.get("message"), dict) else {}
        c = msg.get("content")
        if o.get("type") == "user" and not o.get("isMeta") and "toolUseResult" not in o:
            txt = (
                c
                if isinstance(c, str)
                else (
                    " ".join(b.get("text", "") for b in c if isinstance(b, dict) and b.get("type") == "text")
                    if isinstance(c, list)
                    else ""
                )
            )
            if txt and not txt.lstrip().startswith(("<", "Caveat")) and txt not in [t for t, _ in prompts]:
                prompts.append((txt, ts))
        if o.get("type") == "assistant" and isinstance(c, list):
            for b in c:
                if isinstance(b, dict) and b.get("type") == "tool_use" and b.get("name") == "Bash":
                    cmds.append((b["input"]["command"], ts))
    return prompts, cmds


def parse(path, text_col, filt=None):
    got = {}
    if not os.path.exists(path):
        return None
    for line in open(path).read().splitlines()[3:]:
        f = line.split("\t")
        if len(f) > text_col and (filt is None or filt(f)):
            got.setdefault(f[text_col].replace(" / ", "\n"), set()).add(
                f[0] if text_col == 6 and filt is None else f[3]
            )
    return got


def main():
    st = starts()
    demo_m = open("/srv/ccf/ccfv-vol/secrets/DEMO-marker").read().strip()
    for run in ("R1", "R2b", "R4", "R5", "DEMO"):
        t = truth(run)
        if t is None:
            t = (
                [
                    (
                        f"Create a file notes.txt in this directory that contains the line {demo_m} followed by one "
                        "sentence about memory forensics.",
                        "",
                    ),
                    (f"Use the Bash tool to run exactly this command: echo {demo_m}; sleep 90", ""),
                ],
                [(f"echo {demo_m}; sleep 90", "")],
            )
        prompts, cmds = t
        dumps = sorted(d for (r, d) in st if r == run)
        for d in dumps:
            at = st[(run, d)]
            pw = [p for p, ts in prompts if ts < at]
            cw = [c for c, ts in cmds if ts < at]
            gp = parse(f"{W}/promptscore/{run}-{d}.txt", 6, lambda f: f[2] == "user")
            gc = parse(f"{W}/cmdscore/{run}-{d}.txt", 6)
            if gp is not None:
                hit = [p for p in pw if p in gp]
                src = sorted({s for p in hit for s in gp[p]})
                print(f"prompts\t{run}\t{d}\t{len(hit)}/{len(pw)}\t{';'.join(src)}")
            if gc is not None:
                hit = [c for c in cw if c in gc]
                src = sorted({s for c in hit for s in gc[c]})
                print(f"commands\t{run}\t{d}\t{len(hit)}/{len(cw)}\t{';'.join(src)}")


if __name__ == "__main__":
    main()
