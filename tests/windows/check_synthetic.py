#!/usr/bin/env python3
# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Run the windows.claudecode plugins on an image made by plant_synthetic.py and check the results.

    check_synthetic.py PLANTED.mem MANIFEST.json [--vol VOL] [--cache-path DIR] [--out DIR] [--jobs N]

Each plugin run is timed (/usr/bin/time: wall clock and peak RSS). Exit status 0 only if every check
passes. Nothing in the plugins knows about this test: they must find the planted data through the
EPROCESS list, the PEB, the VAD tree, FILE_OBJECTs and physical memory.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import stat
import subprocess
import sys
from typing import Dict, List, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGINS = os.path.abspath(os.path.join(HERE, "..", "..", "plugins"))
sys.path.insert(0, PLUGINS)

import claudecode_core as core  # noqa: E402


def flatten(rows: List[dict]) -> List[dict]:
    out = []
    for r in rows:
        kids = r.pop("__children", [])
        out.append(r)
        out.extend(flatten(kids))
    return out


def run_vol(
    vol: str, cache: str, image: str, plugin: str, args: List[str], out: str, name: str
) -> Tuple[List[dict], dict]:
    cmd = [vol, "-q", "-r", "json", "--cache-path", cache, "-p", PLUGINS, "-f", image, plugin] + args
    tfile = os.path.join(out, name + ".time")
    timer = ["/usr/bin/time", "-f", "%e %M", "-o", tfile] if os.path.exists("/usr/bin/time") else []
    p = subprocess.run(timer + cmd, capture_output=True, text=True)
    with open(os.path.join(out, name + ".json"), "w") as f:
        f.write(p.stdout)
    with open(os.path.join(out, name + ".err"), "w") as f:
        f.write(p.stderr)
    stats = {"rc": p.returncode, "cmd": " ".join([plugin] + args)}
    if timer and os.path.exists(tfile):
        last = open(tfile).read().strip().splitlines()[-1].split()
        stats.update(seconds=float(last[0]), max_rss_mb=round(int(last[1]) / 1024, 1))
    try:
        rows = flatten(json.loads(p.stdout)) if p.stdout.strip() else []
    except ValueError:
        rows = []
        stats["rc"] = stats["rc"] or 99
    stats["rows"] = len(rows)
    return rows, stats


class Checks:
    def __init__(self):
        self.results: List[Tuple[bool, str]] = []

    def ok(self, cond, what: str):
        self.results.append((bool(cond), what))
        return bool(cond)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("manifest")
    ap.add_argument("--vol", default=os.path.expanduser("~/ccf-vol/venv/bin/vol"))
    ap.add_argument(
        "--cache-path", default=os.environ.get("VOL_CACHE", os.path.expanduser("~/.cache/volatility3"))
    )
    ap.add_argument("--out", default="check-out")
    ap.add_argument("--jobs", type=int, default=1)
    a = ap.parse_args(argv)
    m = json.load(open(a.manifest))
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    tdump, fdump = os.path.join(out, "transcript-dump"), os.path.join(out, "files-dump")
    for d in (tdump, fdump):
        shutil.rmtree(d, ignore_errors=True)

    runs = {
        "Sessions": ("windows.claudecode.Sessions", []),
        "Commands": ("windows.claudecode.Commands", []),
        "CommandsPhys": ("windows.claudecode.Commands", ["--physical", "--owners"]),
        "Prompts": ("windows.claudecode.Prompts", []),
        "PromptsPhys": ("windows.claudecode.Prompts", ["--physical"]),
        "Transcript": ("windows.claudecode.Transcript", []),
        "TranscriptAll": (
            "windows.claudecode.Transcript",
            ["--physical", "--owners", "--filecache", "--dump-dir", tdump],
        ),
        "Screen": ("windows.claudecode.Screen", []),
        "ScreenPhys": ("windows.claudecode.Screen", ["--physical"]),
        "Files": ("windows.claudecode.Files", ["--dump-dir", fdump]),
    }
    res: Dict[str, Tuple[List[dict], dict]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        futs = {
            ex.submit(run_vol, a.vol, a.cache_path, a.image, p, args, out, n): n
            for n, (p, args) in runs.items()
        }
        for f in concurrent.futures.as_completed(futs):
            res[futs[f]] = f.result()

    c = Checks()
    M, S, U = m["marker"], m["session"], m["uuids"]
    cpid, chpid = m["claude"]["pid"], m["child"]["pid"]
    cmds = m["commands"]
    for n, (_rows, st) in res.items():
        c.ok(st["rc"] == 0, f"{n}: exit status 0 ({st['cmd']})")

    # Sessions
    rows = [r for r in res["Sessions"][0] if r.get("PID") == cpid]
    c.ok(len(res["Sessions"][0]) == 1 and rows, f"Sessions: exactly one row, pid {cpid}")
    if rows:
        r = rows[0]
        c.ok(r["COMM"] == "claude.exe", "Sessions: COMM claude.exe")
        c.ok(S in str(r["SessionIDs"]), "Sessions: planted session id")
        c.ok(r["RecordsInMem"] >= 3, f"Sessions: RecordsInMem >= 3 (got {r['RecordsInMem']})")
        c.ok(core.hash12(m["account"]) in r["Account(sha256[:12])"], "Sessions: accountUuid hash")
        c.ok(
            m["fake_secret_sha256_12"] in r["Secrets(count,sha256[:12])"],
            "Sessions: fake API key counted (hash only)",
        )
        if m["claude"].get("env_planted"):
            c.ok(
                int(r["ClaudeEnvVars"]) >= 1,
                "Sessions: CLAUDE_CODE_ENTRYPOINT counted from the PEB environment",
            )

    # Commands
    for name in ("Commands", "CommandsPhys"):
        rows = res[name][0]
        live = [r for r in rows if r["Source"] == "live:bash-tool" and r["PID"] == chpid]
        c.ok(live, f"{name}: live:bash-tool row for pid {chpid}")
        if live:
            r = live[0]
            c.ok(
                r["Command(redacted)"] == cmds["live"], f"{name}: live command recovered from PEB CommandLine"
            )
            c.ok(str(r["Chain"]).endswith(f"{cpid}->{chpid}"), f"{name}: chain {r['Chain']}")
            c.ok(r["COMM"] == "bash.exe", f"{name}: COMM bash.exe")
            c.ok("claude-1a2b-cwd" in str(r["Where"]), f"{name}: cwd file in Where")
            if m["child"].get("env_planted"):
                c.ok(r["SessionID"] == S, f"{name}: CLAUDE_CODE_SESSION_ID from the child's environment")
                c.ok("CLAUDECODE=1" in str(r["Where"]), f"{name}: CLAUDECODE=1 in Where")
        tu = {r["ToolUseID"]: r for r in rows if str(r["Source"]).endswith(":tool_use")}
        t1, t2 = m["tool_ids"]
        c.ok(
            t1 in tu
            and tu[t1]["Command(redacted)"] == cmds["tool_use"]
            and tu[t1]["Source"] == "memory:tool_use",
            f"{name}: transcript Bash tool_use from claude memory",
        )
        c.ok(
            t1 in tu and tu[t1]["SessionID"] == S and tu[t1]["When"] == "2026-12-01T10:00:01.000Z",
            f"{name}: tool_use carries session and time of its record",
        )
        c.ok(t2 in tu and tu[t2]["Command(redacted)"] == cmds["api"], f"{name}: API-body Bash tool_use")
        sp = [
            r
            for r in rows
            if r["Source"] == "memory:spawn-argv" and r["Command(redacted)"] == cmds["spawn16"]
        ]
        c.ok(sp and "utf-16le" in sp[0]["Where"], f"{name}: UTF-16LE spawn string in claude memory")
        c.ok(
            len(tu) == len([r for r in rows if str(r["Source"]).endswith(":tool_use")]),
            f"{name}: no duplicate tool_use ids",
        )

    # Prompts
    for name in ("Prompts", "PromptsPhys"):
        rows = res[name][0]
        hist = [r for r in rows if r["Kind"] == "history" and r["Text(redacted)"] == m["history_text"]]
        c.ok(hist, f"{name}: prompt-history entry")
        if hist:
            h = hist[0]
            c.ok(
                h["Typed"] == "yes" and h["When"] == "2026-12-01T10:00:05.000Z",
                f"{name}: history typed + time",
            )
            c.ok(
                h["SessionID"] == S and h["Project"] == "C:\\Users\\x\\work",
                f"{name}: history session + project",
            )
        usr = [
            r
            for r in rows
            if r["Kind"] == "text" and r["Role"] == "user" and r["Text(redacted)"] == m["history_text"]
        ]
        c.ok(
            usr and usr[0]["Typed"] == "yes" and usr[0]["MsgIndex"] == "0",
            f"{name}: API user message marked typed (same text as history), MsgIndex 0",
        )
        c.ok(
            any(r["Kind"] == "tool_use" and cmds["api"] in r["Text(redacted)"] for r in rows),
            f"{name}: tool_use row",
        )
        c.ok(any(M + " first prompt" in r["Text(redacted)"] for r in rows), f"{name}: transcript user text")
        c.ok(
            any(r["Role"] == "tool" and M + " utf16 tool result" in r["Text(redacted)"] for r in rows),
            f"{name}: UTF-16LE tool_result",
        )
        whens = [r["When"] for r in rows]
        c.ok(
            all(
                isinstance(w, str) and w for w in whens[: len([w for w in whens if isinstance(w, str) and w])]
            ),
            f"{name}: rows with a time come first",
        )
    c.ok(
        any(
            "pid" in r["Sources"] and "phys" in r["Sources"]
            for r in res["PromptsPhys"][0]
            if r["Kind"] == "history"
        ),
        "PromptsPhys: history seen in process and physical memory",
    )

    # Transcript
    rows = res["Transcript"][0]
    by = {r["UUID"]: r for r in rows if not str(r["Conflict"]).startswith("variant")}
    for u in U[:3]:
        c.ok(
            u in by and str(by[u]["FirstSource"]).startswith(f"pid {cpid} va "),
            f"Transcript: {u[:8]} from claude VADs",
        )
    if U[1] in by:
        c.ok(
            by[U[1]]["ParentUUID"] == U[0] and by[U[1]]["Type"] == "assistant/tool_use",
            "Transcript: chain + tool_use type",
        )
    if U[0] in by:
        c.ok(by[U[0]]["Conflict"] == "no", "Transcript (process only): no conflict")
    rows = res["TranscriptAll"][0]
    prim = {r["UUID"]: r for r in rows if not str(r["Conflict"]).startswith("variant")}
    var = [r for r in rows if r["Conflict"] == f"variant of {U[0]}"]
    c.ok(
        U[0] in prim and str(prim[U[0]]["Conflict"]).startswith("yes"),
        "TranscriptAll: conflict flagged on rec1",
    )
    c.ok(
        U[0] in prim and str(prim[U[0]]["FirstSource"]).startswith(f"pid {cpid}"),
        "TranscriptAll: process copy is primary",
    )
    c.ok(
        var and "FORGED" in var[0]["Summary(redacted)"] and str(var[0]["FirstSource"]).startswith("phys 0x"),
        "TranscriptAll: forged variant row from physical memory",
    )
    if var:
        c.ok(
            "(unowned)" in var[0]["FirstSource"] or "(pid" in var[0]["FirstSource"],
            "TranscriptAll: --owners label on variant",
        )
    if U[0] in prim:
        c.ok(prim[U[0]]["Copies"] >= 2, "TranscriptAll: process + physical copies merged")
    cached = [f for f in m.get("files", []) if f.get("cached_record_uuid")]
    mf = os.path.join(tdump, "manifest.json")
    if cached:
        hits = json.load(open(mf)).get("hits", []) if os.path.exists(mf) else []
        c.ok(
            U[3] in prim and any(h["uuid"] == U[3] and h["where"].startswith("filecache ") for h in hits),
            "TranscriptAll: record from cached file content (filecache source in dump manifest)",
        )
    jl, mf = os.path.join(tdump, "transcript.redacted.jsonl"), os.path.join(tdump, "manifest.json")
    c.ok(os.path.exists(jl) and os.path.exists(mf), "TranscriptAll: dump files written")
    if os.path.exists(mf):
        c.ok(
            stat.S_IMODE(os.stat(jl).st_mode) == 0o600 and stat.S_IMODE(os.stat(mf).st_mode) == 0o600,
            "dump mode 0600",
        )
        man = json.load(open(mf))
        c.ok(any(x["uuid"] == U[0] for x in man.get("conflicts", [])), "dump manifest lists the conflict")

    # Screen
    for name in ("Screen", "ScreenPhys"):
        rows = res[name][0]
        for line in m["screen_lines"]:
            c.ok(any(r["Line(redacted)"] == line for r in rows), f"{name}: line {line[:30]}...")
    c.ok(all(r["PID"] == cpid for r in res["Screen"][0]), "Screen: only claude.exe rows")

    # Files
    rows = {r["Path"]: r for r in res["Files"][0]}
    for f in m.get("files", []):
        if not f["planted"]:
            continue
        r = rows.get(f["path"])
        c.ok(r and r["Kind"] == f["kind"], f"Files: {f['kind']} FILE_OBJECT")
        if r and f["kind"] == "transcript":
            c.ok(r["Session"] == S, "Files: session from path")
            if f.get("cached_record_uuid"):
                c.ok(
                    "records 1" in r["Detail"] and "dumped" in r["Detail"],
                    "Files: cached transcript scanned + dumped",
                )
        if r and f["kind"] == "credentials":
            c.ok("content not read" in r["Detail"], "Files: credentials never read")
    if os.path.isdir(fdump):
        dumped = [os.path.join(fdump, x) for x in os.listdir(fdump)]
        c.ok(all(stat.S_IMODE(os.stat(p).st_mode) == 0o600 for p in dumped), "Files dump: mode 0600")
        c.ok(
            any(M in open(p, errors="replace").read() for p in dumped if p.endswith(".txt")),
            "Files dump: marker present",
        )

    # Redaction: the fake key must not appear anywhere
    leaked = []
    for root, _d, files in os.walk(out):
        for fn in files:
            data = open(os.path.join(root, fn), "rb").read()
            if b"sk-ant-api03-CCFVFAKE" in data or "sk-ant-api03-CCFVFAKE".encode("utf-16-le") in data:
                leaked.append(fn)
    c.ok(not leaked, f"no output contains the planted fake key ({leaked or 'none'})")

    print(f"{'run':<15}{'rc':>3}{'rows':>6}{'sec':>9}{'RSS MB':>9}  args")
    for n in runs:
        st = res[n][1]
        print(
            f"{n:<15}{st['rc']:>3}{st['rows']:>6}{st.get('seconds', 0):>9.1f}{st.get('max_rss_mb', 0):>9.1f}  {st['cmd']}"
        )
    fails = [w for okk, w in c.results if not okk]
    for okk, w in c.results:
        print(("PASS " if okk else "FAIL ") + w)
    print(f"{len(c.results) - len(fails)}/{len(c.results)} checks passed")
    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump({"runs": {n: res[n][1] for n in runs}, "checks": c.results}, f, indent=1)
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
