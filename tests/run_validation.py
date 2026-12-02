#!/usr/bin/env python3
# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Run every linux.claudecode plugin on every dump listed in a validation config and compare
the results with the expected values.

Config (JSON, kept outside the repo because it references evidence paths):
{
  "vol": "/path/to/vol", "symbols": "/path/to/symbols",
  "dumps": [
    {"name": "R1-D1", "path": ".../R1-D1.elf",
     "expect": {"session_id": "<uuid>", "min_complete_records": 10,
                "commands_contain": ["echo CCFV-R1-..."], "claude_pids": 1}}
  ]
}

Output: a table on stdout and a JSON report (``--out``). Exit status 1 if any check fails.
Only counts, IDs and pass/fail are printed; never record content.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGDIR = os.path.join(HERE, "..", "plugins")


def run_plugin(cfg, dump, plugin, extra=()):
    cmd = [cfg["vol"], "-q", "-r", "json", "-p", PLUGDIR]
    if cfg.get("symbols"):
        cmd += ["-s", cfg["symbols"]]
    cmd += ["-f", dump, plugin, *extra]
    t0 = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"{plugin} failed on {dump}: {r.stderr[-500:]}")
    return json.loads(r.stdout or "[]"), round(time.time() - t0, 1)


def flatten(rows):
    for r in rows:
        yield r
        yield from flatten(r.get("__children", []))


def check(cfg, d):
    res = {"name": d["name"], "checks": {}, "seconds": {}}
    exp = d.get("expect", {})
    sess, res["seconds"]["Sessions"] = run_plugin(cfg, d["path"], "linux.claudecode.Sessions")
    cmds, res["seconds"]["Commands"] = run_plugin(cfg, d["path"], "linux.claudecode.Commands")
    tr, res["seconds"]["Transcript"] = run_plugin(cfg, d["path"], "linux.claudecode.Transcript")
    sess, cmds, tr = list(flatten(sess)), list(flatten(cmds)), list(flatten(tr))
    if "claude_pids" in exp:
        res["checks"]["claude_pids"] = (len(sess), exp["claude_pids"], len(sess) == exp["claude_pids"])
    if "session_id" in exp:
        ids = {i for s in sess for i in str(s.get("SessionIDs", "")).split(",") if i}
        res["checks"]["session_id"] = (sorted(ids), exp["session_id"], exp["session_id"] in ids)
    complete = sum(1 for r in tr if r.get("State") == "complete")
    if "min_complete_records" in exp:
        res["checks"]["min_complete_records"] = (
            complete,
            exp["min_complete_records"],
            complete >= exp["min_complete_records"],
        )
    for want in exp.get("commands_contain", []):
        got = any(want in str(c.get("Command(redacted)", "")) for c in cmds)
        res["checks"][f"command:{want[:24]}"] = (got, True, got)
    leaked = [r for r in tr if "sk-ant-" in json.dumps(r)]
    res["checks"]["no_secret_in_output"] = (len(leaked), 0, not leaked)
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("config")
    ap.add_argument("--out")
    a = ap.parse_args()
    cfg = json.load(open(a.config))
    results, ok = [], True
    for d in cfg["dumps"]:
        r = check(cfg, d)
        results.append(r)
        for k, (got, want, passed) in r["checks"].items():
            ok &= passed
            print(f"{r['name']}\t{k}\t{'PASS' if passed else 'FAIL'}\tgot={got}\twant={want}")
        print(f"{r['name']}\truntime\t{r['seconds']}")
    if a.out:
        with open(a.out, "w") as f:
            json.dump(results, f, indent=1)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
