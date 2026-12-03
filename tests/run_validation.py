#!/usr/bin/env python3
# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Run the claudecode plugins on every image listed in a validation config and compare the results
with the expected values.

Config (JSON, kept outside the repo because it references evidence paths):
{
  "vol": "/path/to/vol", "symbols": "/path/to/symbols", "os": "linux",      # or "windows"
  "physical": true,                                                        # pass --physical
  "dumps": [
    {"name": "R1-D1", "path": ".../R1-D1.elf",
     "expect": {"session_id": "<uuid>", "min_complete_records": 10, "claude_pids": 1,
                "commands_contain": ["echo CCFV-R1-..."],
                "typed_contain": ["CCFV-R1-..."],                         # Prompts rows with Typed=yes
                "file_kinds": ["purge-tombstone", "session-env"]}}        # Files kinds that must appear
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
    osn = cfg.get("os", "linux")
    phys = ["--physical"] if cfg.get("physical") else []
    out = {}
    for name, extra in (("Sessions", []), ("Commands", phys), ("Transcript", phys), ("Prompts", phys), ("Files", [])):
        rows, res["seconds"][name] = run_plugin(cfg, d["path"], f"{osn}.claudecode.{name}", extra)
        out[name] = list(flatten(rows))
    sess, cmds, tr, pr, fl = (out[k] for k in ("Sessions", "Commands", "Transcript", "Prompts", "Files"))
    if "claude_pids" in exp:
        res["checks"]["claude_pids"] = (len(sess), exp["claude_pids"], len(sess) == exp["claude_pids"])
    if "session_id" in exp:
        ids = {i for s in sess for i in str(s.get("SessionIDs", "")).split(",") if i}
        ids |= {str(r.get("SessionID")) for r in tr + pr}
        res["checks"]["session_id"] = (exp["session_id"] in ids, True, exp["session_id"] in ids)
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
    for want in exp.get("typed_contain", []):
        got = any(want in str(r.get("Text(redacted)", "")) and r.get("Typed") == "yes" for r in pr)
        res["checks"][f"typed:{want[:24]}"] = (got, True, got)
    kinds = {r.get("Kind") for r in fl}
    for want in exp.get("file_kinds", []):
        res["checks"][f"file:{want}"] = (want in kinds, True, want in kinds)
    blob = json.dumps(out)
    leaked = sum(blob.count(s) for s in ("sk-ant-oat", "sk-ant-ort", "sk-ant-api", '"accessToken"', '"refreshToken"'))
    res["checks"]["no_secret_in_output"] = (leaked, 0, not leaked)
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
