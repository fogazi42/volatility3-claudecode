#!/usr/bin/env python3
# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Run every claudecode plugin on one memory image and save the results in one folder.

    python run_all.py MEMORY_IMAGE [--os windows|linux] [--symbols DIR] [--out FOLDER] [--quick]

Works on Windows, macOS and Linux (needs Python 3.8+ and `pip install volatility3==2.28.2`).
Everything written is already redacted by the plugins. Send the output folder back as it is.
"""

from __future__ import annotations

import argparse
import datetime
import os
import platform
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGINS = os.path.abspath(os.path.join(HERE, "..", "plugins"))

# (name, plugin, options). --physical scans all of RAM: slower but finds what was freed.
RUNS = [
    ("1-Sessions", "Sessions", []),
    ("2-Prompts", "Prompts", ["--physical"]),
    ("3-Commands", "Commands", ["--physical"]),
    ("4-Files", "Files", []),
    ("5-Transcript", "Transcript", ["--physical"]),
    ("6-Screen", "Screen", ["--physical"]),
]
QUICK = {"--physical"}


def vol_command():
    exe = shutil.which("vol") or shutil.which("vol.exe")
    if exe:
        return [exe]
    return [sys.executable, "-c", "import sys; from volatility3.cli import main; sys.exit(main())"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", help="memory image (.raw, .mem, .dmp, .vmem, .lime, .elf)")
    ap.add_argument("--os", choices=("windows", "linux"), default="windows")
    ap.add_argument("--symbols", help="Linux only: folder with the kernel's ISF symbols")
    ap.add_argument("--out", help="output folder (default: claudecode-results-<date>)")
    ap.add_argument("--quick", action="store_true", help="skip the slow all-of-RAM (--physical) scans")
    a = ap.parse_args()
    if not os.path.isfile(a.image):
        print(f"cannot find the image: {a.image}")
        return 2
    out = a.out or "claudecode-results-" + datetime.datetime.now().strftime("%Y%m%d-%H%M")
    os.makedirs(out, exist_ok=True)
    base = vol_command() + ["-q", "-p", PLUGINS, "-f", a.image]
    if a.symbols:
        base[len(vol_command()) + 1 : len(vol_command()) + 1] = ["-s", a.symbols]
    summary = [
        f"image: {os.path.basename(a.image)} ({os.path.getsize(a.image) / 2**30:.1f} GiB)",
        f"os: {a.os}   host: {platform.system()} {platform.release()}   python: {platform.python_version()}",
        f"started: {datetime.datetime.now().isoformat(timespec='seconds')}",
        "",
    ]
    print("\n".join(summary))
    for name, plugin, opts in RUNS:
        if a.quick:
            opts = [o for o in opts if o not in QUICK]
        cmd = base + [f"{a.os}.claudecode.{plugin}"] + opts
        print(f"running {plugin} {' '.join(opts)} ...", flush=True)
        t0 = time.time()
        with open(os.path.join(out, name + ".txt"), "w", encoding="utf-8") as fo, open(
            os.path.join(out, name + ".log"), "w", encoding="utf-8"
        ) as fe:
            rc = subprocess.call(cmd, stdout=fo, stderr=fe)
        secs = time.time() - t0
        with open(os.path.join(out, name + ".txt"), encoding="utf-8", errors="replace") as f:
            rows = max(0, sum(1 for line in f if line.strip()) - 2)
        line = f"{plugin:<11} rc={rc}  rows={rows:<6} {secs:6.0f} s"
        print("   " + line)
        summary.append(line)
    summary.append("")
    summary.append("rc=0 means the plugin ran. rows=0 is normal if Claude Code was not running and left nothing.")
    with open(os.path.join(out, "SUMMARY.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(summary) + "\n")
    print(f"\nDone. Results are in: {os.path.abspath(out)}")
    print("Please send that whole folder back (it is already redacted).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
