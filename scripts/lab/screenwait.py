#!/usr/bin/env python3
"""screenwait.py X0 Y0 X1 Y1 [timeout_s]: block until the screen region differs from now (host screenshots only)."""

import hashlib
import io
import subprocess
import sys
import time

from PIL import Image


def crop():
    png = subprocess.run(
        ["virsh", "-c", "qemu:///system", "screenshot", "ccfv-ubuntu", "--file", "/dev/stdout"],
        capture_output=True,
    ).stdout
    im = Image.open(io.BytesIO(png)).convert("L").crop(tuple(map(int, sys.argv[1:5])))
    return hashlib.sha256(im.tobytes()).hexdigest()


ref = crop()
t0 = time.time()
to = float(sys.argv[5]) if len(sys.argv) > 5 else 3600
while time.time() - t0 < to:
    time.sleep(10)
    if crop() != ref:
        print(f"region changed after {time.time()-t0:.0f}s")
        sys.exit(0)
print("timeout")
sys.exit(1)
