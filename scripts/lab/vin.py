#!/usr/bin/env python3
"""Host-side virtual input for the ccfv-ubuntu guest (QMP input-send-event via virsh). No in-guest agent.

vin.py shot OUT.png            screenshot
vin.py type 'text'             type text (US layout)
vin.py typefile PATH           type the contents of a file (e.g. a password) without echoing it
vin.py key ctrl-alt-t          key combo (qcode names joined by '-')
vin.py click X Y [right]       click at screen pixel (1280x800 assumed unless --res WxH)
vin.py wait SECONDS
"""

import json, os, subprocess, sys, time

DOM = os.environ.get("CCFV_DOM", "ccfv-ubuntu")
RES = (1280, 800)


def qmp(cmd, args=None):
    msg = {"execute": cmd}
    if args:
        msg["arguments"] = args
    r = subprocess.run(
        ["virsh", "-c", "qemu:///system", "qemu-monitor-command", DOM, json.dumps(msg)],
        capture_output=True,
        text=True,
    )
    if r.returncode or '"error"' in r.stdout:
        sys.exit(f"QMP error: {r.stdout.strip()} {r.stderr.strip()}")
    return r.stdout


def kev(qcodes, down):
    return [{"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": q}}} for q in qcodes]


def combo(qcodes):
    qmp("input-send-event", {"events": kev(qcodes, True)})
    time.sleep(0.03)
    qmp("input-send-event", {"events": kev(list(reversed(qcodes)), False)})
    time.sleep(0.03)


SHIFTED = {
    "!": "1",
    "@": "2",
    "#": "3",
    "$": "4",
    "%": "5",
    "^": "6",
    "&": "7",
    "*": "8",
    "(": "9",
    ")": "0",
    "_": "minus",
    "+": "equal",
    "{": "bracket_left",
    "}": "bracket_right",
    "|": "backslash",
    ":": "semicolon",
    '"': "apostrophe",
    "<": "comma",
    ">": "dot",
    "?": "slash",
    "~": "grave_accent",
}
PLAIN = {
    " ": "spc",
    "\n": "ret",
    "\t": "tab",
    "-": "minus",
    "=": "equal",
    "[": "bracket_left",
    "]": "bracket_right",
    "\\": "backslash",
    ";": "semicolon",
    "'": "apostrophe",
    ",": "comma",
    ".": "dot",
    "/": "slash",
    "`": "grave_accent",
}


def type_text(s):
    for ch in s:
        if ch.isascii() and ch.isalpha():
            combo(["shift", ch.lower()] if ch.isupper() else [ch])
        elif ch.isdigit():
            combo([ch])
        elif ch in PLAIN:
            combo([PLAIN[ch]])
        elif ch in SHIFTED:
            combo(["shift", SHIFTED[ch]])
        else:
            sys.exit(f"untypeable char {ch!r}")


def click(x, y, btn="left"):
    ax, ay = int(x * 32767 / (RES[0] - 1)), int(y * 32767 / (RES[1] - 1))
    qmp(
        "input-send-event",
        {
            "events": [
                {"type": "abs", "data": {"axis": "x", "value": ax}},
                {"type": "abs", "data": {"axis": "y", "value": ay}},
            ]
        },
    )
    time.sleep(0.1)
    for d in (True, False):
        qmp("input-send-event", {"events": [{"type": "btn", "data": {"down": d, "button": btn}}]})
        time.sleep(0.05)


def main(a):
    global RES
    if a[:1] == ["--res"]:
        w, h = a[1].split("x")
        RES = (int(w), int(h))
        a = a[2:]
    op = a[0]
    if op == "shot":
        subprocess.run(
            ["virsh", "-c", "qemu:///system", "screenshot", DOM, "--file", a[1]],
            check=True,
            capture_output=True,
        )
    elif op == "type":
        type_text(a[1])
    elif op == "typefile":
        type_text(open(a[1]).read().rstrip("\n"))
    elif op == "key":
        combo(a[1].split("-"))
    elif op == "click":
        click(int(a[1]), int(a[2]), a[3] if len(a) > 3 else "left")
    elif op == "wait":
        time.sleep(float(a[1]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
