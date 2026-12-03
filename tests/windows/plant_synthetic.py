#!/usr/bin/env python3
# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Plant a synthetic Claude Code session into a COPY of a Windows memory image.

    plant_synthetic.py SOURCE.mem OUTPUT.mem [--manifest OUTPUT.json] [--seed HEX] [--cache-path DIR]

Volatility 3 (as a library) reads SOURCE to find real kernel structures; every change is written to
OUTPUT at the file offset that backs the structure. SOURCE is never opened for writing. What is changed:

* one process becomes ``claude.exe`` (EPROCESS.ImageFileName, NUL padded; 14-character limit kept)
  and gets ``CLAUDE_CODE_ENTRYPOINT=cli`` in its PEB environment block (same block length);
* the process with the longest resident PEB command line becomes ``bash.exe``; its PPID is pointed at
  the fake claude.exe if needed; its CommandLine buffer (UTF-16LE, same Length) holds a Bash-tool
  wrapper; ``CLAUDECODE=1`` and ``CLAUDE_CODE_SESSION_ID`` go into its environment block;
* resident private (VAD) pages of the fake claude.exe receive: two transcript JSONL records (UTF-8),
  one record in UTF-16LE, a prompt-history line, an API request body with a Bash tool_use, an ANSI
  render buffer, a UTF-16LE Bash-tool spawn string and a fake (non-working) API key + accountUuid;
* a zero page outside claude.exe receives a conflicting copy of the first record (same uuid);
* three FILE_OBJECT names become ``.claude`` paths (transcript, history, credentials); the cached first
  page of the transcript file gets a JSONL record.

All strings carry the marker ``CCFV-WIN-<hex>``. A JSON manifest of what was planted, and where, is
written next to OUTPUT (or to --manifest).
"""

from __future__ import annotations

import argparse
import datetime
import json
import logging
import os
import secrets
import shutil
import sys
import uuid
from typing import Dict, List, Optional, Tuple

import volatility3.plugins
from volatility3 import framework
from volatility3.framework import automagic, constants, contexts, exceptions
from volatility3.framework import plugins as vplugins
from volatility3.framework.layers import physical
from volatility3.framework.objects import utility

PAGE = 0x1000
SKIP_NAMES = {"System", "Registry", "MemCompression", "smss.exe", "csrss.exe", "wininit.exe", "lsass.exe"}


# --------------------------------------------------------------------------------------------
# Volatility context
# --------------------------------------------------------------------------------------------


def build_context(image: str, cache: Optional[str]):
    if cache:
        os.makedirs(cache, exist_ok=True)
        constants.CACHE_PATH = cache
    logging.getLogger("volatility3").setLevel(logging.ERROR)
    framework.require_interface_version(2, 0, 0)
    framework.import_files(volatility3.plugins, True)
    ctx = contexts.Context()
    ctx.config["automagic.LayerStacker.single_location"] = "file://" + os.path.abspath(image)
    plugin = framework.list_plugins()["windows.pslist.PsList"]
    ams = automagic.choose_automagic(automagic.available(ctx), plugin)
    p = vplugins.construct_plugin(ctx, ams, plugin, "plugins", None, None)
    return p.context, p.config["kernel"]


def to_file(ctx, layer_name: str, off: int, length: int) -> List[Tuple[int, int]]:
    """[(file_offset, length)] that back ``layer_name[off:off+length]``; raises if any byte is not resident."""
    layer = ctx.layers[layer_name]
    if isinstance(layer, physical.FileLayer):
        return [(off, length)]
    out: List[Tuple[int, int]] = []
    covered = 0
    for _o, sublen, moff, mlen, mlayer in layer.mapping(off, length, ignore_errors=False):
        out.extend(to_file(ctx, mlayer, moff, mlen))
        covered += sublen
    if covered != length:
        raise exceptions.InvalidAddressException(layer_name, off, "not fully mapped")
    return out


def phys_of(ctx, layer_name: str, off: int) -> Optional[int]:
    """Physical address of a virtual address (memory layer of the kernel), or None."""
    try:
        for _o, _s, moff, _ml, _mlayer in ctx.layers[layer_name].mapping(off, 1, ignore_errors=False):
            return moff
    except exceptions.InvalidAddressException:
        return None
    return None


class Patcher:
    """Collects writes (file offset -> bytes) and applies them to the output image."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.writes: List[Tuple[int, bytes, str]] = []

    def write_virtual(self, layer_name: str, vaddr: int, data: bytes, what: str) -> List[int]:
        pos = 0
        offs = []
        for foff, n in to_file(self.ctx, layer_name, vaddr, len(data)):
            self.writes.append((foff, data[pos : pos + n], what))
            offs.append(foff)
            pos += n
        return offs

    def apply(self, path: str) -> None:
        with open(path, "r+b") as f:
            for foff, data, _what in self.writes:
                f.seek(foff)
                f.write(data)


# --------------------------------------------------------------------------------------------
# Selection
# --------------------------------------------------------------------------------------------


def name_of(proc) -> str:
    return utility.array_to_string(proc.ImageFileName)


def resident_private_pages(ctx, proc, limit: int = 4096, max_vad: int = 64 << 20) -> List[int]:
    """Virtual addresses of resident 4 KiB pages in private, non-image VADs (at most ``max_vad`` bytes).

    Every page is checked with a single-page translation: volatility3 2.28.2 reads some PTEs of huge
    reserved regions as 1 GiB pages, which gives bogus physical addresses, and a physical page that the
    process maps at two addresses would not be a clean test either."""
    from volatility3.plugins.windows import claudecode as wcc  # the plugin's own VAD helpers

    layer_name = proc.add_process_layer()
    layer = ctx.layers[layer_name]
    by_phys: Dict[int, List[int]] = {}
    for start, size in wcc.vad_sections(proc, include_image=False, private_only=True):
        if size > max_vad:
            continue
        for o, sublen, _m, _ml, mlayer in layer.mapping(start, size, ignore_errors=True):
            if mlayer != layer.config["memory_layer"]:
                continue
            for p in range(o & ~(PAGE - 1), o + sublen, PAGE):
                if p < o:
                    continue
                try:
                    phys, psize, _l = layer._translate(p)
                except exceptions.InvalidAddressException:
                    continue
                if psize != PAGE:
                    continue
                by_phys.setdefault(phys & ~(PAGE - 1), []).append(p)
        if len(by_phys) >= limit:
            break
    return sorted(v[0] for v in by_phys.values() if len(v) == 1)


def cmdline_info(ctx, proc):
    """(text, buffer vaddr, Length in bytes, layer) of the PEB command line, or None if not resident."""
    try:
        layer_name = proc.add_process_layer()
        us = proc.get_peb().ProcessParameters.CommandLine
        n = int(us.Length)
        buf = int(us.Buffer)
        if n < 2 or not buf:
            return None
        to_file(ctx, layer_name, buf, n)
        text = ctx.layers[layer_name].read(buf, n).decode("utf-16-le")
        return text, buf, n, layer_name
    except (exceptions.InvalidAddressException, UnicodeDecodeError, AttributeError, TypeError):
        return None


def env_info(ctx, proc):
    """(block vaddr, size, layer, entries [(start_byte, text)]) of the PEB environment, or None."""
    try:
        layer_name = proc.add_process_layer()
        params = proc.get_peb().ProcessParameters
        block = int(params.Environment)
        size = int(params.EnvironmentSize)
        if not block or size <= 0 or size > 1 << 20:
            return None
        data = ctx.layers[layer_name].read(block, size)
        to_file(ctx, layer_name, block, size)
    except (exceptions.InvalidAddressException, AttributeError, TypeError):
        return None
    entries = []
    pos = 0
    while pos + 2 <= len(data):
        end = pos
        while end + 2 <= len(data) and data[end : end + 2] != b"\x00\x00":
            end += 2
        if end == pos:
            break
        entries.append((pos, data[pos:end].decode("utf-16-le", "replace")))
        pos = end + 2
    return block, size, layer_name, entries


def env_patch(entries, new_vars: List[str]) -> Optional[Tuple[int, bytes, str]]:
    """Replace the longest entry with ``new_vars`` + a filler variable of the same total length."""
    if not entries:
        return None
    start, text = max(entries, key=lambda e: len(e[1]))
    need = sum(len(v) + 1 for v in new_vars) + len("_CCFV_PAD=") + 1
    if len(text) < need:
        return None
    pad = len(text) - (need - 1)
    new = "\x00".join(new_vars) + "\x00_CCFV_PAD=" + "x" * pad
    assert len(new) == len(text)
    return start, new.encode("utf-16-le"), text.split("=", 1)[0]


def zero_page(path: str, exclude: set, size: int, start_at: int = 0x10000000) -> int:
    """File offset of an all-zero page (free memory) not in ``exclude``."""
    zero = bytes(PAGE)
    with open(path, "rb") as f:
        off = start_at
        while off + PAGE <= size:
            f.seek(off)
            if f.read(PAGE) == zero and off not in exclude:
                return off
            off += PAGE
    raise RuntimeError("no zero page found")


# --------------------------------------------------------------------------------------------
# Content
# --------------------------------------------------------------------------------------------


def compact(o) -> str:
    return json.dumps(o, separators=(",", ":"), ensure_ascii=False)


def make_content(marker: str) -> Dict[str, object]:
    sess = str(uuid.uuid4())
    u = [str(uuid.uuid4()) for _ in range(4)]
    acct = str(uuid.uuid4())
    tool1 = "toolu_01CCFVWIN" + secrets.token_hex(6)
    tool2 = "toolu_01CCFVWIN" + secrets.token_hex(6)
    base = datetime.datetime(2026, 12, 1, 10, 0, 0, tzinfo=datetime.timezone.utc)

    def ts(i: int) -> str:
        return (base + datetime.timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    cwd = "C:\\Users\\x\\work"
    common = {
        "isSidechain": False,
        "userType": "external",
        "cwd": cwd,
        "sessionId": sess,
        "version": "2.1.335",
    }

    def rec(uid, parent, rtype, content, i):
        return {
            "parentUuid": parent,
            **common,
            "type": rtype,
            "message": {"role": rtype, "content": content},
            "uuid": uid,
            "timestamp": ts(i),
        }

    rec1 = rec(u[0], None, "user", f"{marker} first prompt: list the files in my work folder", 0)
    rec1_forged = rec(u[0], None, "user", f"{marker} FORGED variant of the first prompt", 0)
    live_cmd = f"echo {marker}-live"
    tool_cmd = f"dir C:\\Users\\x\\work && echo {marker}-tool"
    rec2 = rec(
        u[1],
        u[0],
        "assistant",
        [
            {"type": "text", "text": f"{marker} I will list the folder."},
            {
                "type": "tool_use",
                "id": tool1,
                "name": "Bash",
                "input": {"command": tool_cmd, "description": "List"},
            },
        ],
        1,
    )
    rec3 = rec(
        u[2],
        u[1],
        "user",
        [
            {"type": "tool_result", "tool_use_id": tool1, "content": f"{marker} utf16 tool result"},
        ],
        2,
    )
    rec4 = rec(u[3], u[2], "assistant", f"{marker} record from the cached transcript file", 3)
    history_text = f"{marker} typed history prompt"
    history = {
        "display": history_text,
        "pastedContents": {},
        "timestamp": int(base.timestamp() * 1000) + 5000,
        "project": cwd,
        "sessionId": sess,
    }
    api_cmd = f"git status && echo {marker}-api"
    api = {
        "model": "claude-opus-4-5",
        "max_tokens": 32000,
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": history_text}]},
            {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": f"{marker} I will check the repository."},
                    {
                        "type": "tool_use",
                        "id": tool2,
                        "name": "Bash",
                        "input": {"command": api_cmd, "description": "Status"},
                    },
                ],
            },
        ],
    }
    screen_lines = [f"\u276f {marker} screen prompt line", f"\u25cf {marker} screen answer line"]
    screen = (
        "\x1b[2K\x1b[1G" + screen_lines[0] + "\x1b[1E\x1b[38;2;255;255;255m" + screen_lines[1] + "\x1b[0m"
    )
    spawn_cmd = f"echo {marker}-spawn16"
    spawn16 = (
        '"C:\\Program Files\\Git\\bin\\bash.exe" -c "source /c/Users/x/.claude/shell-snapshots/'
        "snapshot-bash-1764790000000-abc123.sh 2>/dev/null || true && eval '"
        + spawn_cmd
        + "' < /dev/null && pwd -P >| /c/Users/x/AppData/Local/Temp/claude-5e6f-cwd\""
    )
    fake_key = "sk-ant-api03-" + ("CCFVFAKE" * 12)  # obviously fake, never a working key
    secret_blob = compact(
        {
            "oauthAccount": {"accountUuid": acct, "emailAddress": "ccfv@example.invalid"},
            "primaryApiKey": fake_key,
        }
    )
    live_wrappers = [
        (
            '"C:\\Program Files\\Git\\bin\\bash.exe" -c "source /c/Users/x/.claude/shell-snapshots/snapshot-bash-'
            "1764790000000-abc123.sh 2>/dev/null || true && shopt -u extglob 2>/dev/null || true && eval '"
            + live_cmd
            + "' < /dev/null && pwd -P >| /c/Users/x/AppData/Local/Temp/claude-1a2b-cwd\""
        ),
        "bash -c \"eval '" + live_cmd + "' < /dev/null && pwd -P >| /tmp/claude-1a2b-cwd\"",
    ]
    return {
        "marker": marker,
        "session": sess,
        "uuids": u,
        "account": acct,
        "tool_ids": [tool1, tool2],
        "rec1": compact(rec1),
        "rec1_forged": compact(rec1_forged),
        "rec2": compact(rec2),
        "rec3": compact(rec3),
        "rec4": compact(rec4),
        "history": compact(history),
        "history_text": history_text,
        "api": compact(api),
        "screen": screen,
        "screen_lines": screen_lines,
        "spawn16": spawn16,
        "spawn_cmd": spawn_cmd,
        "secret_blob": secret_blob,
        "fake_key": fake_key,
        "live_cmd": live_cmd,
        "tool_cmd": tool_cmd,
        "api_cmd": api_cmd,
        "live_wrappers": live_wrappers,
        "cwd": cwd,
    }


# --------------------------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------------------------


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("source")
    ap.add_argument("output")
    ap.add_argument("--manifest")
    ap.add_argument("--seed", help="marker hex (default: random)")
    ap.add_argument("--cache-path", default=os.environ.get("VOL_CACHE"))
    ap.add_argument("--claude-pid", type=int)
    ap.add_argument("--child-pid", type=int)
    a = ap.parse_args(argv)
    src, out = os.path.abspath(a.source), os.path.abspath(a.output)
    if src == out:
        ap.error("output must differ from source")
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "plugins"))
    constants.PLUGINS_PATH.insert(
        0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "plugins")
    )
    marker = "CCFV-WIN-" + (a.seed or secrets.token_hex(4))
    c = make_content(marker)

    ctx, kernel_name = build_context(src, a.cache_path)
    kernel = ctx.modules[kernel_name]
    from volatility3.plugins.windows import filescan, pslist

    procs = list(pslist.PsList.list_processes(ctx, kernel_name))
    info = {}
    for p in procs:
        try:
            pid = int(p.UniqueProcessId)
            info[pid] = {
                "proc": p,
                "name": name_of(p),
                "ppid": int(p.InheritedFromUniqueProcessId),
                "ctime": p.get_create_time().timestamp(),
                "exited": bool(p.ExitTime.QuadPart),
            }
        except Exception:  # noqa: BLE001
            continue

    # child: longest resident command line (live process)
    if a.child_pid:
        child = a.child_pid
        cl = cmdline_info(ctx, info[child]["proc"])
    else:
        best = None
        for pid, d in info.items():
            if d["exited"] or d["name"] in SKIP_NAMES - {"csrss.exe"}:
                continue
            cl_ = cmdline_info(ctx, d["proc"])
            if cl_ and (best is None or cl_[2] > best[1][2]):
                best = (pid, cl_)
        if best is None:
            raise SystemExit("no process with a resident command line")
        child, cl = best
    if cl is None:
        raise SystemExit(f"command line of pid {child} not resident")
    text, cl_buf, cl_len, cl_layer = cl
    wrapper = next((w for w in c["live_wrappers"] if len(w) * 2 <= cl_len), None)
    if wrapper is None:
        raise SystemExit(f"command line of pid {child} too short ({cl_len // 2} chars)")
    wrapper = wrapper + " " * (cl_len // 2 - len(wrapper))

    # claude: created before the child, most resident private pages
    if a.claude_pid:
        claude = a.claude_pid
        pages = resident_private_pages(ctx, info[claude]["proc"])
    else:
        cands = []
        for pid, d in info.items():
            if pid == child or d["exited"] or d["name"] in SKIP_NAMES or d["ctime"] > info[child]["ctime"]:
                continue
            try:
                pg = resident_private_pages(ctx, d["proc"], limit=512)
            except Exception:  # noqa: BLE001
                continue
            ei = env_info(ctx, d["proc"]) if len(pg) >= 64 else None
            if ei and env_patch(ei[3], ["CLAUDE_CODE_ENTRYPOINT=cli"]):
                cands.append((pid == info[child]["ppid"], len(pg), pid, pg))
        if not cands:
            raise SystemExit("no candidate for claude.exe")
        cands.sort(reverse=True)
        _, _, claude, pages = cands[0]
    cproc = info[claude]["proc"]
    clayer = cproc.add_process_layer()
    # pick pages away from the start of their region (less likely to be allocator metadata)
    pages = pages[len(pages) // 3 :]
    if len(pages) < 16:
        raise SystemExit(f"pid {claude} has too few resident private pages")

    pt = Patcher(ctx)
    manifest: Dict[str, object] = {
        "source": src,
        "output": out,
        "marker": marker,
        "session": c["session"],
        "uuids": c["uuids"],
        "account": c["account"],
        "tool_ids": c["tool_ids"],
        "history_text": c["history_text"],
        "screen_lines": c["screen_lines"],
        "commands": {
            "live": c["live_cmd"],
            "tool_use": c["tool_cmd"],
            "api": c["api_cmd"],
            "spawn16": c["spawn_cmd"],
        },
        "fake_secret_sha256_12": None,
        "planted": [],
        "claude": {"pid": claude, "old_name": info[claude]["name"], "eprocess": hex(cproc.vol.offset)},
        "child": {
            "pid": child,
            "old_name": info[child]["name"],
            "old_ppid": info[child]["ppid"],
            "eprocess": hex(info[child]["proc"].vol.offset),
            "old_cmdline": text,
        },
    }
    from volatility3.plugins import claudecode_core as core

    manifest["fake_secret_sha256_12"] = core.hash12(c["fake_key"])

    # 1. names, PPID, command line
    def set_name(proc, new: str, what: str):
        field = proc.ImageFileName
        n = field.vol.count if hasattr(field.vol, "count") else 15
        data = new.encode("ascii")[: n - 1].ljust(n, b"\x00")
        pt.write_virtual(kernel.layer_name, field.vol.offset, data, what)

    set_name(cproc, "claude.exe", "claude ImageFileName")
    cpr = info[child]["proc"]
    set_name(cpr, "bash.exe", "child ImageFileName")
    if info[child]["ppid"] != claude:
        f = cpr.InheritedFromUniqueProcessId
        pt.write_virtual(kernel.layer_name, f.vol.offset, claude.to_bytes(f.vol.size, "little"), "child PPID")
        manifest["child"]["ppid_patched"] = True
    pt.write_virtual(cl_layer, cl_buf, wrapper.encode("utf-16-le"), "child CommandLine")
    manifest["child"]["new_cmdline"] = wrapper.rstrip()

    # 2. environment blocks
    for _pid, proc, new_vars, key in (
        (claude, cproc, ["CLAUDE_CODE_ENTRYPOINT=cli"], "claude"),
        (child, cpr, ["CLAUDECODE=1", f"CLAUDE_CODE_SESSION_ID={c['session']}"], "child"),
    ):
        ei = env_info(ctx, proc)
        patch = env_patch(ei[3], new_vars) if ei else None
        if patch:
            start, data, replaced = patch
            pt.write_virtual(ei[2], ei[0] + start, data, f"{key} environment")
            manifest[key]["env_planted"] = new_vars
            manifest[key]["env_replaced"] = replaced
        else:
            manifest[key]["env_planted"] = []

    # 3. claude private pages
    items = [
        ("transcript rec1 utf-8", c["rec1"].encode()),
        ("transcript rec2 utf-8 (Bash tool_use)", c["rec2"].encode()),
        ("transcript rec3 utf-16le", c["rec3"].encode("utf-16-le")),
        ("prompt history line", c["history"].encode()),
        ("API request body with Bash tool_use", c["api"].encode()),
        ("ANSI render buffer", c["screen"].encode()),
        ("Bash-tool spawn string utf-16le", c["spawn16"].encode("utf-16-le")),
        ("fake API key + accountUuid", c["secret_blob"].encode()),
    ]
    claude_phys = set()
    step = max(1, len(pages) // (len(items) + 1))
    for i, (what, data) in enumerate(items):
        va = pages[(i + 1) * step - 1]
        body = (b"\x00" * 0x40 + data + b"\x00" * 0x40)[:PAGE]
        assert len(data) + 0x80 <= PAGE, what
        offs = pt.write_virtual(clayer, va, body.ljust(0x80 + len(data), b"\x00"), what)
        claude_phys.update(o & ~(PAGE - 1) for o in offs)
        manifest["planted"].append(
            {"what": what, "pid": claude, "va": hex(va + 0x40), "file_offset": hex(offs[0] + 0x40)}
        )

    # 4. conflicting copy of rec1 in a zero page outside claude.exe
    size = os.path.getsize(src)
    zp = zero_page(src, claude_phys, size)
    forged = c["rec1_forged"].encode()
    pt.writes.append((zp + 0x80, forged, "forged rec1 (conflict)"))
    manifest["planted"].append(
        {
            "what": "forged rec1 (conflict) in a zero page",
            "phys": hex(zp + 0x80),
            "file_offset": hex(zp + 0x80),
        }
    )

    # 5. FILE_OBJECT names (+ cached page of the transcript)
    targets = [
        ("transcript", f"\\Users\\x\\.claude\\projects\\C--Users-x-work\\{c['session']}.jsonl", True),
        ("prompt-history", "\\Users\\x\\.claude\\history.jsonl", False),
        ("credentials", "\\Users\\x\\.claude\\.credentials.json", False),
    ]
    used = set()
    files_planted = []
    mem_layer = ctx.layers[kernel.layer_name].config["memory_layer"]
    fobjs = []
    for fobj in filescan.FileScan.scan_files(ctx, kernel_name):
        try:
            us = fobj.FileName
            if int(us.MaximumLength) < 2 or not int(us.Buffer):
                continue
            name = us.String
            fobjs.append((fobj, int(us.MaximumLength), str(name)))
        except (exceptions.InvalidAddressException, UnicodeDecodeError, TypeError, AttributeError):
            continue
    for kind, path, want_cache in targets:
        need = len(path) * 2
        chosen = None
        for fobj, maxlen, name in fobjs:
            if fobj.vol.offset in used or maxlen < need or "\\.claude" in name.lower():
                continue
            try:
                to_file(ctx, kernel.layer_name, int(fobj.FileName.Buffer), need)
            except exceptions.InvalidAddressException:
                continue
            page0 = None
            if want_cache:
                try:
                    ca = fobj.SectionObjectPointer.DataSectionObject.dereference().cast("_CONTROL_AREA")
                    if not ca.is_valid():
                        continue
                    for moff, foff, psz in ca.get_available_pages():
                        if foff == 0 and psz >= PAGE:
                            page0 = moff
                            break
                    if fobj.SectionObjectPointer.SharedCacheMap:
                        continue  # keep it simple: only files cached through the data section
                except (exceptions.InvalidAddressException, AttributeError):
                    continue
                if page0 is None or page0 in claude_phys:
                    continue
            chosen = (fobj, name, page0)
            break
        if chosen is None:
            files_planted.append({"kind": kind, "path": path, "planted": False})
            continue
        fobj, old, page0 = chosen
        used.add(fobj.vol.offset)
        us = fobj.FileName
        pt.write_virtual(
            kernel.layer_name, int(us.Buffer), path.encode("utf-16-le"), f"FILE_OBJECT name {kind}"
        )
        pt.write_virtual(
            kernel.layer_name, us.Length.vol.offset, need.to_bytes(2, "little"), "FILE_OBJECT name length"
        )
        entry = {
            "kind": kind,
            "path": path,
            "planted": True,
            "file_object": hex(fobj.vol.offset),
            "old_name": old,
        }
        if page0 is not None:
            data = (c["rec4"] + "\n").encode()
            pt.writes.append(
                (to_file(ctx, mem_layer, page0, 1)[0][0], data.ljust(PAGE, b"\x00"), "cached transcript page")
            )
            entry["cached_page_phys"] = hex(page0)
            entry["cached_record_uuid"] = c["uuids"][3]
        files_planted.append(entry)
    manifest["files"] = files_planted

    # 6. write the copy
    shutil.copyfile(src, out)
    os.chmod(out, 0o644)
    pt.apply(out)
    manifest["writes"] = [{"file_offset": hex(o), "length": len(d), "what": w} for o, d, w in pt.writes]
    mpath = a.manifest or os.path.splitext(out)[0] + ".manifest.json"
    with open(mpath, "w") as f:
        json.dump(manifest, f, indent=1)
    print(
        f"planted {marker}: claude pid {claude} ({info[claude]['name']}), child pid {child} "
        f"({info[child]['name']}), {len(pt.writes)} writes; manifest {mpath}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
