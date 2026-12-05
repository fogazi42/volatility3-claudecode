# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Volatility 3 plugins for Claude Code (Anthropic's agentic coding CLI) on Linux.

* ``claudecode.Sessions``   - one row per running Claude Code process: identity, project, session
  IDs, account presence and secret inventory (counts and hash prefixes only).
* ``claudecode.Prompts``    - what the user typed and what Claude answered, wrote and ran.
* ``claudecode.Commands``   - shell commands run by the agent's Bash tool.
* ``claudecode.Transcript`` - transcript records (JSONL), ordered by the ``parentUuid`` chain, with
  conflicting copies shown.
* ``claudecode.Screen``     - the conversation as rendered on Claude's terminal UI.
* ``claudecode.Files``      - Claude Code files known to the kernel, incl. what survives a purge.

All output is redacted (best effort, see ``claudecode_core.Redactor``): tokens, keys, account ids and
e-mail addresses are replaced by ``[REDACTED:<kind>:<sha256[:12]>]``. There is no option that prints them.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import logging
import os
import re
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import scanners
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols import linux
from volatility3.plugins import claudecode_core as core
from volatility3.plugins.linux import envars, pagecache, pslist, psscan

vollog = logging.getLogger(__name__)

_VERSION_DIR = re.compile(r"/claude/versions/(\d+\.\d+\.\d+)")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_SESSION_IN_PATH = re.compile(r"/\.claude/projects/[^/]+/(" + _UUID + r")\.jsonl")
_TMP_CWD = re.compile(r"/tmp/claude-[0-9a-f]{4}-cwd")
MAX_ARGV = 256 * 1024


# --------------------------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------------------------


def boot_time_utc(context, kernel_name: str) -> Optional[datetime.datetime]:
    """Wall-clock boot time. Uses tk_core (kernels 3.17-6.x, as volatility3 does) and falls back to
    timekeeper_data[0] (kernel 7.0 renamed tk_core to an array of tk_data; volatility3 2.28.2 raises
    'Unsupported' there)."""
    vmlinux = context.modules[kernel_name]
    try:
        if vmlinux.has_symbol("tk_core"):
            tk = vmlinux.object_from_symbol("tk_core").timekeeper
        elif vmlinux.has_symbol("timekeeper_data"):
            tk = vmlinux.object_from_symbol("timekeeper_data")[0].timekeeper
        else:
            return None
        ns = int(tk.offs_real) - int(tk.offs_boot)
    except (exceptions.InvalidAddressException, AttributeError):
        return None
    return datetime.datetime.fromtimestamp(ns / 1e9, tz=datetime.timezone.utc)


def task_start_utc(context, kernel_name: str, task) -> Optional[str]:
    """Task start time in UTC (seconds precision, like ps)."""
    try:
        return str(task.get_create_time())
    except Exception:  # volatility3 2.28.2: VolatilityException('Unsupported') on kernel 7.0
        pass
    bt = boot_time_utc(context, kernel_name)
    if bt is None or not task.has_member("start_boottime"):
        return None
    t = bt + datetime.timedelta(microseconds=int(task.start_boottime) // 1000)
    return t.replace(microsecond=0).isoformat()


_ACCOUNT_RE = re.compile(r'accountUuid"?\s*[:=]\s*"(' + _UUID + r')"')


def account_ids(context, layer_name: str, sections, read) -> set:
    """sha256[:12] of every accountUuid value in a process (UTF-8 and UTF-16LE)."""
    found = set()
    pats = [b"accountUuid", "accountUuid".encode("utf-16-le")]
    scanner = scanners.MultiStringScanner(pats)
    for off, pat in context.layers[layer_name].scan(context=context, scanner=scanner, sections=sections):
        raw = read(off, 160)
        txt = raw.decode("utf-16-le", "ignore") if pat != pats[0] else raw.decode("latin-1")
        m = _ACCOUNT_RE.match(txt)
        if m:
            found.add(core.hash12(m.group(1)))
    return found


def page_index(page) -> int:
    """page->index; kernel 7.0 renamed it to __folio_index (volatility3 2.28.2 expects .index)."""
    for name in ("index", "__folio_index"):
        try:
            return int(getattr(page, name))
        except AttributeError:
            continue
    raise AttributeError("struct page has neither index nor __folio_index")


def cached_file_pages(context, kernel_name: str, inode) -> Iterator[Tuple[int, int]]:
    """Yield (page_index, physical_address) for every cached page of ``inode``.

    Folio-aware XArray walk. Kernel 7.0 caches ext4 files in large folios: one slot holds the folio
    (struct page of its head) and the next 2^order-1 slots hold *sibling* entries
    (xa_mk_internal(offset)). volatility3 2.28.2's walker treats a sibling as a page pointer and aborts
    ("Invalid cached page address at 0x8"). Here siblings extend the folio and pages of a folio are
    physically contiguous, so page k of a folio is head_paddr + k * PAGE_SIZE.
    """
    vmlinux = context.modules[kernel_name]
    vlayer = context.layers[vmlinux.layer_name]
    psz = vlayer.page_size
    nslots = vmlinux.get_type("xa_node").child_template("slots").count
    head = int(inode.i_mapping.dereference().i_pages.xa_head)

    def is_internal(e: int) -> bool:
        return (e & 3) == 2

    def is_node(e: int) -> bool:
        return is_internal(e) and e > 4096

    def is_sibling(e: int) -> bool:
        return is_internal(e) and e < ((nslots - 1) << 2) + 2 + 1

    def leaf(entry: int, index: int, span: int):
        if entry == 0 or entry & 1 or is_internal(entry):  # empty, value/shadow, retry/zero
            return
        try:
            page = vmlinux.object("page", offset=entry, absolute=True)
            base = int(page.to_paddr())
        except exceptions.InvalidAddressException:
            return
        for k in range(span):
            yield index + k, base + k * psz

    def walk(entry: int, index: int, span: int, depth: int = 0):
        if depth > 8:
            return
        if is_node(entry):
            try:
                node = vmlinux.object("xa_node", offset=entry & ~3, absolute=True)
                shift = int(node.shift)
                slots = [int(node.slots[i]) for i in range(nslots)]
            except exceptions.InvalidAddressException:
                return
            siblings = {}
            for sl in slots:
                if is_sibling(sl):
                    canon = sl >> 2
                    siblings[canon] = siblings.get(canon, 0) + 1
            for off, sl in enumerate(slots):
                if sl == 0 or is_sibling(sl):
                    continue
                sub_span = (1 + siblings.get(off, 0)) << shift
                if is_node(sl):
                    yield from walk(sl, index + (off << shift), 1 << shift, depth + 1)
                else:
                    yield from leaf(sl, index + (off << shift), sub_span)
        else:
            yield from leaf(entry, index, span)

    yield from walk(head, 0, 1)


def read_cached_file(context, kernel_name: str, inode) -> Optional[Tuple[bytes, Dict[int, int]]]:
    """Rebuild the cached part of a regular file from the page cache.

    Missing pages are zero-filled; the result is cut to i_size. Returns (content, {page_index: paddr})
    or None if nothing is cached."""
    vmlinux = context.modules[kernel_name]
    vlayer = context.layers[vmlinux.layer_name]
    play = context.layers[vlayer.config["memory_layer"]]
    try:
        if not inode.is_reg:
            return None
        size_i = int(inode.i_size)
        cached = sorted(cached_file_pages(context, kernel_name, inode))
    except exceptions.InvalidAddressException:
        return None
    if not cached:
        return None
    psz = vlayer.page_size
    last = min(cached[-1][0], max(0, (size_i - 1) // psz)) if size_i else cached[-1][0]
    buf = bytearray((last + 1) * psz)
    pas: Dict[int, int] = {}
    for idx, pa in cached:
        if idx > last:
            continue
        try:
            buf[idx * psz : (idx + 1) * psz] = play.read(pa, psz, pad=True)
            pas[idx] = pa
        except exceptions.InvalidAddressException:
            continue
    if size_i:
        del buf[size_i:]
    return bytes(buf), pas


def claude_session_registry(context, kernel_name: str) -> Dict[int, dict]:
    """pid -> parsed ~/.claude/sessions/<pid>.json (Claude Code's live-session registry) from the
    page cache. Only non-secret fields are kept."""
    keep = ("pid", "sessionId", "cwd", "startedAt", "version", "kind", "entrypoint", "status", "name")
    out: Dict[int, dict] = {}
    for ino in safe_inodes(context, kernel_name):
        path = ino.path or ""
        m = re.search(r"/\.claude/sessions/(\d+)\.json$", path)
        if not m:
            continue
        got = read_cached_file(context, kernel_name, ino.inode)
        if not got:
            continue
        try:
            obj = json.loads(got[0].rstrip(b"\x00").decode("utf-8"))
        except ValueError:
            continue
        if isinstance(obj, dict):
            out[int(m.group(1))] = {k: obj.get(k) for k in keep if k in obj}
    return out


def safe_inodes(context, kernel_name: str):
    """pagecache.Files.get_inodes, but stop cleanly (keeping what was found) when a smeared or
    incomplete image makes the dentry walk hit an invalid address."""
    try:
        yield from pagecache.Files.get_inodes(context, kernel_name)
    except exceptions.InvalidAddressException as e:
        vollog.warning(f"page-cache inode walk stopped early (smeared/incomplete image?): {e}")


def safe_sections(task) -> List[Tuple[int, int]]:
    """task.get_process_memory_sections(), keeping the sections read before an invalid address
    (smeared mm/VMA tree in a slow live acquisition)."""
    out: List[Tuple[int, int]] = []
    try:
        for sec in task.get_process_memory_sections():
            out.append(sec)
    except (exceptions.InvalidAddressException, AttributeError) as e:
        # AttributeError: volatility3's vma.is_valid() dereferences vm_file->f_inode, which is None
        # in smeared VMAs (seen in an in-guest LiME image)
        vollog.warning(f"VMA walk of pid {int(task.pid)} stopped early after {len(out)} sections: {e!r}")
    return out


def task_cmdline(context: interfaces.context.ContextInterface, task) -> Optional[List[str]]:
    """argv of a task, read from mm->arg_start..arg_end (larger limit than linux.psaux)."""
    try:
        mm = task.mm
        if not mm:
            return None
        start, end = int(mm.arg_start), int(mm.arg_end)
        if not (0 < end - start <= MAX_ARGV):
            return None
        layer_name = task.add_process_layer()
        if layer_name is None:
            return None
        data = context.layers[layer_name].read(start, end - start)
    except exceptions.InvalidAddressException:
        return None
    return [a.decode("utf-8", "replace") for a in data.rstrip(b"\x00").split(b"\x00")]


def task_exe(context: interfaces.context.ContextInterface, task) -> Optional[str]:
    """Path of mm->exe_file, or None."""
    try:
        exe = task.mm.exe_file
        if not exe or not exe.is_readable():
            return None
        return linux.LinuxUtilities.path_for_file(context, task, exe)
    except (exceptions.InvalidAddressException, AttributeError):
        return None


def task_cwd(task) -> Optional[str]:
    """Current working directory (task->fs->pwd)."""
    try:
        fs = task.fs
        return linux.LinuxUtilities.do_get_path(
            fs.get_root_dentry(), fs.get_root_mnt(), fs.pwd.dentry, fs.pwd.mnt
        )
    except (exceptions.InvalidAddressException, AttributeError):
        return None


def task_env(context, task) -> Dict[str, str]:
    """Environment variables via linux.envars (larger area limit: Claude's env is big)."""
    try:
        return dict(envars.Envars.get_task_env_variables(context, task, env_area_max_size=1 << 20))
    except exceptions.InvalidAddressException:
        return {}


def is_claude(comm: str, exe: Optional[str], argv: Optional[List[str]]) -> bool:
    """Heuristic: native installer layout, comm, or argv[0] basename."""
    if exe and (_VERSION_DIR.search(exe) or os.path.basename(exe) == "claude"):
        return True
    if comm == "claude":
        return True
    return bool(argv) and os.path.basename(argv[0]) == "claude"


def claude_version(exe: Optional[str]) -> Optional[str]:
    m = _VERSION_DIR.search(exe or "")
    return m.group(1) if m else None


def scanned_tasks_virtual(context, kernel_name: str):
    """Tasks found by linux.psscan, re-instantiated in the kernel's virtual layer.

    psscan yields task_structs in the physical layer; process layers need the kernel layer, so the
    physical address is mapped through the direct map (page_offset_base) on x86-64."""
    vmlinux = context.modules[kernel_name]
    try:
        pob = int(vmlinux.object_from_symbol("page_offset_base"))
    except (exceptions.SymbolError, exceptions.InvalidAddressException, AttributeError):
        vollog.info("page_offset_base not available; psscan fallback disabled")
        return
    for ptask in psscan.PsScan.scan_tasks(context, kernel_name, vmlinux.layer_name):
        try:
            vtask = vmlinux.object("task_struct", offset=pob + int(ptask.vol.offset), absolute=True)
            if int(vtask.pid) == int(ptask.pid):
                yield vtask
        except exceptions.InvalidAddressException:
            continue


def iter_claude_tasks(context, kernel_name: str, pids: Optional[List[int]] = None, scan: bool = False):
    """Yield (task, comm, exe, argv) for every Claude Code process (thread-group leaders).

    Uses the task list (linux.pslist). If that finds no Claude process, or ``scan`` is set, tasks
    found by pool scanning (linux.psscan) are added - this recovers processes from images whose task
    list is smeared (e.g. a slow in-guest LiME acquisition)."""
    filt = pslist.PsList.create_pid_filter(pids)
    seen = set()

    def consider(task):
        try:
            if not task.mm or int(task.pid) != int(task.tgid) or int(task.pid) in seen:
                return None
            if filt(task):
                return None
            comm = utility.array_to_string(task.comm)
            exe = task_exe(context, task)
            argv = task_cmdline(context, task)
        except exceptions.InvalidAddressException:
            return None
        if is_claude(comm, exe, argv):
            seen.add(int(task.pid))
            return task, comm, exe, argv
        return None

    for task in pslist.PsList.list_tasks(context, kernel_name, filter_func=filt):
        r = consider(task)
        if r:
            yield r
    if seen and not scan:
        return
    vollog.info("scanning for task_structs (psscan fallback)")
    for task in scanned_tasks_virtual(context, kernel_name):
        r = consider(task)
        if r:
            yield r


def descendants(context, kernel_name: str, root_pids: Iterable[int]):
    """All tasks whose ancestry reaches one of ``root_pids``; yields (task, chain_of_pids)."""
    tasks = list(pslist.PsList.list_tasks(context, kernel_name))
    by_pid = {int(t.pid): t for t in tasks}
    roots = set(root_pids)
    for t in tasks:
        chain = [int(t.pid)]
        cur = t
        for _ in range(64):
            ppid = int(cur.get_parent_pid())
            if ppid in (0, chain[-1]):
                break
            chain.append(ppid)
            if ppid in roots:
                yield t, list(reversed(chain))
                break
            cur = by_pid.get(ppid)
            if cur is None:
                break


def scan_layer_anchors(
    context, layer_name: str, sections, progress_callback=None, anchors=None
) -> Iterator[Tuple[int, str, str]]:
    """Scan a layer with MultiStringScanner for every anchor in every encoding.

    Yields (offset, anchor_text, encoding)."""
    pats = core.anchor_patterns(anchors) if anchors else core.anchor_patterns()
    lookup = {p: (a, e) for p, a, e in pats}
    scanner = scanners.MultiStringScanner([p for p, _, _ in pats])
    layer = context.layers[layer_name]
    for offset, pattern in layer.scan(
        context=context, scanner=scanner, sections=sections, progress_callback=progress_callback
    ):
        a, e = lookup[pattern]
        yield offset, a, e


def layer_reader(context, layer_name: str) -> core.Reader:
    layer = context.layers[layer_name]

    def read(off: int, length: int) -> bytes:
        if off < 0:
            length += off
            off = 0
        end = min(off + length, layer.maximum_address + 1)
        if end <= off:
            return b""
        return layer.read(off, end - off, pad=True)

    return read


def extract_from_layer(context, layer_name: str, sections, progress_callback=None) -> Iterator[core.Hit]:
    """Anchor scan + tolerant extraction over a layer, skipping anchors inside extracted objects."""
    read = layer_reader(context, layer_name)
    covered: Dict[str, int] = {}
    for off, a, enc in sorted(
        scan_layer_anchors(context, layer_name, sections, progress_callback),
        key=lambda t: (t[0], t[1] != core.PRIMARY_ANCHOR),
    ):
        if off < covered.get(enc, -1):
            continue
        h = core.extract_at(read, off, a, enc)
        if h is None:
            continue
        if h.complete:
            covered[enc] = max(covered.get(enc, -1), h.end)
        yield h




def anon_sections(task) -> List[Tuple[int, int]]:
    """Sections of VMAs that are not backed by a file (heap, anonymous mmap, stack). Render buffers
    and conversation data live there; the claude binary's own strings live in file-backed VMAs."""
    out: List[Tuple[int, int]] = []
    try:
        for vma in task.mm.get_vma_iter():
            try:
                if vma.vm_file and int(vma.vm_file) != 0:
                    continue
            except exceptions.InvalidAddressException:
                pass
            start, end = int(vma.vm_start), int(vma.vm_end)
            if end > start:
                out.append((start, end - start))
    except (exceptions.InvalidAddressException, AttributeError) as e:
        vollog.warning(f"VMA walk of pid {int(task.pid)} stopped early after {len(out)} sections: {e!r}")
    return out


class PhysOwners:
    """Which user process maps a physical page (built once, on demand).

    A hit in raw physical memory proves only that the bytes are somewhere in RAM. If the page is mapped
    by a process, its owner is named; ``unowned`` means no user process maps it (freed memory, page
    cache or kernel memory). Built from every user process's page tables, so it reflects the moment of
    acquisition only."""

    def __init__(self, context, kernel_name: str):
        self.context = context
        self.kernel = kernel_name
        self._map: Optional[Dict[int, Tuple[int, str]]] = None

    def _build(self) -> Dict[int, Tuple[int, str]]:
        out: Dict[int, Tuple[int, str]] = {}
        for task in pslist.PsList.list_tasks(self.context, self.kernel):
            try:
                if not task.mm or int(task.pid) != int(task.tgid):
                    continue
                pid, comm = int(task.pid), utility.array_to_string(task.comm)
                layer_name = task.add_process_layer()
                if not layer_name:
                    continue
                layer = self.context.layers[layer_name]
                for start, size in safe_sections(task):
                    for _o, _sl, moff, mlen, _ln in layer.mapping(start, size, ignore_errors=True):
                        for pa in range(moff & ~0xFFF, moff + mlen, 0x1000):
                            out.setdefault(pa >> 12, (pid, comm))
            except exceptions.InvalidAddressException:
                continue
        return out

    def label(self, paddr: int) -> str:
        if self._map is None:
            self._map = self._build()
        o = self._map.get(paddr >> 12)
        return f"pid {o[0]} {o[1]}" if o else "unowned"


def phys_layer(context, kernel_name: str) -> Tuple[str, List[Tuple[int, int]]]:
    vmlinux = context.modules[kernel_name]
    phys = context.layers[vmlinux.layer_name].config["memory_layer"]
    layer = context.layers[phys]
    return phys, [(layer.minimum_address, layer.maximum_address - layer.minimum_address)]


def _common_requirements() -> List[interfaces.configuration.RequirementInterface]:
    return [
        requirements.ModuleRequirement(
            name="kernel", description="Linux kernel", architectures=["Intel32", "Intel64"]
        ),
        requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
        requirements.VersionRequirement(name="envars", component=envars.Envars, version=(2, 0, 0)),
        requirements.VersionRequirement(name="linuxutils", component=linux.LinuxUtilities, version=(2, 0, 0)),
        requirements.VersionRequirement(
            name="multistring", component=scanners.MultiStringScanner, version=(1, 0, 0)
        ),
        requirements.VersionRequirement(name="psscan", component=psscan.PsScan, version=(2, 0, 0)),
        requirements.ListRequirement(
            name="pid", description="Only these Claude Code PIDs", element_type=int, optional=True
        ),
        requirements.BooleanRequirement(
            name="scan-processes",
            description="Also find Claude processes by scanning for task_structs (smeared task lists)",
            default=False,
            optional=True,
        ),
    ]


def _physical_requirements(what: str) -> List[interfaces.configuration.RequirementInterface]:
    return [
        requirements.BooleanRequirement(
            name="physical",
            description=f"Also scan all physical memory for {what} (finds freed pages; no owner)",
            default=False,
            optional=True,
        ),
        requirements.BooleanRequirement(
            name="owners",
            description="With --physical: name the process that maps each physical hit, or 'unowned' "
            "(walks every process's page tables once)",
            default=False,
            optional=True,
        ),
    ]


def _no_claude_warning(found: bool) -> None:
    if not found:
        vollog.warning(
            "no live Claude Code process in this image (normal once Claude has exited). Only --physical "
            "finds what is left in freed memory; claudecode.Files shows files that survive 'claude purge'."
        )


# --------------------------------------------------------------------------------------------
# Sessions
# --------------------------------------------------------------------------------------------


class Sessions(interfaces.plugins.PluginInterface):
    """One row per Claude Code process: identity, project, session IDs, account and secret inventory."""

    _required_framework_version = (2, 13, 0)
    _version = (2, 0, 0)
    hidden = True  # run it as claudecode.Sessions (any OS); see plugins/claudecode.py

    @classmethod
    def get_requirements(cls):
        return _common_requirements()

    def _generator(self):
        kernel = self.config["kernel"]
        registry = claude_session_registry(self.context, kernel)
        found = False
        for task, comm, exe, argv in iter_claude_tasks(
            self.context, kernel, self.config.get("pid"), self.config.get("scan-processes", False)
        ):
            found = True
            red = core.Redactor()
            env = task_env(self.context, task)
            cwd = task_cwd(task)
            sessions = set()
            accounts = set()
            try:
                for _fd, _filp, path in linux.LinuxUtilities.files_descriptors_for_process(
                    self.context, self.context.modules[kernel].symbol_table_name, task
                ):
                    m = _SESSION_IN_PATH.search(path or "")
                    if m:
                        sessions.add(m.group(1))
            except exceptions.InvalidAddressException:
                pass
            layer_name = task.add_process_layer()
            n_rec = 0
            if layer_name:
                sections = safe_sections(task)
                for h in extract_from_layer(self.context, layer_name, sections):
                    r = core.record_from_hit(h, "pid", red)
                    if r and r.session:
                        sessions.add(r.session)
                        n_rec += 1
                read = layer_reader(self.context, layer_name)
                accounts = account_ids(self.context, layer_name, sections, read)
                for off in self.context.layers[layer_name].scan(
                    context=self.context, scanner=scanners.BytesScanner(b"sk-ant-"), sections=sections
                ):
                    red.redact(read(off, 256).decode("latin-1"))
            reg = registry.get(int(task.pid), {})
            if reg.get("sessionId"):
                sessions.add(reg["sessionId"])
            if env.get("CLAUDE_CODE_SESSION_ID"):
                sessions.add(env["CLAUDE_CODE_SESSION_ID"])
            secrets = red.counts()
            sec_txt = "; ".join(
                f"{k}={n} [{','.join(h)}]"
                for k, (n, h) in sorted(secrets.items())
                if k != "email" and not k.startswith("id-")
            )
            yield 0, (
                int(task.pid),
                int(task.get_parent_pid()),
                comm,
                task_start_utc(self.context, kernel, task) or renderers.NotAvailableValue(),
                exe or renderers.NotAvailableValue(),
                claude_version(exe) or renderers.NotAvailableValue(),
                cwd or renderers.NotAvailableValue(),
                ",".join(sorted(sessions)) or renderers.NotAvailableValue(),
                n_rec,
                ("yes " + ",".join(sorted(accounts))) if accounts else "no",
                sec_txt or "none",
                red.redact(" ".join(argv or []))[:200],
                str(len([k for k in env if k.startswith(("CLAUDE", "ANTHROPIC"))])),
            )
        _no_claude_warning(found)

    def run(self):
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("PPID", int),
                ("COMM", str),
                ("Start", str),
                ("Binary", str),
                ("Version", str),
                ("CWD", str),
                ("SessionIDs", str),
                ("RecordsInMem", int),
                ("Account(sha256[:12])", str),
                ("Secrets(count,sha256[:12])", str),
                ("Cmdline(redacted)", str),
                ("ClaudeEnvVars", str),
            ],
            self._generator(),
        )


# --------------------------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------------------------

_TOOL_USE_ANCHORS = ('"type":"tool_use"',)


def tool_uses_in_layer(context, layer_name: str, sections, progress_callback=None):
    """Yield (hit, tool_use dict) for every shell tool call in JSON anywhere in a layer: transcript
    records, API request bodies, streamed content blocks."""
    read = layer_reader(context, layer_name)
    covered: Dict[str, int] = {}
    for off, a, enc in sorted(scan_layer_anchors(context, layer_name, sections, progress_callback, _TOOL_USE_ANCHORS)):
        if off < covered.get(enc, -1):
            continue
        h = core.extract_at(read, off, a, enc, want_record=False)
        if h is None or not h.complete:
            continue
        covered[enc] = max(covered.get(enc, -1), h.end)
        if core.embedded_in_source(read(h.offset - 2, 2), enc):
            continue
        for u in core.shell_tool_uses(h.obj):
            yield h, u


def wrappers_in_layer(context, layer_name: str, sections, progress_callback=None):
    """Yield (offset, parsed) for Bash-tool wrapper strings (UTF-8 and UTF-16LE) in a layer."""
    read = layer_reader(context, layer_name)
    layer = context.layers[layer_name]
    for enc in ("utf-8", "utf-16-le"):
        w = 1 if enc == "utf-8" else 2
        for off in layer.scan(
            context=context,
            scanner=scanners.BytesScanner("eval '".encode(enc)),
            sections=sections,
            progress_callback=progress_callback,
        ):
            base = max(0, off - 4096 * w)
            for rel, parsed in core.find_bash_wrappers(read(base, (off - base) + 65536 * w), enc):
                if base + rel == off:
                    yield off, parsed
                    break


class Commands(interfaces.plugins.PluginInterface):
    """Shell commands run by Claude Code's Bash tool: live shells with the process chain back to Claude,
    and tool calls / spawn strings recovered from Claude's memory or (``--physical``) all of RAM."""

    _required_framework_version = (2, 13, 0)
    _version = (2, 0, 0)
    hidden = True  # run it as claudecode.Commands (any OS); see plugins/claudecode.py

    @classmethod
    def get_requirements(cls):
        return (
            _common_requirements()
            + _physical_requirements("shell tool calls and spawn strings")
            + [
                requirements.BooleanRequirement(
                    name="history",
                    description="Also recover commands from Claude's memory (tool calls, spawn strings of exited shells)",
                    default=True,
                    optional=True,
                ),
            ]
        )

    def _generator(self):
        kernel = self.config["kernel"]
        claude = {
            int(t.pid): (t, exe)
            for t, _c, exe, _a in iter_claude_tasks(
                self.context, kernel, self.config.get("pid"), self.config.get("scan-processes", False)
            )
        }
        _no_claude_warning(bool(claude))
        red = core.Redactor()
        seen_ids, seen_cmds = set(), set()
        na, nap = renderers.NotAvailableValue(), renderers.NotApplicableValue()

        def row(source, pid, ppid, chain, comm, cwd, cmd, session, tid, when, where):
            return 0, (
                source,
                pid if pid is not None else nap,
                ppid if ppid is not None else nap,
                chain,
                comm,
                cwd or na,
                red.redact(cmd),
                session or na,
                tid or nap,
                when or na,
                where,
            )

        # 1. live descendants of Claude (the Bash tool's shells and what they run)
        for task, chain in descendants(self.context, kernel, claude.keys()):
            comm = utility.array_to_string(task.comm)
            argv = task_cmdline(self.context, task) or []
            env = task_env(self.context, task)
            parsed = core.parse_bash_wrapper(" ".join(argv))
            cmd = parsed["command"] if parsed else " ".join(argv)
            if parsed:
                seen_cmds.add(parsed["command"])
            yield row(
                "live:bash-tool" if parsed else "live:child",
                int(task.pid),
                int(task.get_parent_pid()),
                "->".join(str(p) for p in chain),
                comm,
                task_cwd(task),
                cmd,
                env.get("CLAUDE_CODE_SESSION_ID", ""),
                None,
                task_start_utc(self.context, kernel, task),
                (parsed or {}).get("cwd_file", "") or ("CLAUDECODE=1" if env.get("CLAUDECODE") else ""),
            )

        def from_layer(layer_name, sections, kind, pid, where_fmt):
            for h, u in tool_uses_in_layer(self.context, layer_name, sections, self._progress_callback):
                key = u["id"] or u["command"]
                if key in seen_ids:
                    continue
                seen_ids.add(key)
                seen_cmds.add(u["command"])
                yield row(
                    f"{kind}:tool_use",
                    None,
                    pid,
                    str(pid) if pid else "-",
                    u["tool"],
                    u.get("cwd") or u.get("project"),
                    u["command"],
                    u.get("session"),
                    u["id"],
                    u.get("when"),
                    where_fmt(h.offset),
                )
            for off, parsed in wrappers_in_layer(self.context, layer_name, sections, self._progress_callback):
                if parsed["command"] in seen_cmds:
                    continue
                seen_cmds.add(parsed["command"])
                yield row(
                    f"{kind}:spawn-argv",
                    None,
                    pid,
                    str(pid) if pid else "-",
                    "bash",
                    "",
                    parsed["command"],
                    "",
                    None,
                    "",
                    f"{parsed['cwd_file']} " + where_fmt(off),
                )

        if self.config.get("history", True):
            # 2. Claude's own memory: tool calls and spawn strings of shells that already exited
            for pid, (task, _exe) in claude.items():
                layer_name = task.add_process_layer()
                if layer_name:
                    yield from from_layer(
                        layer_name, safe_sections(task), "memory", pid, lambda o, p=pid: f"pid {p} va {o:#x}"
                    )
        if self.config.get("physical"):
            phys, sections = phys_layer(self.context, kernel)
            owners = PhysOwners(self.context, kernel) if self.config.get("owners") else None
            yield from from_layer(
                phys,
                sections,
                "physical",
                None,
                lambda o: f"phys {o:#x}" + (f" ({owners.label(o)})" if owners else ""),
            )

    def run(self):
        return renderers.TreeGrid(
            [
                ("Source", str),
                ("PID", int),
                ("PPID", int),
                ("Chain", str),
                ("COMM", str),
                ("CWD", str),
                ("Command(redacted)", str),
                ("SessionID", str),
                ("ToolUseID", str),
                ("When", str),
                ("Where", str),
            ],
            self._generator(),
        )


# --------------------------------------------------------------------------------------------
# Transcript
# --------------------------------------------------------------------------------------------


class Transcript(interfaces.plugins.PluginInterface):
    """Transcript records recovered from memory, ordered by the parentUuid chain.

    Copies of one record are merged only when identical. Different copies with the same uuid (a forged,
    spliced or edited record) are shown as a conflict: the best-sourced copy first, then each variant."""

    _required_framework_version = (2, 13, 0)
    _version = (2, 0, 0)
    hidden = True  # run it as claudecode.Transcript (any OS); see plugins/claudecode.py

    @classmethod
    def get_requirements(cls):
        return (
            _common_requirements()
            + _physical_requirements("transcript records")
            + [
                requirements.VersionRequirement(name="pagecache", component=pagecache.Files, version=(1, 0, 0)),
                requirements.BooleanRequirement(
                    name="filecache",
                    description="Scan cached pages of Claude Code's files (~/.claude, /tmp/claude-*)",
                    default=False,
                    optional=True,
                ),
                requirements.StringRequirement(
                    name="dump-dir", description="Write JSONL + manifest here", optional=True, default=None
                ),
            ]
        )

    # -- sources -------------------------------------------------------------------------------

    def _process_hits(self, kernel) -> Iterator[Tuple[core.Hit, str]]:
        found = False
        for task, _comm, _exe, _argv in iter_claude_tasks(
            self.context, kernel, self.config.get("pid"), self.config.get("scan-processes", False)
        ):
            found = True
            layer_name = task.add_process_layer()
            if not layer_name:
                continue
            for h in extract_from_layer(self.context, layer_name, safe_sections(task), self._progress_callback):
                yield h, f"pid {int(task.pid)} va {h.offset:#x}"
        _no_claude_warning(found)

    def _physical_hits(self, kernel) -> Iterator[Tuple[core.Hit, str]]:
        phys, sections = phys_layer(self.context, kernel)
        owners = PhysOwners(self.context, kernel) if self.config.get("owners") else None
        for h in extract_from_layer(self.context, phys, sections, self._progress_callback):
            yield h, f"phys {h.offset:#x}" + (f" ({owners.label(h.offset)})" if owners else "")

    def _pagecache_hits(self, kernel) -> Iterator[Tuple[core.Hit, str]]:
        psz = self.context.layers[self.context.modules[kernel].layer_name].page_size
        for ino in safe_inodes(self.context, kernel):
            path = ino.path or ""
            kind = core.artifact_kind(path)
            if kind is None or kind in core.SECRET_FILE_KINDS:
                continue
            got = read_cached_file(self.context, kernel, ino.inode)
            if not got:
                continue
            buf, pas = got
            for h in core.scan_buffer(buf):
                idx = h.offset // psz
                yield h, f"pagecache {path} off {h.offset} page {idx} pa {pas.get(idx, 0):#x}"

    # -- output ----------------------------------------------------------------------------------

    def _generator(self):
        kernel = self.config["kernel"]
        red = core.Redactor()
        recs: List[core.Record] = []
        hits_for_dump: List[Tuple[core.Hit, str]] = []
        sources = [self._process_hits(kernel)]
        if self.config.get("physical"):
            sources.append(self._physical_hits(kernel))
        if self.config.get("filecache"):
            sources.append(self._pagecache_hits(kernel))
        for src in sources:
            for h, where in src:
                r = core.record_from_hit(h, where, red)
                if r is None:
                    continue
                recs.append(r)
                hits_for_dump.append((h, where))
        merged = core.merge(recs)
        timeline = core.build_timeline(merged)
        if self.config.get("dump-dir"):
            self._write_dump(timeline, hits_for_dump, red)
        for depth, r, parent_missing in timeline:
            yield depth, self._row(r, parent_missing, r.conflict_label, red)
            for v in r.variants:
                yield depth, self._row(v, parent_missing, f"variant of {r.uuid}", red)

    @staticmethod
    def _row(r: core.Record, parent_missing: bool, conflict: str, red: core.Redactor):
        na = renderers.NotAvailableValue()
        return (
            r.timestamp or na,
            r.rtype or na,
            r.uuid or na,
            r.parent or na,
            r.session or na,
            ",".join(r.tools) or "",
            red.redact(r.summary),
            "complete" if r.complete else "fragment",
            r.integrity,
            conflict,
            "yes" if parent_missing else "no",
            len(r.sources),
            r.sources[0],
        )

    def _write_dump(self, timeline, hits, red: core.Redactor) -> None:
        """JSONL (redacted, chain order) + manifest with every source offset and SHA-256."""
        lines = []
        for _d, r, _pm in timeline:
            for v, of in [(r, None)] + [(x, r.uuid) for x in r.variants]:
                if v.complete and v.raw is not None:
                    obj = red.redact_obj(dict(v.raw))
                else:
                    obj = {"_fragment": True, "text": red.redact(v.text or ""), "uuid": v.uuid}
                if of or r.variants:
                    obj["_conflict"] = {"variant_of": of} if of else {"variants": len(r.variants)}
                if v.integrity != "ok":
                    obj["_integrity"] = v.integrity
                obj["_sources"] = v.sources
                lines.append(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
        body = ("\n".join(lines) + "\n").encode("utf-8")
        out = os.path.abspath(self.config["dump-dir"])
        os.makedirs(out, mode=0o700, exist_ok=True)
        write_private(os.path.join(out, "transcript.redacted.jsonl"), body)
        manifest = {
            "plugin": "claudecode.Transcript",
            "version": ".".join(map(str, self._version)),
            "records": len(lines),
            "jsonl_sha256": hashlib.sha256(body).hexdigest(),
            "hits": [
                {
                    "where": where,
                    "offset": h.offset,
                    "length": h.length,
                    "encoding": h.encoding,
                    "complete": h.complete,
                    "uuid": (
                        (h.obj or {}).get("uuid") if h.complete else core.fragment_fields(h.text).get("uuid")
                    ),
                    "raw_sha256": hashlib.sha256(h.text.encode("utf-8", "surrogatepass")).hexdigest(),
                }
                for h, where in hits
            ],
            "secrets_redacted": {k: n for k, (n, _h) in red.counts().items()},
        }
        write_private(os.path.join(out, "manifest.json"), json.dumps(manifest, indent=1).encode())

    def run(self):
        return renderers.TreeGrid(
            [
                ("Timestamp", str),
                ("Type", str),
                ("UUID", str),
                ("ParentUUID", str),
                ("SessionID", str),
                ("Tools", str),
                ("Summary(redacted)", str),
                ("State", str),
                ("Integrity", str),
                ("Conflict", str),
                ("ParentMissing", str),
                ("Copies", int),
                ("FirstSource", str),
            ],
            self._generator(),
        )


def write_private(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` with mode 0600 (the only files these plugins write)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


# --------------------------------------------------------------------------------------------
# Screen
# --------------------------------------------------------------------------------------------


class Screen(interfaces.plugins.PluginInterface):
    """Conversation text as rendered by Claude Code's terminal UI, recovered from its heap.

    Lines come from ANSI-escaped render/write buffers. They are screen-derived: no uuids, no timestamps,
    no ordering guarantee and wrapped as displayed. They survive a purge while the process lives;
    ``--physical`` also searches freed pages (lines then have no owner and may come from any terminal)."""

    _required_framework_version = (2, 13, 0)
    _version = (2, 0, 0)
    hidden = True  # run it as claudecode.Screen (any OS); see plugins/claudecode.py

    @classmethod
    def get_requirements(cls):
        return (
            _common_requirements()
            + _physical_requirements("terminal render buffers")
            + [
                requirements.BooleanRequirement(
                    name="all-buffers",
                    description="With --physical: keep render buffers without Claude Code's UI signs (very noisy)",
                    default=False,
                    optional=True,
                ),
                requirements.IntRequirement(
                    name="min-copies", description="Only lines seen in at least this many buffers", default=1, optional=True
                ),
            ]
        )

    def _scan(self, layer_name, sections, counts, first, claude_only=False, levels=None):
        read = layer_reader(self.context, layer_name)
        seen_runs = set()
        for off in self.context.layers[layer_name].scan(
            context=self.context,
            scanner=scanners.BytesScanner(b"\x1b["),
            sections=sections,
            progress_callback=self._progress_callback,
        ):
            base = max(0, off - 4096)
            buf = read(base, 8192)
            start, lines = core.screen_run(buf, off - base)
            run = base + start
            if run in seen_runs:
                continue
            seen_runs.add(run)
            level = core.screen_level(core.run_bytes(buf, off - base)) if levels is not None else None
            if claude_only and level is None:
                continue
            for line in set(lines):
                counts[line] = counts.get(line, 0) + 1
                first.setdefault(line, run)
                if levels is not None and levels.get(line) != "strong":
                    levels[line] = level or "none"

    def _generator(self):
        kernel = self.config["kernel"]
        red = core.Redactor()
        minc = self.config.get("min-copies", 1)
        found = False
        for task, _c, _e, _a in iter_claude_tasks(
            self.context, kernel, self.config.get("pid"), self.config.get("scan-processes", False)
        ):
            found = True
            layer_name = task.add_process_layer()
            if not layer_name:
                continue
            counts: Dict[str, int] = {}
            first: Dict[str, int] = {}
            self._scan(layer_name, anon_sections(task), counts, first)
            for line, n in sorted(counts.items(), key=lambda kv: first[kv[0]]):
                if n >= minc:
                    yield 0, (int(task.pid), f"pid {int(task.pid)}", n, format_hints.Hex(first[line]), red.redact(line))
        _no_claude_warning(found)
        if self.config.get("physical"):
            phys, sections = phys_layer(self.context, kernel)
            owners = PhysOwners(self.context, kernel) if self.config.get("owners") else None
            counts, first, levels = {}, {}, {}
            self._scan(phys, sections, counts, first, claude_only=not self.config.get("all-buffers"), levels=levels)
            for line, n in sorted(counts.items(), key=lambda kv: first[kv[0]]):
                if n >= minc:
                    src = f"phys {levels.get(line, 'none')}" + (f" ({owners.label(first[line])})" if owners else "")
                    yield 0, (renderers.NotApplicableValue(), src, n, format_hints.Hex(first[line]), red.redact(line))

    def run(self):
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Source", str),
                ("Copies", int),
                ("FirstAddress", format_hints.Hex),
                ("Line(redacted)", str),
            ],
            self._generator(),
        )


# --------------------------------------------------------------------------------------------
# Prompts
# --------------------------------------------------------------------------------------------


class Prompts(interfaces.plugins.PluginInterface):
    """What the user asked and what the agent answered, wrote or ran, from conversation data in memory.

    Sources: prompt-history entries (``{"display":...}``, with the time each prompt was typed and the
    session and project it belonged to), the API conversation (role-tagged message objects) and
    ``lastPrompt`` values. One row per unique text. ``Typed=yes`` only for text the person typed (history
    entries, ``!`` shell escapes, slash commands, and API user text identical to a history entry). Text that
    Claude Code injects itself (system reminders, suggestion-mode and title-generation prompts, task
    notifications) is hidden unless ``--injected``."""

    _required_framework_version = (2, 13, 0)
    _version = (2, 0, 0)
    hidden = True  # run it as claudecode.Prompts (any OS); see plugins/claudecode.py

    @classmethod
    def get_requirements(cls):
        return (
            _common_requirements()
            + _physical_requirements("conversation messages and prompt history")
            + [
                requirements.BooleanRequirement(
                    name="injected",
                    description="Also list text Claude Code injects itself (role system, kind injected)",
                    default=False,
                    optional=True,
                ),
            ]
        )

    def _collect(self, layer_name, sections, source_fmt, agg):
        read = layer_reader(self.context, layer_name)
        covered: Dict[str, int] = {}
        for off, a, enc in sorted(
            scan_layer_anchors(self.context, layer_name, sections, self._progress_callback, core.PROMPT_ANCHORS)
        ):
            if off < covered.get(enc, -1):
                continue
            h = core.extract_at(read, off, a, enc, want_record=False)
            obj = core.prompt_object(h) if h is not None else None
            if obj is None:
                continue
            if h.complete:
                covered[enc] = max(covered.get(enc, -1), h.end)
            if core.embedded_in_source(read(h.offset - 2, 2), enc):
                continue  # an example string inside Claude's own JavaScript, not conversation data
            src = source_fmt(h.offset) + ("" if h.complete else "-partial")
            for m in core.messages_from_obj(obj):
                k = (m.role, m.kind, m.text)
                e = agg.setdefault(
                    k,
                    {"order": m.order, "copies": 0, "first": h.offset, "src": [], "when": "", "sess": "", "proj": ""},
                )
                e["when"] = e["when"] or m.when
                e["sess"] = e["sess"] or m.session
                e["proj"] = e["proj"] or m.project
                e["copies"] += 1
                if src not in e["src"]:
                    e["src"].append(src)
                if m.order >= 0 and (e["order"] < 0 or m.order > e["order"]):
                    e["order"] = m.order

    def _generator(self):
        kernel = self.config["kernel"]
        red = core.Redactor()
        agg: Dict[Tuple[str, str, str], dict] = {}
        found = False
        for task, _c, _e, _a in iter_claude_tasks(
            self.context, kernel, self.config.get("pid"), self.config.get("scan-processes", False)
        ):
            found = True
            layer_name = task.add_process_layer()
            if layer_name:
                self._collect(layer_name, safe_sections(task), lambda o, p=int(task.pid): f"pid {p}", agg)
        _no_claude_warning(found)
        if self.config.get("physical"):
            phys, sections = phys_layer(self.context, kernel)
            owners = PhysOwners(self.context, kernel) if self.config.get("owners") else None
            self._collect(phys, sections, lambda o: "phys" + (f" ({owners.label(o)})" if owners else ""), agg)
        typed_texts = core.history_set(text for (role, kind, text) in agg if kind == "history")
        rows = []
        for (role, kind, text), e in agg.items():
            if kind == "injected" and not self.config.get("injected"):
                continue
            typed = core.is_typed(role, kind, text, typed_texts)
            rows.append((role, kind, text, e, typed))
        big = 1 << 62

        def sort_key(r):
            e = r[3]
            return (0 if e["when"] else 1, e["when"], e["order"] if e["order"] >= 0 else big, e["first"])

        na = renderers.NotAvailableValue()
        for role, kind, text, e, typed in sorted(rows, key=sort_key):
            yield 0, (
                e["when"] or na,
                role,
                kind,
                "yes" if typed else "no",
                e["sess"] or na,
                e["proj"] or na,
                str(e["order"]) if e["order"] >= 0 else "-",
                e["copies"],
                ",".join(e["src"][:4]) + (f",+{len(e['src']) - 4}" if len(e["src"]) > 4 else ""),
                red.redact(text).replace("\n", " / ")[:4000],
            )

    def run(self):
        return renderers.TreeGrid(
            [
                ("When", str),
                ("Role", str),
                ("Kind", str),
                ("Typed", str),
                ("SessionID", str),
                ("Project", str),
                ("MsgIndex", str),
                ("Copies", int),
                ("Sources", str),
                ("Text(redacted)", str),
            ],
            self._generator(),
        )


# --------------------------------------------------------------------------------------------
# Files
# --------------------------------------------------------------------------------------------


class Files(interfaces.plugins.PluginInterface):
    """Claude Code files still known to the kernel (page cache / dentry cache), including the ones that
    survive ``claude purge``: purge tombstones, session-env directories, the session registry, shell
    snapshots, Bash tool output files under /tmp/claude-<uid>/ and the per-command cwd files. Proves a
    session existed (and often which one) after the transcript is gone. Also lists files in the project
    folders Claude worked in (``project-file``; .git and node_modules only with ``--all``). Small text
    files get a redacted preview; credentials are never read."""

    _required_framework_version = (2, 13, 0)
    _version = (1, 0, 0)
    hidden = True  # run it as claudecode.Files (any OS); see plugins/claudecode.py

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Linux kernel", architectures=["Intel32", "Intel64"]
            ),
            requirements.VersionRequirement(name="pagecache", component=pagecache.Files, version=(1, 0, 0)),
            requirements.IntRequirement(
                name="preview", description="Characters of redacted preview per file (0 = none)", default=300, optional=True
            ),
            requirements.StringRequirement(
                name="dump-dir", description="Write redacted copies of cached artifact files here", optional=True, default=None
            ),
            requirements.BooleanRequirement(
                name="all",
                description="Also list installed plugins, skills, caches and project .git/node_modules files",
                default=False,
                optional=True,
            ),
        ]

    def _generator(self):
        kernel = self.config["kernel"]
        red = core.Redactor()
        nprev = self.config.get("preview", 300)
        dump = self.config.get("dump-dir")
        if dump:
            os.makedirs(os.path.abspath(dump), mode=0o700, exist_ok=True)
        na = renderers.NotAvailableValue()
        seen = set()
        inodes = list(safe_inodes(self.context, kernel))
        projects = core.project_dirs(ino.path for ino in inodes)
        # Learn the account/organization ids first: they also appear in paths and other files.
        for ino in inodes:
            red.learn_from_text(ino.path or "")
        for ino in inodes:
            if core.artifact_kind(ino.path or "") in core.PRELEARN_KINDS:
                got = read_cached_file(self.context, kernel, ino.inode)
                if got:
                    red.learn_from_text(got[0].rstrip(b"\x00").decode("utf-8", "replace"))
        for ino in inodes:
            path = ino.path or ""
            kind = core.artifact_kind(path)
            if kind is None and core.in_project(path, projects, self.config.get("all")):
                kind = "project-file"
            if kind is None or path in seen:
                continue
            if kind in core.NOISE_FILE_KINDS and not self.config.get("all"):
                continue
            seen.add(path)
            inode = ino.inode
            try:
                size = int(inode.i_size)
                is_reg = bool(inode.is_reg)
            except exceptions.InvalidAddressException:
                size, is_reg = -1, False
            try:
                mtime = str(inode.get_modification_time())
            except Exception:  # field names differ between kernels
                mtime = ""
            preview, cached = "", 0
            if is_reg and kind not in core.SECRET_FILE_KINDS:
                got = read_cached_file(self.context, kernel, inode)
                if got:
                    data, pas = got
                    cached = len(pas)
                    text = red.redact(data.rstrip(b"\x00").decode("utf-8", "replace"))
                    if nprev:
                        preview = " ".join(text[:nprev].split())
                    if dump:
                        name = re.sub(r"[^A-Za-z0-9._-]+", "_", red.redact(path).strip("/"))[-200:]
                        write_private(os.path.join(os.path.abspath(dump), name + ".redacted"), text.encode("utf-8"))
            yield 0, (
                kind,
                red.redact(path),
                red.redact(core.session_from_path(path)) or na,
                size,
                cached,
                mtime or na,
                preview or ("(credentials: not read)" if kind in core.SECRET_FILE_KINDS else ""),
            )

    def run(self):
        return renderers.TreeGrid(
            [
                ("Kind", str),
                ("Path", str),
                ("Session", str),
                ("Size", int),
                ("CachedPages", int),
                ("Modified", str),
                ("Detail(redacted)", str),
            ],
            self._generator(),
        )


__all__ = ["Sessions", "Commands", "Transcript", "Screen", "Prompts", "Files", "constants", "format_hints"]
