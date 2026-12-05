# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Volatility 3 plugins for Claude Code (Anthropic's agentic coding CLI) on Windows.

* ``claudecode.Sessions``   - one row per Claude Code process (claude.exe or node.exe running
  the npm package): identity, project, session IDs, account presence and secret inventory.
* ``claudecode.Commands``   - shells started by the agent's Bash tool (Git Bash) or PowerShell
  tool, live and recovered from memory.
* ``claudecode.Prompts``    - what the user typed and what the agent answered or ran.
* ``claudecode.Transcript`` - transcript records (JSONL) ordered by the ``parentUuid`` chain.
* ``claudecode.Screen``     - conversation text as rendered by the terminal UI.
* ``claudecode.Files``      - Claude Code files named by FILE_OBJECTs (they survive a purge).

The output columns are the same as those of the ``linux.claudecode`` plugins. Processes come from the
EPROCESS list (optionally from pool scanning), command lines, working directories and environments from
the PEB, process memory from the VAD tree. All output is redacted: OAuth tokens, API keys, bearer headers,
cookies and e-mail addresses are replaced by ``[REDACTED:<kind>:<sha256[:12]>]``. No option prints secrets.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import logging
import ntpath
import os
import re
import struct
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import scanners
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols.windows import extensions  # noqa: F401 - import before the plugins (cycle)
from volatility3.plugins import claudecode_core as core
from volatility3.plugins.windows import filescan, handles, pslist, psscan

vollog = logging.getLogger(__name__)

PAGE = 0x1000
MAX_ENV = 1 << 20
MAX_CACHED_FILE = 64 << 20
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_VERSION_DIR = re.compile(r"[\\/]claude[\\/]versions[\\/](\d+\.\d+\.\d+)", re.I)
#: npm install: node.exe ...\node_modules\@anthropic-ai\claude-code\cli.js (or a packaged claude.exe)
_NPM_CLI = re.compile(r"claude-code[^\\/\"]*[\\/](?:[^\"]*[\\/])?(?:cli\.m?js|claude\.exe)\b", re.I)
_PKG_VERSION = re.compile(r"claude-code@(\d+\.\d+\.\d+)", re.I)
_ACCOUNT_RE = re.compile(r'accountUuid\\{0,3}"?\s*[:=]\s*\\{0,3}"(' + _UUID + r")")
#: VadType of an image (EXE/DLL) mapping (_MMVAD_FLAGS.VadType == VadImageMap)
VAD_IMAGE_MAP = 2
#: Kinds in Files whose cached content may be scanned / dumped (never SECRET_FILE_KINDS)
_SCAN_KINDS = (
    "transcript",
    "prompt-history",
    "session-registry",
    "purge-tombstone",
    "todos",
    "claude-other",
    "config",
    "config-backup",
    "session-env",
    "bash-tool-output",
    "file-history",
)


# --------------------------------------------------------------------------------------------
# Pure helpers (no Volatility objects; unit-tested in tests/test_windows_core.py)
# --------------------------------------------------------------------------------------------


def split_cmdline(cmdline: str) -> List[str]:
    """Split a Windows command line like CommandLineToArgvW / the MSVC runtime.

    argv[0] ends at the next space, or is quoted with no escapes. In later arguments, 2n backslashes
    before a quote give n backslashes and toggle quoting, 2n+1 give n backslashes and a literal quote,
    ``""`` inside quotes is a literal quote, other backslashes are literal."""
    s = cmdline or ""
    out: List[str] = []
    i, n = 0, len(s)
    # argv[0]
    if i < n and s[i] == '"':
        j = s.find('"', i + 1)
        j = n if j < 0 else j
        out.append(s[i + 1 : j])
        i = j + 1
    else:
        j = i
        while j < n and s[j] not in " \t":
            j += 1
        out.append(s[i:j])
        i = j
    while True:
        while i < n and s[i] in " \t":
            i += 1
        if i >= n:
            break
        arg: List[str] = []
        inq = False
        while i < n:
            c = s[i]
            if c == "\\":
                k = i
                while k < n and s[k] == "\\":
                    k += 1
                nb = k - i
                if k < n and s[k] == '"':
                    arg.append("\\" * (nb // 2))
                    if nb % 2:
                        arg.append('"')
                        i = k + 1
                    else:
                        i = k  # the quote is handled below
                    continue
                arg.append("\\" * nb)
                i = k
                continue
            if c == '"':
                if inq and i + 1 < n and s[i + 1] == '"':
                    arg.append('"')
                    i += 2
                    continue
                inq = not inq
                i += 1
                continue
            if c in " \t" and not inq:
                break
            arg.append(c)
            i += 1
        out.append("".join(arg))
    return out


def is_claude_process(image_name: str, image_path: Optional[str], cmdline: Optional[str]) -> bool:
    """Claude Code by EPROCESS.ImageFileName (truncated to 14 characters), PEB image path or command line."""
    name = (image_name or "").lower()
    if name in ("claude.exe", "claude"):
        return True
    path = image_path or ""
    if _VERSION_DIR.search(path) or ntpath.basename(path).lower() == "claude.exe":
        return True
    cl = cmdline or ""
    if _NPM_CLI.search(cl) or _VERSION_DIR.search(cl):
        return True
    argv = split_cmdline(cl) if cl else []
    return bool(argv) and ntpath.basename(argv[0].replace("/", "\\")).lower() in ("claude", "claude.exe")


def claude_version(image_path: Optional[str], cmdline: Optional[str] = None) -> Optional[str]:
    """x.y.z from ``...\\claude\\versions\\x.y.z`` (native install) or ``claude-code@x.y.z`` (npx)."""
    for s in (image_path or "", cmdline or ""):
        m = _VERSION_DIR.search(s) or _PKG_VERSION.search(s)
        if m:
            return m.group(1)
    return None


def parse_env_block(data: bytes) -> Dict[str, str]:
    """Parse a Windows (UTF-16LE) environment block: ``NAME=value\\0...\\0\\0``.

    Entries whose name starts with ``=`` (per-drive working directories such as ``=C:=C:\\x``) keep it."""
    if len(data) % 2:
        data = data[:-1]
    out: Dict[str, str] = {}
    for entry in data.decode("utf-16-le", "replace").split("\x00"):
        if not entry:
            break
        eq = entry.find("=", 1)
        if eq <= 0:
            continue
        out.setdefault(entry[:eq], entry[eq + 1 :])
    return out


def bash_wrapper_in_cmdline(cmdline: str) -> Optional[Dict[str, str]]:
    """The Bash-tool wrapper (see :func:`core.parse_bash_wrapper`) in a Windows command line.

    The ``-c`` script is one argument whose double quotes Windows escaped as ``\\"``; it is unescaped by
    splitting the line like the C runtime does before parsing. Falls back to the raw line."""
    for arg in split_cmdline(cmdline)[1:]:
        got = core.parse_bash_wrapper(arg)
        if got:
            return got
    return core.parse_bash_wrapper(cmdline or "")


def chain_to_roots(
    pid: int, parents: Dict[int, Tuple[int, Optional[float]]], roots: Set[int], max_depth: int = 64
) -> Optional[List[int]]:
    """``[root, ..., pid]`` if a root is an ancestor of ``pid``, else None.

    ``parents`` maps pid -> (ppid, create_time). Windows reuses PIDs, so a parent created after its
    child is a different process that got the old PID: the walk stops there."""
    chain = [pid]
    cur = pid
    for _ in range(max_depth):
        ppid, ctime = parents.get(cur, (0, None))
        if ppid in (0, cur) or ppid in chain:
            return None
        pinfo = parents.get(ppid)
        if pinfo is not None and ctime is not None and pinfo[1] is not None and pinfo[1] > ctime:
            return None  # PID reuse
        chain.append(ppid)
        if ppid in roots:
            return list(reversed(chain))
        if pinfo is None:
            return None
        cur = ppid
    return None


def owner_label(pids: Sequence[int], names: Dict[int, str], prefer: Iterable[int] = ()) -> str:
    """``pid 1234 claude.exe`` (+n more), or ``unowned``; processes in ``prefer`` are named first."""
    uniq = sorted(set(pids), key=lambda p: (p not in set(prefer), p))
    if not uniq:
        return "unowned"
    lab = f"pid {uniq[0]} {names.get(uniq[0], '?')}"
    return lab + (f" +{len(uniq) - 1} more" if len(uniq) > 1 else "")


def phys_source(offset: int, owner: Optional[str] = None) -> str:
    """Source string of a physical-memory copy (``phys 0x..`` first, as :func:`core.record_from_hit` wants)."""
    return f"phys {offset:#x}" + (f" ({owner})" if owner else "")


def typed_flag(role: str, kind: str, text: str, history: Set[str]) -> str:
    """``yes`` if a person typed it (see :func:`claudecode_core.is_typed`). ``history`` holds the raw
    prompt-history texts."""
    return "yes" if core.is_typed(role, kind, text, core.history_set(history)) else "no"


def prompt_sort_key(when: str, order: int, first_addr: int) -> Tuple:
    """Rows with a time first (by time), then by message index, then by first address."""
    big = 1 << 62
    return (0 if when else 1, when or "", order if order >= 0 else big, first_addr)


def safe_file_name(path: str) -> str:
    """A flat file name for a Windows path (dump directories)."""
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", path.strip("\\/"))
    return (s[:150] or "file") + "-" + core.hash12(path)


# --------------------------------------------------------------------------------------------
# Volatility helpers
# --------------------------------------------------------------------------------------------


def proc_name(proc) -> str:
    try:
        return utility.array_to_string(proc.ImageFileName)
    except exceptions.InvalidAddressException:
        return "?"


def proc_create_time(proc) -> Optional[float]:
    try:
        return proc.get_create_time().timestamp()
    except Exception:  # noqa: BLE001 - smeared or zero CreateTime
        return None


def proc_start(proc) -> Optional[str]:
    try:
        return proc.get_create_time().replace(microsecond=0).isoformat()
    except Exception:  # noqa: BLE001
        return None


def _ustr(us) -> Optional[str]:
    try:
        s = us.get_string()
        return str(s) if s is not None else None
    except (exceptions.InvalidAddressException, AttributeError, UnicodeDecodeError, ValueError):
        return None


def peb_info(context, proc) -> Dict[str, object]:
    """image path, command line, current directory and environment from the PEB (missing parts omitted)."""
    out: Dict[str, object] = {}
    try:
        layer_name = proc.add_process_layer()
        params = proc.get_peb().ProcessParameters
    except (exceptions.InvalidAddressException, TypeError, AttributeError):
        return out
    for key, getter in (
        ("image", lambda: params.ImagePathName),
        ("cmdline", lambda: params.CommandLine),
        ("cwd", lambda: params.CurrentDirectory.DosPath),
    ):
        try:
            v = _ustr(getter())
        except exceptions.InvalidAddressException:
            v = None
        if v:
            out[key] = v
    try:
        block = int(params.Environment)
        try:
            size = int(params.EnvironmentSize)
        except AttributeError:
            size = 0
        size = min(size or 64 * 1024, MAX_ENV)
        if block:
            data = context.layers[layer_name].read(block, size, pad=True)
            out["env"] = parse_env_block(data)
    except exceptions.InvalidAddressException:
        pass
    return out


def vad_type(vad) -> Optional[int]:
    for path in (("u", "VadFlags"), ("Core", "u", "VadFlags"), ("u1", "VadFlags1")):
        obj = vad
        try:
            for p in path:
                if not obj.has_member(p):
                    raise AttributeError(p)
                obj = getattr(obj, p)
            if obj.has_member("VadType"):
                return int(obj.VadType)
        except (AttributeError, exceptions.InvalidAddressException):
            continue
    return None


def vad_sections(proc, include_image: bool = False, private_only: bool = False) -> List[Tuple[int, int]]:
    """(start, size) of the process' VADs; image (EXE/DLL) mappings are left out unless asked.

    A smeared or partly paged-out VAD tree is walked as far as possible (warning, no exception)."""
    out: List[Tuple[int, int]] = []
    try:
        for vad in proc.get_vad_root().traverse():
            try:
                start, end = int(vad.get_start()), int(vad.get_end())
                if end <= start:
                    continue
                if not include_image and vad_type(vad) == VAD_IMAGE_MAP:
                    continue
                if private_only and not int(vad.get_private_memory()):
                    continue
                out.append((start, end - start + 1))
            except (exceptions.InvalidAddressException, AttributeError):
                continue
    except (exceptions.InvalidAddressException, RuntimeError, AttributeError) as e:
        vollog.warning(
            f"VAD walk of pid {int(proc.UniqueProcessId)} stopped early after {len(out)} regions: {e!r}"
        )
    return sorted(out)


#: Largest page size accepted in user space. volatility3 2.28.2 decodes some PDPTEs of huge reserved
#: regions as 1 GiB pages (seen in a Windows 10 19041 image: a 4 GiB private VAD of svchost.exe). Reads
#: there return unrelated physical memory, so a hit would be wrongly attributed to the process.
MAX_USER_PAGE = 2 << 20


def page_size_at(layer, offset: int) -> Optional[int]:
    """Page size the layer's translation uses at ``offset`` (None if unknown or invalid)."""
    try:
        return int(layer._translate(offset)[1])  # noqa: SLF001 - no public API for the page size
    except (exceptions.InvalidAddressException, AttributeError, TypeError):
        return None


def mapped_sections(context, layer_name: str, sections: Iterable[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """The mapped parts of ``sections``, without parts that translate through a page larger than
    :data:`MAX_USER_PAGE` (bogus huge pages, see above)."""
    layer = context.layers[layer_name]
    out: List[Tuple[int, int]] = []
    skipped = 0
    for start, size in sections:
        try:
            pieces = list(layer.mapping(start, size, ignore_errors=True))
        except exceptions.InvalidAddressException:
            continue
        for off, sublen, _m, _ml, _layer in pieces:
            ps = page_size_at(layer, off)
            if ps is not None and ps > MAX_USER_PAGE:
                skipped += sublen
                continue
            if out and out[-1][0] + out[-1][1] == off:
                out[-1] = (out[-1][0], out[-1][1] + sublen)
            else:
                out.append((off, sublen))
    if skipped:
        vollog.warning(f"{layer_name}: skipped {skipped:#x} bytes that translate through >2 MiB user pages")
    return out


def process_layer(proc) -> Optional[str]:
    try:
        return proc.add_process_layer()
    except (exceptions.InvalidAddressException, TypeError) as e:
        vollog.warning(f"no process layer for pid {int(proc.UniqueProcessId)}: {e!r}")
        return None


def layer_reader(context, layer_name: str) -> core.Reader:
    layer = context.layers[layer_name]

    def read(off: int, length: int) -> bytes:
        if off < 0:
            length += off
            off = 0
        end = min(off + length, layer.maximum_address + 1)
        if end <= off:
            return b""
        try:
            return layer.read(off, end - off, pad=True)
        except exceptions.InvalidAddressException:
            return b"\x00" * (end - off)

    return read


def scan_patterns(context, layer_name: str, sections, patterns: Sequence[bytes], progress=None):
    """Yield (offset, pattern) for every occurrence of any pattern, in address order."""
    scanner = scanners.MultiStringScanner(list(patterns))
    hits = list(
        context.layers[layer_name].scan(
            context=context, scanner=scanner, sections=sections, progress_callback=progress
        )
    )
    hits.sort()
    return hits


def extract_hits(
    context,
    layer_name: str,
    sections,
    anchors: Sequence[str] = core.ANCHORS,
    want_record: bool = True,
    progress=None,
    complete_only: bool = False,
) -> Iterator[core.Hit]:
    """Anchor scan + tolerant extraction (core.extract_at), skipping anchors inside extracted objects."""
    pats = core.anchor_patterns(anchors)
    lookup = {p: (a, e) for p, a, e in pats}
    read = layer_reader(context, layer_name)
    covered: Dict[str, int] = {}
    hits = scan_patterns(context, layer_name, sections, [p for p, _a, _e in pats], progress)
    hits.sort(key=lambda t: (t[0], lookup[t[1]][0] != core.PRIMARY_ANCHOR))
    for off, pat in hits:
        a, enc = lookup[pat]
        if enc == "utf-16-le" and off % 2:
            continue
        if off < covered.get(enc, -1):
            continue
        h = core.extract_at(read, off, a, enc, want_record=want_record)
        if h is None or (complete_only and not h.complete):
            continue
        if h.complete:
            covered[enc] = max(covered.get(enc, -1), h.end)
        yield h


def physical_layer(context, kernel_name: str) -> str:
    return context.layers[context.modules[kernel_name].layer_name].config["memory_layer"]


def whole_layer(context, layer_name: str) -> List[Tuple[int, int]]:
    layer = context.layers[layer_name]
    return [(layer.minimum_address, layer.maximum_address - layer.minimum_address + 1)]


def all_processes(context, kernel_name: str, scan: bool = False):
    """EPROCESS objects from the active process list; with ``scan`` also from pool scanning."""
    seen: Set[int] = set()
    try:
        for proc in pslist.PsList.list_processes(context, kernel_name):
            seen.add(proc.vol.offset)
            yield proc
    except exceptions.InvalidAddressException as e:
        vollog.warning(f"process list walk stopped early (smeared image?): {e}")
    if not scan:
        return
    kernel = context.modules[kernel_name]
    for proc in psscan.PsScan.scan_processes(context, kernel_name):
        try:
            if proc.vol.layer_name != kernel.layer_name:
                proc = psscan.PsScan.virtual_process_from_physical(context, kernel_name, proc)
                if proc is None:
                    continue
            if proc.vol.offset in seen:
                continue
            seen.add(proc.vol.offset)
            yield proc
        except exceptions.InvalidAddressException:
            continue


class ClaudeProc:
    """A Claude Code process with what the PEB told about it."""

    def __init__(self, proc, info: Dict[str, object]):
        self.proc = proc
        self.pid = int(proc.UniqueProcessId)
        self.ppid = int(proc.InheritedFromUniqueProcessId)
        self.name = proc_name(proc)
        self.image = info.get("image")
        self.cmdline = info.get("cmdline")
        self.cwd = info.get("cwd")
        self.env: Dict[str, str] = info.get("env") or {}  # type: ignore[assignment]


def claude_processes(context, kernel_name: str, pids=None, scan: bool = False) -> List[ClaudeProc]:
    out: List[ClaudeProc] = []
    seen: Set[int] = set()
    for proc in all_processes(context, kernel_name, scan):
        try:
            pid = int(proc.UniqueProcessId)
            if pids and pid not in pids:
                continue
            name = proc_name(proc)
            info = peb_info(context, proc)
        except exceptions.InvalidAddressException:
            continue
        if pid in seen:
            continue
        if is_claude_process(name, info.get("image"), info.get("cmdline")):  # type: ignore[arg-type]
            seen.add(pid)
            out.append(ClaudeProc(proc, info))
    return out


class PageOwners:
    """Physical page -> processes whose VADs map it (built from each process layer's mapping())."""

    def __init__(self, context, kernel_name: str, claude_pids: Iterable[int] = ()):
        self.names: Dict[int, str] = {}
        self.pages: Dict[int, object] = {}
        self.prefer = set(claude_pids)
        phys = physical_layer(context, kernel_name)
        for proc in all_processes(context, kernel_name):
            try:
                pid = int(proc.UniqueProcessId)
                self.names[pid] = proc_name(proc)
            except exceptions.InvalidAddressException:
                continue
            layer_name = process_layer(proc)
            if not layer_name:
                continue
            layer = context.layers[layer_name]
            for start, size in vad_sections(proc, include_image=True):
                try:
                    maps = list(layer.mapping(start, size, ignore_errors=True))
                except exceptions.InvalidAddressException:
                    continue
                for o, _s, moff, mlen, mlayer in maps:
                    if mlayer != phys:
                        continue
                    ps = page_size_at(layer, o)
                    if ps is not None and ps > MAX_USER_PAGE:
                        continue
                    for p in range(moff & ~(PAGE - 1), moff + mlen, PAGE):
                        cur = self.pages.get(p)
                        if cur is None:
                            self.pages[p] = pid
                        elif isinstance(cur, int):
                            if cur != pid:
                                self.pages[p] = [cur, pid]
                        elif pid not in cur:  # type: ignore[operator]
                            cur.append(pid)  # type: ignore[union-attr]

    def pids(self, paddr: int) -> List[int]:
        cur = self.pages.get(paddr & ~(PAGE - 1))
        if cur is None:
            return []
        return [cur] if isinstance(cur, int) else list(cur)  # type: ignore[arg-type]

    def label(self, paddr: int) -> str:
        return owner_label(self.pids(paddr), self.names, self.prefer)


# --------------------------------------------------------------------------------------------
# File objects (Files plugin and --filecache)
# --------------------------------------------------------------------------------------------


def file_object_name(fobj) -> Optional[str]:
    try:
        name = fobj.FileName.String
        return str(name) if name else None
    except (exceptions.InvalidAddressException, AttributeError, UnicodeDecodeError, TypeError):
        return None


def file_object_size(context, kernel_name: str, fobj) -> Optional[int]:
    """FileSize from the SharedCacheMap, else from the FsContext common FCB header (offset 0x20 on x64)."""
    try:
        scm = fobj.SectionObjectPointer.SharedCacheMap.dereference().cast("_SHARED_CACHE_MAP")
        if scm.is_valid():
            v = int(scm.FileSize.QuadPart)
            if 0 <= v < 1 << 40:
                return v
    except (exceptions.InvalidAddressException, AttributeError):
        pass
    try:
        kernel = context.modules[kernel_name]
        if context.layers[kernel.layer_name].bits_per_register != 64:
            return None
        fs = int(fobj.FsContext)
        if not fs:
            return None
        v = int.from_bytes(context.layers[kernel.layer_name].read(fs + 0x20, 8), "little", signed=True)
        return v if 0 <= v < 1 << 40 else None
    except (exceptions.InvalidAddressException, AttributeError):
        return None


def read_cached_file(context, kernel_name: str, fobj) -> Tuple[Optional[bytes], List[str]]:
    """Cached content of a file from its DataSectionObject (physical pages) and SharedCacheMap (system
    cache views), using the same get_available_pages() machinery as windows.dumpfiles. Missing pages are
    zero-filled. Returns (content or None, list of caches used)."""
    kernel = context.modules[kernel_name]
    primary = context.layers[kernel.layer_name]
    memory = context.layers[primary.config["memory_layer"]]
    pieces: List[Tuple[int, bytes]] = []
    used: List[str] = []
    try:
        sop = fobj.SectionObjectPointer
    except exceptions.InvalidAddressException:
        return None, used
    try:
        ca = sop.DataSectionObject.dereference().cast("_CONTROL_AREA")
        if ca.is_valid():
            for moff, foff, size in ca.get_available_pages():
                if foff + size > MAX_CACHED_FILE:
                    continue
                pieces.append((foff, memory.read(moff, size, pad=True)))
                if "dat" not in used:
                    used.append("dat")
    except (exceptions.InvalidAddressException, AttributeError):
        pass
    try:
        scm = sop.SharedCacheMap.dereference().cast("_SHARED_CACHE_MAP")
        if scm.is_valid():
            for voff, foff, size in scm.get_available_pages():
                if foff + size > MAX_CACHED_FILE:
                    continue
                pieces.append((foff, primary.read(voff, size, pad=True)))
                if "vacb" not in used:
                    used.append("vacb")
    except (exceptions.InvalidAddressException, AttributeError):
        pass
    if not pieces or not any(any(d) for _f, d in pieces):
        return None, used  # nothing, or only views whose pages are not resident
    end = max(f + len(d) for f, d in pieces)
    buf = bytearray(end)
    for f, d in pieces:
        if any(d):
            buf[f : f + len(d)] = d
    return bytes(buf), used


class ArtifactFile:
    def __init__(self, path: str, kind: str):
        self.path = path
        self.kind = kind
        self.objects: List[object] = []
        self.mft: List[MftRecord] = []


def all_file_object_names(context, kernel_name: str) -> Dict[str, Tuple[str, List[object]]]:
    """Every FILE_OBJECT found by pool scanning, by lower-case path: (path, objects)."""
    out: Dict[str, Tuple[str, List[object]]] = {}
    try:
        for fobj in filescan.FileScan.scan_files(context, kernel_name):
            name = file_object_name(fobj)
            if name:
                out.setdefault(name.lower(), (name, []))[1].append(fobj)
    except exceptions.InvalidAddressException as e:
        vollog.warning(f"file object scan stopped early: {e}")
    return out


def claude_file_objects(context, kernel_name: str) -> Dict[str, ArtifactFile]:
    """Claude Code artifact paths named by FILE_OBJECTs found by pool scanning (lower-case path -> file)."""
    out: Dict[str, ArtifactFile] = {}
    for key, (name, objs) in all_file_object_names(context, kernel_name).items():
        kind = core.artifact_kind(name)
        if kind is not None:
            out[key] = ArtifactFile(name, kind)
            out[key].objects.extend(objs)
    return out


# --------------------------------------------------------------------------------------------
# NTFS MFT records in RAM. Windows caches the MFT like any file, and a record is not wiped when its
# file is deleted (only the in-use flag is cleared), so purged transcripts keep their name, parent
# folder and timestamps; files smaller than about 700 bytes keep their content (resident $DATA).
# --------------------------------------------------------------------------------------------

MFT_RECORD = 1024
_CONTENT_SESSION = re.compile(rb'"session(?:Id|_id)"\s*:\s*"(' + _UUID.encode() + rb')"', re.I)
_ROOT_RECORD = 5
_WIN_EPOCH = 116444736000000000


class MftRecord:
    __slots__ = ("offset", "number", "seq", "lsn", "in_use", "is_dir", "names", "modified", "created", "size", "data")

    def __init__(self, offset: int, number: int, seq: int, flags: int):
        self.offset, self.number, self.seq = offset, number, seq
        self.lsn = 0  # $LogFile sequence number of the last change: the highest is the newest copy
        self.in_use, self.is_dir = bool(flags & 1), bool(flags & 2)
        self.names: List[Tuple[str, int, int]] = []  # (name, parent record, parent sequence)
        self.modified = self.created = 0
        self.size = 0
        self.data: Optional[bytes] = None

    @property
    def name(self) -> str:
        return self.names[0][0] if self.names else ""


def wintime(t: int) -> str:
    """FILETIME (100 ns since 1601) as ISO 8601 UTC, '' if implausible."""
    if not (_WIN_EPOCH < t < _WIN_EPOCH + 130 * 365 * 86400 * 10**7):
        return ""
    secs, rest = divmod(t - _WIN_EPOCH, 10**7)
    d = datetime.datetime.fromtimestamp(secs, datetime.timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S") + f".{rest // 10000:03d}Z"


def parse_mft_record(buf: bytes, offset: int = 0) -> Optional[MftRecord]:
    """One 1024-byte FILE record with its update-sequence fixups applied; None if not a valid base record."""
    if len(buf) < MFT_RECORD or buf[:4] != b"FILE":
        return None
    usa_ofs, usa_cnt = struct.unpack_from("<HH", buf, 4)
    if usa_cnt != MFT_RECORD // 512 + 1 or not 0x28 <= usa_ofs <= 0x30:
        return None
    rec = bytearray(buf[:MFT_RECORD])
    usn = rec[usa_ofs : usa_ofs + 2]
    # On disk every sector ends with the update sequence number; NTFS puts the real bytes back when it
    # reads a record, so copies in RAM are usually already fixed up. Undo it only if all sectors still
    # carry the number.
    if all(rec[i * 512 - 2 : i * 512] == usn for i in range(1, usa_cnt)):
        for i in range(1, usa_cnt):
            rec[i * 512 - 2 : i * 512] = rec[usa_ofs + 2 * i : usa_ofs + 2 * i + 2]
    seq, _links, attr_ofs, flags, used = struct.unpack_from("<HHHHI", rec, 16)
    base_ref = struct.unpack_from("<Q", rec, 32)[0]
    number = struct.unpack_from("<I", rec, 44)[0] if usa_ofs == 0x30 else -1
    if base_ref or not 0x38 <= attr_ofs < used <= MFT_RECORD:
        return None  # extension records hold only spill-over attributes
    r = MftRecord(offset, number, seq, flags)
    r.lsn = struct.unpack_from("<Q", rec, 8)[0]
    pos = attr_ofs
    while pos + 16 <= used:
        atype, alen = struct.unpack_from("<II", rec, pos)
        if atype == 0xFFFFFFFF or alen < 16 or pos + alen > used:
            break
        nonres = rec[pos + 8]
        if not nonres:
            clen, cofs = struct.unpack_from("<IH", rec, pos + 16)
            body = bytes(rec[pos + cofs : pos + cofs + clen]) if pos + cofs + clen <= pos + alen else b""
            if atype == 0x10 and len(body) >= 16:  # $STANDARD_INFORMATION
                r.created, r.modified = struct.unpack_from("<QQ", body, 0)
            elif atype == 0x30 and len(body) >= 66:  # $FILE_NAME
                parent = struct.unpack_from("<Q", body, 0)[0]
                nlen, nspace = body[64], body[65]
                if nspace != 2 and 66 + 2 * nlen <= len(body):  # skip DOS 8.3 names
                    try:
                        nm = body[66 : 66 + 2 * nlen].decode("utf-16-le")
                    except UnicodeDecodeError:
                        nm = ""
                    if nm:
                        r.names.append((nm, parent & 0xFFFFFFFFFFFF, parent >> 48))
                        if not r.size:
                            r.size = struct.unpack_from("<Q", body, 48)[0]
                if not r.modified:
                    r.created, r.modified = struct.unpack_from("<QQ", body, 8)
            elif atype == 0x80 and rec[pos + 9] == 0:  # unnamed resident $DATA: the file's content
                r.data = body
                r.size = len(body)
        elif atype == 0x80 and rec[pos + 9] == 0 and alen >= 0x40:
            r.size = struct.unpack_from("<Q", rec, pos + 0x30)[0]
        pos += alen
    return r if r.names else None


def mft_records_in_layer(context, layer_name: str, progress=None) -> List[MftRecord]:
    """Every parseable MFT FILE record in a (physical) layer (cached MFT pages and NTFS's own buffers)."""
    read = layer_reader(context, layer_name)
    out: List[MftRecord] = []
    for off, _pat in scan_patterns(
        context, layer_name, whole_layer(context, layer_name), [b"FILE0\x00\x03\x00", b"FILE*\x00\x03\x00"], progress
    ):
        r = parse_mft_record(read(off, MFT_RECORD), off)
        if r is not None:
            out.append(r)
    return out


def mft_paths(records: Sequence[MftRecord]) -> List[Tuple[str, MftRecord]]:
    """Full paths (``\\Users\\u\\...``, like FILE_OBJECT names) of the records, by following parent
    record numbers through the other records found. A folder that is not in RAM shows as ``\\?``."""
    by_num: Dict[int, List[MftRecord]] = {}
    for r in records:
        if r.number >= 0:
            by_num.setdefault(r.number, []).append(r)

    def folder(num: int, seq: int) -> Optional[MftRecord]:
        cands = [c for c in by_num.get(num, ()) if c.is_dir]
        same = [c for c in cands if c.seq == seq]
        best = same or cands
        return max(best, key=lambda c: c.in_use) if best else None

    cache: Dict[Tuple[int, int], str] = {}

    def path_of(num: int, seq: int, depth: int = 0) -> str:
        if num == _ROOT_RECORD:
            return ""
        key = (num, seq)
        if key in cache:
            return cache[key]
        d = folder(num, seq)
        if d is None or depth > 64:
            p = "\\?"
        else:
            nm, pnum, pseq = d.names[0]
            p = path_of(pnum, pseq, depth + 1) + "\\" + nm
        cache[key] = p
        return p

    out = []
    for r in records:
        for nm, pnum, pseq in r.names[:1]:
            out.append((path_of(pnum, pseq) + "\\" + nm, r))
    return out


def write_private(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` with mode 0600 (the only files these plugins write)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


# --------------------------------------------------------------------------------------------
# Requirements and shared plugin code
# --------------------------------------------------------------------------------------------


def _common_requirements() -> List[interfaces.configuration.RequirementInterface]:
    return [
        requirements.ModuleRequirement(
            name="kernel", description="Windows kernel", architectures=["Intel32", "Intel64"]
        ),
        requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
        requirements.VersionRequirement(name="psscan", component=psscan.PsScan, version=(2, 0, 0)),
        requirements.VersionRequirement(
            name="multistring", component=scanners.MultiStringScanner, version=(1, 0, 0)
        ),
        requirements.ListRequirement(
            name="pid", description="Only these Claude Code PIDs", element_type=int, optional=True
        ),
        requirements.BooleanRequirement(
            name="scan-processes",
            description="Also find Claude processes by pool scanning for EPROCESS (unlinked or smeared lists)",
            default=False,
            optional=True,
        ),
    ]


def _physical_requirements() -> List[interfaces.configuration.RequirementInterface]:
    return [
        requirements.BooleanRequirement(
            name="physical",
            description="Also scan all physical memory (freed pages)",
            default=False,
            optional=True,
        ),
        requirements.BooleanRequirement(
            name="owners",
            description="With --physical: name the process whose VADs map each physical hit (slower)",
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


class _Common:
    """Helpers shared by the plugins (a mixin, not a plugin)."""

    def _kernel(self) -> str:
        return self.config["kernel"]  # type: ignore[attr-defined]

    def _claude(self) -> List[ClaudeProc]:
        found = claude_processes(
            self.context,  # type: ignore[attr-defined]
            self._kernel(),
            self.config.get("pid"),  # type: ignore[attr-defined]
            self.config.get("scan-processes", False),  # type: ignore[attr-defined]
        )
        _no_claude_warning(bool(found))
        return found

    def _owners(self, claude: Iterable[ClaudeProc]) -> Optional[PageOwners]:
        if not (self.config.get("physical") and self.config.get("owners")):  # type: ignore[attr-defined]
            return None
        return PageOwners(self.context, self._kernel(), [c.pid for c in claude])  # type: ignore[attr-defined]

    def _phys(self) -> Tuple[str, List[Tuple[int, int]]]:
        phys = physical_layer(self.context, self._kernel())  # type: ignore[attr-defined]
        return phys, whole_layer(self.context, phys)  # type: ignore[attr-defined]

    @staticmethod
    def _na(v):
        return v if v not in (None, "") else renderers.NotAvailableValue()


# --------------------------------------------------------------------------------------------
# Sessions
# --------------------------------------------------------------------------------------------


class Sessions(interfaces.plugins.PluginInterface, _Common):
    """One row per Claude Code process: identity, project, session IDs, account and secret inventory."""

    _required_framework_version = (2, 0, 0)
    _version = (2, 0, 0)
    hidden = True  # run it as claudecode.Sessions (any OS); see plugins/claudecode.py

    @classmethod
    def get_requirements(cls):
        return _common_requirements() + [
            requirements.VersionRequirement(name="handles", component=handles.Handles, version=(4, 0, 0)),
        ]

    def _open_files(self, proc) -> List[str]:
        """Names of the files the process has handles to."""
        out: List[str] = []
        kernel = self._kernel()
        try:
            type_map = handles.Handles.get_type_map(context=self.context, kernel_module_name=kernel)
            cookie = handles.Handles.find_cookie(context=self.context, kernel_module_name=kernel)
            for entry in handles.Handles.handles(self.context, kernel, proc.ObjectTable):
                try:
                    if entry.get_object_type(type_map, cookie) == "File":
                        name = file_object_name(entry.Body.cast("_FILE_OBJECT"))
                        if name:
                            out.append(name)
                except (exceptions.InvalidAddressException, AttributeError):
                    continue
        except (exceptions.InvalidAddressException, AttributeError) as e:
            vollog.info(f"handle table of pid {int(proc.UniqueProcessId)} not readable: {e!r}")
        return out

    def _generator(self):
        for c in self._claude():
            red = core.Redactor()
            sessions: Set[str] = set()
            sid = c.env.get("CLAUDE_CODE_SESSION_ID")
            if sid:
                sessions.add(sid)
            for path in self._open_files(c.proc):
                if core.artifact_kind(path) in ("transcript", "session-env", "bash-tool-output"):
                    s = core.session_from_path(path)
                    if s:
                        sessions.add(s)
            n_rec = 0
            accounts: Set[str] = set()
            layer_name = process_layer(c.proc)
            if layer_name:
                sections = mapped_sections(self.context, layer_name, vad_sections(c.proc))
                for h in extract_hits(self.context, layer_name, sections, progress=self._progress_callback):
                    r = core.record_from_hit(h, f"pid {c.pid} va {h.offset:#x}", red)
                    if r and r.session:
                        sessions.add(r.session)
                        n_rec += 1
                read = layer_reader(self.context, layer_name)
                pats = {
                    b"accountUuid": "utf-8",
                    "accountUuid".encode("utf-16-le"): "utf-16-le",
                    b"sk-ant-": "utf-8",
                    "sk-ant-".encode("utf-16-le"): "utf-16-le",
                }
                for off, pat in scan_patterns(self.context, layer_name, sections, list(pats)):
                    enc = pats[pat]
                    raw = read(off, 512 if enc == "utf-16-le" else 256)
                    txt = (
                        raw.decode(enc, "ignore").split("\x00")[0]
                        if enc == "utf-16-le"
                        else raw.decode("latin-1")
                    )
                    if pat.startswith(b"a"):
                        m = _ACCOUNT_RE.match(txt)
                        if m:
                            accounts.add(core.hash12(m.group(1)))
                    else:
                        red.redact(txt.split("\x00")[0])
            sec_txt = "; ".join(
                f"{k}={n} [{','.join(h)}]"
                for k, (n, h) in sorted(red.counts().items())
                if k != "email" and not k.startswith("id-")
            )
            env_names = sorted(k for k in c.env if k.upper().startswith(("CLAUDE", "ANTHROPIC")))
            yield 0, (
                c.pid,
                c.ppid,
                c.name,
                self._na(proc_start(c.proc)),
                self._na(c.image),
                self._na(claude_version(c.image, c.cmdline)),  # type: ignore[arg-type]
                self._na(c.cwd),
                ",".join(sorted(sessions)) or renderers.NotAvailableValue(),
                n_rec,
                ("yes " + ",".join(sorted(accounts))) if accounts else "no",
                sec_txt or "none",
                core.Redactor().redact(c.cmdline or "")[:300] or renderers.NotAvailableValue(),  # type: ignore[arg-type]
                str(len(env_names)),
            )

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


class Commands(interfaces.plugins.PluginInterface, _Common):
    """Shells started by Claude Code's Bash tool (Git Bash) or PowerShell tool, live and from memory."""

    _required_framework_version = (2, 0, 0)
    _version = (2, 0, 0)
    hidden = True  # run it as claudecode.Commands (any OS); see plugins/claudecode.py

    @classmethod
    def get_requirements(cls):
        return (
            _common_requirements()
            + _physical_requirements()
            + [
                requirements.BooleanRequirement(
                    name="history",
                    description="Also recover commands from Claude's memory (tool calls, spawn strings of exited shells)",
                    default=True,
                    optional=True,
                ),
            ]
        )

    def _row(self, source, pid, ppid, chain, comm, cwd, command, session, tool_id, when, where, red):
        na = self._na
        return 0, (
            source,
            pid if pid is not None else renderers.NotApplicableValue(),
            ppid if ppid is not None else renderers.NotApplicableValue(),
            chain,
            comm,
            na(cwd),
            red.redact(command),
            na(session),
            na(tool_id) if tool_id is not None else renderers.NotApplicableValue(),
            na(when),
            na(where),
        )

    def _live(self, claude: List[ClaudeProc], red, seen_cmds: Set[str]):
        kernel = self._kernel()
        procs = []
        parents: Dict[int, Tuple[int, Optional[float]]] = {}
        for proc in all_processes(self.context, kernel, self.config.get("scan-processes", False)):
            try:
                pid = int(proc.UniqueProcessId)
                parents[pid] = (int(proc.InheritedFromUniqueProcessId), proc_create_time(proc))
                procs.append(proc)
            except exceptions.InvalidAddressException:
                continue
        roots = {c.pid for c in claude}
        for proc in procs:
            pid = int(proc.UniqueProcessId)
            if pid in roots:
                continue
            chain = chain_to_roots(pid, parents, roots)
            info = None
            if chain is None:
                # Not below a Claude process we know of: still report a shell that runs a Bash-tool
                # wrapper (Claude exited, or runs under node.exe/bun we did not recognise).
                name = proc_name(proc).lower()
                if not name.startswith(("bash", "sh.exe", "node", "bun", "pwsh", "powershell", "cmd")):
                    continue
                info = peb_info(self.context, proc)
                if not bash_wrapper_in_cmdline(str(info.get("cmdline") or "")):
                    continue
                chain = [pid]
            if info is None:
                info = peb_info(self.context, proc)
            cmdline = str(info.get("cmdline") or "")
            env: Dict[str, str] = info.get("env") or {}  # type: ignore[assignment]
            parsed = bash_wrapper_in_cmdline(cmdline) if cmdline else None
            cmd = parsed["command"] if parsed else cmdline
            if parsed:
                seen_cmds.add(parsed["command"])
            where = []
            if parsed and parsed.get("cwd_file"):
                where.append(parsed["cwd_file"])
            if env.get("CLAUDECODE"):
                where.append(f"CLAUDECODE={env['CLAUDECODE']}")
            if not where:
                where.append(f"eprocess {proc.vol.offset:#x}")
            yield self._row(
                "live:bash-tool" if parsed else "live:child",
                pid,
                int(proc.InheritedFromUniqueProcessId),
                "->".join(str(p) for p in chain),
                proc_name(proc),
                info.get("cwd"),
                cmd or "",
                env.get("CLAUDE_CODE_SESSION_ID"),
                None,
                proc_start(proc),
                " ".join(where),
                red,
            )

    def _tool_uses(self, layer_name, sections, red, seen_ids, seen_cmds, label, pid, chain):
        """Shell tool calls in extracted JSON (records, API bodies, bare blocks) of one layer."""
        for h in extract_hits(
            self.context,
            layer_name,
            sections,
            ('"type":"tool_use"',),
            want_record=False,
            progress=self._progress_callback,
            complete_only=True,
        ):
            for tu in core.shell_tool_uses(h.obj):
                key = tu["id"] or ("cmd:" + tu["command"])
                if key in seen_ids:
                    continue
                seen_ids.add(key)
                seen_cmds.add(tu["command"])
                src, where = label(h.offset)
                yield self._row(
                    src + ":tool_use",
                    None,
                    pid(h.offset),
                    chain(h.offset),
                    tu["tool"],
                    tu.get("cwd"),
                    tu["command"],
                    tu.get("session"),
                    tu["id"] or "",
                    tu.get("when"),
                    where,
                    red,
                )

    def _spawns(self, layer_name, sections, red, seen_cmds, label, pid, chain):
        """Bash-tool wrapper strings (spawn argv) in UTF-8 and UTF-16LE."""
        read = layer_reader(self.context, layer_name)
        pats = {b"eval '": "utf-8", "eval '".encode("utf-16-le"): "utf-16-le"}
        for off, pat in scan_patterns(
            self.context, layer_name, sections, list(pats), self._progress_callback
        ):
            enc = pats[pat]
            w = 2 if enc == "utf-16-le" else 1
            if w == 2 and off % 2:
                continue
            back = 4096 * w
            buf = read(off - back, back + 65536 * w)
            rel_target = min(off, back)
            for rel, parsed in core.find_bash_wrappers(buf, enc):
                if rel != rel_target:
                    continue
                if parsed["command"] in seen_cmds:
                    continue
                seen_cmds.add(parsed["command"])
                src, where = label(off)
                yield self._row(
                    src + ":spawn-argv",
                    None,
                    pid(off),
                    chain(off),
                    "bash",
                    None,
                    parsed["command"],
                    None,
                    None,
                    None,
                    (parsed["cwd_file"] + " " if parsed["cwd_file"] else "")
                    + where
                    + (" utf-16le" if w == 2 else ""),
                    red,
                )

    def _generator(self):
        claude = self._claude()
        red = core.Redactor()
        seen_cmds: Set[str] = set()
        seen_ids: Set[str] = set()
        yield from self._live(claude, red, seen_cmds)
        for c in claude if self.config.get("history", True) else []:
            layer_name = process_layer(c.proc)
            if not layer_name:
                continue
            sections = mapped_sections(self.context, layer_name, vad_sections(c.proc))
            label = lambda off, c=c: ("memory", f"pid {c.pid} va {off:#x}")  # noqa: E731
            pid = lambda off, c=c: c.pid  # noqa: E731
            chain = lambda off, c=c: str(c.pid)  # noqa: E731
            yield from self._tool_uses(layer_name, sections, red, seen_ids, seen_cmds, label, pid, chain)
            yield from self._spawns(layer_name, sections, red, seen_cmds, label, pid, chain)
        if self.config.get("physical"):
            owners = self._owners(claude)
            phys, sections = self._phys()

            def plabel(off):
                return "physical", phys_source(off, owners.label(off) if owners else None)

            def ppid(off):
                p = owners.pids(off) if owners else []
                return p[0] if len(p) == 1 else None

            def pchain(off):
                p = ppid(off)
                return str(p) if p is not None else "-"

            yield from self._tool_uses(phys, sections, red, seen_ids, seen_cmds, plabel, ppid, pchain)
            yield from self._spawns(phys, sections, red, seen_cmds, plabel, ppid, pchain)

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
# Prompts
# --------------------------------------------------------------------------------------------


class Prompts(interfaces.plugins.PluginInterface, _Common):
    """What the user typed and what the agent answered or ran, from conversation messages in memory."""

    _required_framework_version = (2, 0, 0)
    _version = (2, 0, 0)
    hidden = True  # run it as claudecode.Prompts (any OS); see plugins/claudecode.py

    @classmethod
    def get_requirements(cls):
        return (
            _common_requirements()
            + _physical_requirements()
            + [
                requirements.BooleanRequirement(
                    name="injected",
                    description="Also show context Claude Code injected itself (system reminders)",
                    default=False,
                    optional=True,
                ),
            ]
        )

    def _collect(self, layer_name, sections, source, agg):
        read = layer_reader(self.context, layer_name)
        for h in extract_hits(
            self.context,
            layer_name,
            sections,
            core.PROMPT_ANCHORS,
            want_record=False,
            progress=self._progress_callback,
        ):
            obj = core.prompt_object(h)
            if obj is None:
                continue
            if core.embedded_in_source(read(h.offset - 2, 2), h.encoding):
                continue  # an example string inside Claude's own JavaScript, not conversation data
            src = source(h.offset) if callable(source) else source
            if not h.complete:
                src += "-partial"  # history entry with an overwritten end
            for m in core.messages_from_obj(obj):
                k = (m.role, m.kind, m.text)
                e = agg.setdefault(
                    k,
                    {
                        "order": m.order,
                        "copies": 0,
                        "first": h.offset,
                        "src": set(),
                        "when": "",
                        "session": "",
                        "project": "",
                    },
                )
                e["when"] = e["when"] or m.when
                e["session"] = e["session"] or m.session
                e["project"] = e["project"] or m.project
                e["copies"] += 1
                e["src"].add(src)
                if m.order >= 0 and (e["order"] < 0 or m.order > e["order"]):
                    e["order"] = m.order

    def _generator(self):
        red = core.Redactor()
        agg: Dict[Tuple[str, str, str], dict] = {}
        claude = self._claude()
        for c in claude:
            layer_name = process_layer(c.proc)
            if layer_name:
                self._collect(
                    layer_name,
                    mapped_sections(self.context, layer_name, vad_sections(c.proc)),
                    f"pid {c.pid}",
                    agg,
                )
        if self.config.get("physical"):
            owners = self._owners(claude)
            phys, sections = self._phys()
            self._collect(
                phys, sections, (lambda off: f"phys ({owners.label(off)})") if owners else "phys", agg
            )
        history = {t for (r, k, t) in agg if k == "history"}
        rows = []
        for (role, kind, text), e in agg.items():
            if (role == "system" or kind == "injected") and not self.config.get("injected"):
                continue
            rows.append((prompt_sort_key(e["when"], e["order"], e["first"]), role, kind, text, e))
        rows.sort(key=lambda r: r[0])
        for _k, role, kind, text, e in rows:
            yield 0, (
                e["when"] or renderers.NotAvailableValue(),
                role,
                kind,
                typed_flag(role, kind, text, history),
                e["session"] or renderers.NotAvailableValue(),
                e["project"] or renderers.NotAvailableValue(),
                str(e["order"]) if e["order"] >= 0 else "-",
                e["copies"],
                ",".join(sorted(e["src"])),
                red.redact(text).replace("\n", " / ")[:2000],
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
# Transcript
# --------------------------------------------------------------------------------------------


class Transcript(interfaces.plugins.PluginInterface, _Common):
    """Transcript records recovered from memory, ordered by the parentUuid chain; conflicts are shown."""

    _required_framework_version = (2, 0, 0)
    _version = (2, 0, 0)
    hidden = True  # run it as claudecode.Transcript (any OS); see plugins/claudecode.py

    @classmethod
    def get_requirements(cls):
        return (
            _common_requirements()
            + _physical_requirements()
            + [
                requirements.VersionRequirement(
                    name="filescan", component=filescan.FileScan, version=(2, 0, 0)
                ),
                requirements.BooleanRequirement(
                    name="filecache",
                    description="Also scan cached content of ~/.claude files (FILE_OBJECT caches)",
                    default=False,
                    optional=True,
                ),
                requirements.StringRequirement(
                    name="dump-dir",
                    description="Write redacted JSONL + manifest here",
                    optional=True,
                    default=None,
                ),
            ]
        )

    def _process_hits(self, claude) -> Iterator[Tuple[core.Hit, str]]:
        for c in claude:
            layer_name = process_layer(c.proc)
            if not layer_name:
                continue
            for h in extract_hits(
                self.context,
                layer_name,
                mapped_sections(self.context, layer_name, vad_sections(c.proc)),
                progress=self._progress_callback,
            ):
                yield h, f"pid {c.pid} va {h.offset:#x}"

    def _physical_hits(self, claude) -> Iterator[Tuple[core.Hit, str]]:
        owners = self._owners(claude)
        phys, sections = self._phys()
        for h in extract_hits(self.context, phys, sections, progress=self._progress_callback):
            yield h, phys_source(h.offset, owners.label(h.offset) if owners else None)

    def _filecache_hits(self) -> Iterator[Tuple[core.Hit, str]]:
        kernel = self._kernel()
        for art in claude_file_objects(self.context, kernel).values():
            if art.kind in core.SECRET_FILE_KINDS or art.kind not in _SCAN_KINDS:
                continue
            for fobj in art.objects:
                buf, _used = read_cached_file(self.context, kernel, fobj)
                if not buf:
                    continue
                for h in core.scan_buffer(buf):
                    yield h, f"filecache {art.path} off {h.offset}"
                break

    def _generator(self):
        red = core.Redactor()
        claude = self._claude()
        recs: List[core.Record] = []
        hits: List[Tuple[core.Hit, str]] = []
        sources = [self._process_hits(claude)]
        if self.config.get("physical"):
            sources.append(self._physical_hits(claude))
        if self.config.get("filecache"):
            sources.append(self._filecache_hits())
        for src in sources:
            for h, where in src:
                r = core.record_from_hit(h, where, red)
                if r is None:
                    continue
                recs.append(r)
                hits.append((h, where))
        merged = core.merge(recs)
        timeline = core.build_timeline(merged)
        if self.config.get("dump-dir"):
            self._write_dump(timeline, hits, red)
        na = renderers.NotAvailableValue
        for depth, r, parent_missing in timeline:
            yield depth, self._cols(r, r.conflict_label, parent_missing, red)
            for v in r.variants:
                yield depth, self._cols(v, f"variant of {r.uuid or na()}", parent_missing, red)

    @staticmethod
    def _cols(r: core.Record, conflict: str, parent_missing: bool, red: core.Redactor):
        na = renderers.NotAvailableValue
        return (
            r.timestamp or na(),
            r.rtype or na(),
            r.uuid or na(),
            r.parent or na(),
            r.session or na(),
            ",".join(r.tools),
            red.redact(r.summary),  # again: ids learned after this record was built
            "complete" if r.complete else "fragment",
            r.integrity,
            conflict,
            "yes" if parent_missing else "no",
            len(r.sources),
            r.sources[0],
        )

    def _write_dump(self, timeline, hits, red: core.Redactor) -> None:
        """Redacted JSONL (chain order) + manifest with every source offset and SHA-256; mode 0600."""
        lines = []
        conflicts = []
        for _d, r, _pm in timeline:
            if r.complete and r.raw is not None:
                lines.append(json.dumps(red.redact_obj(r.raw), ensure_ascii=False, separators=(",", ":")))
            else:
                lines.append(
                    json.dumps(
                        {"_fragment": True, "text": red.redact(r.text or ""), "uuid": r.uuid}, ensure_ascii=False
                    )
                )
            if r.variants:
                conflicts.append(
                    {
                        "uuid": r.uuid,
                        "primary_sources": r.sources,
                        "variants": [
                            {
                                "sources": v.sources,
                                "integrity": v.integrity,
                                "record": red.redact_obj(v.raw) if v.raw is not None else red.redact(v.text or ""),
                            }
                            for v in r.variants
                        ],
                    }
                )
        body = ("\n".join(lines) + "\n").encode("utf-8")
        out = os.path.abspath(self.config["dump-dir"])
        os.makedirs(out, mode=0o700, exist_ok=True)
        write_private(os.path.join(out, "transcript.redacted.jsonl"), body)
        manifest = {
            "plugin": "claudecode.Transcript",
            "version": ".".join(map(str, self._version)),
            "records": len(lines),
            "jsonl_sha256": hashlib.sha256(body).hexdigest(),
            "conflicts": conflicts,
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


# --------------------------------------------------------------------------------------------
# Screen
# --------------------------------------------------------------------------------------------


class Screen(interfaces.plugins.PluginInterface, _Common):
    """Conversation text as rendered by Claude Code's terminal UI (ANSI write buffers in its heap).

    Lower fidelity than Transcript (no uuids or times, wrapped as displayed) but it survives a purge while
    the process lives. Only non-image memory is scanned, so text inside claude.exe itself is not reported."""

    _required_framework_version = (2, 0, 0)
    _version = (2, 0, 0)
    hidden = True  # run it as claudecode.Screen (any OS); see plugins/claudecode.py

    @classmethod
    def get_requirements(cls):
        return (
            _common_requirements()
            + _physical_requirements()
            + [
                requirements.IntRequirement(
                    name="min-copies",
                    description="Only lines seen at least this often",
                    default=1,
                    optional=True,
                ),
                requirements.BooleanRequirement(
                    name="all-buffers",
                    description="With --physical: keep render buffers without Claude Code's glyphs/colours too",
                    default=False,
                    optional=True,
                ),
            ]
        )

    def _lines(
        self, layer_name, sections, claude_only: bool = False
    ) -> Tuple[Dict[str, int], Dict[str, int], Dict[str, str]]:
        """line -> copies (each NUL-delimited buffer counted once), line -> first address, and line -> how
        much its buffers look like Claude Code's renderer (``strong``/``weak``/``none``, see core.screen_level).

        ``claude_only`` (physical memory): keep only buffers that look like Claude Code's renderer."""
        read = layer_reader(self.context, layer_name)
        counts: Dict[str, int] = {}
        first: Dict[str, int] = {}
        levels: Dict[str, str] = {}
        done_until = -1
        back, fwd = 65536, 16384
        for off, _p in scan_patterns(self.context, layer_name, sections, [b"\x1b["], self._progress_callback):
            if off < done_until:
                continue  # same buffer as the previous escape
            base = max(0, off - back)
            buf = read(base, (off - base) + fwd)
            run_start, lines = core.screen_run(buf, off - base)
            end = buf.find(b"\x00", off - base)
            done_until = base + (end if end >= 0 else len(buf))
            level = core.screen_level(buf[run_start : done_until - base])
            if claude_only and level is None:
                continue
            for line in dict.fromkeys(lines):
                counts[line] = counts.get(line, 0) + 1
                first.setdefault(line, base + run_start)
                if levels.get(line) != "strong":
                    levels[line] = level or "none"
        return counts, first, levels

    def _generator(self):
        red = core.Redactor()
        minc = self.config.get("min-copies", 1) or 1
        claude = self._claude()
        for c in claude:
            layer_name = process_layer(c.proc)
            if not layer_name:
                continue
            counts, first, _levels = self._lines(
                layer_name, mapped_sections(self.context, layer_name, vad_sections(c.proc))
            )
            for line, n in sorted(counts.items(), key=lambda kv: first[kv[0]]):
                if n >= minc:
                    yield 0, (c.pid, f"pid {c.pid}", n, format_hints.Hex(first[line]), red.redact(line))
        if self.config.get("physical"):
            owners = self._owners(claude)
            phys, sections = self._phys()
            counts, first, levels = self._lines(phys, sections, claude_only=not self.config.get("all-buffers"))
            for line, n in sorted(counts.items(), key=lambda kv: first[kv[0]]):
                if n < minc:
                    continue
                pids = owners.pids(first[line]) if owners else []
                yield 0, (
                    pids[0] if len(pids) == 1 else renderers.NotApplicableValue(),
                    f"phys {levels.get(line, 'none')}" + (f" ({owners.label(first[line])})" if owners else ""),
                    n,
                    format_hints.Hex(first[line]),
                    red.redact(line),
                )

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
# Files
# --------------------------------------------------------------------------------------------


class Files(interfaces.plugins.PluginInterface, _Common):
    """Claude Code files named by FILE_OBJECTs in memory (transcripts, prompt history, purge tombstones,
    session registry, shell snapshots, ...). They prove that a session existed even after ``claude purge``.
    Credentials files are listed but never read."""

    _required_framework_version = (2, 0, 0)
    _version = (2, 0, 0)
    hidden = True  # run it as claudecode.Files (any OS); see plugins/claudecode.py

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Windows kernel", architectures=["Intel32", "Intel64"]
            ),
            requirements.VersionRequirement(name="filescan", component=filescan.FileScan, version=(2, 0, 0)),
            requirements.IntRequirement(
                name="preview", description="Characters of redacted preview per file (0 = none)", default=300, optional=True
            ),
            requirements.BooleanRequirement(
                name="all",
                description="Also list installed plugins, skills and caches (noise kinds)",
                default=False,
                optional=True,
            ),
            requirements.StringRequirement(
                name="dump-dir",
                description="Write redacted text copies of cached content here (mode 0600)",
                optional=True,
                default=None,
            ),
        ]

    def _generator(self):
        kernel = self._kernel()
        dump = self.config.get("dump-dir")
        nprev = self.config.get("preview", 300)
        red = core.Redactor()
        manifest = []
        if dump:
            dump = os.path.abspath(dump)
            os.makedirs(dump, mode=0o700, exist_ok=True)
        names = all_file_object_names(self.context, kernel)
        phys, _sections = self._phys()
        mft = mft_paths(mft_records_in_layer(self.context, phys, self._progress_callback))
        projects = core.project_dirs([n for n, _o in names.values()] + [p for p, r in mft if r.is_dir])
        arts: Dict[str, ArtifactFile] = {}

        def kind_of(path: str) -> Optional[str]:
            kind = core.artifact_kind(path)
            if kind is None and core.in_project(path, projects, self.config.get("all")):
                kind = "project-file"
            return kind

        for key, (name, objs) in names.items():
            kind = kind_of(name)
            if kind is not None:
                arts[key] = ArtifactFile(name, kind)
                arts[key].objects.extend(objs)
        for path, rec in mft:
            kind = kind_of(path)
            if kind is not None and not rec.is_dir:
                arts.setdefault(path.lower(), ArtifactFile(path, kind)).mft.append(rec)
        noise = getattr(core, "NOISE_FILE_KINDS", ())
        # Learn the account/organization ids first: they also appear in paths and other files.
        for art in arts.values():
            red.learn_from_text(art.path)
        for art in arts.values():
            if art.kind in core.PRELEARN_KINDS:
                for fobj in art.objects:
                    buf, _used = read_cached_file(self.context, kernel, fobj)
                    if buf:
                        red.learn_from_text(buf.replace(b"\x00", b"").decode("utf-8", "replace"))
                        break
        for _key, art in sorted(arts.items(), key=lambda kv: (kv[1].kind, kv[0])):
            if art.kind in noise and not self.config.get("all"):
                continue
            size = None
            for fobj in art.objects:
                size = file_object_size(self.context, kernel, fobj)
                if size is not None:
                    break
            cached = 0
            detail = []
            modified = ""
            content_session = ""  # e.g. MCP logs name the session only inside: {"sessionId":"..."}
            if art.mft:
                newest = max(art.mft, key=lambda r: (r.lsn, r.modified))
                modified = wintime(newest.modified)
                state = "in use" if newest.in_use else "DELETED"
                if any(r.in_use != newest.in_use for r in art.mft):
                    state += " (older copies " + ("deleted)" if newest.in_use else "in use)")
                detail.append(
                    f"MFT record {newest.number} {state}, created {wintime(newest.created) or '?'}"
                    f" (copies {len(art.mft)} @{newest.offset:#x})"
                )
                if size is None and newest.size:
                    size = newest.size
            if art.objects:
                detail.append(
                    f"objects {len(art.objects)} @" + ",".join(f"{f.vol.offset:#x}" for f in art.objects[:3])
                )
            if art.kind in core.SECRET_FILE_KINDS:
                detail.append("content not read (credentials)")
            else:
                buf, used = None, []
                for fobj in art.objects:
                    buf, used = read_cached_file(self.context, kernel, fobj)
                    if buf:
                        break
                if not buf:  # small files live inside their MFT record (resident $DATA)
                    for rec in sorted(art.mft, key=lambda r: -r.modified):
                        if rec.data:
                            buf, used = rec.data, ["mft-resident"]
                            break
                if buf:
                    if size is not None and len(buf) > size:
                        buf = buf[:size]
                    m = _CONTENT_SESSION.search(buf.replace(b"\x00", b""))
                    if m and not content_session:
                        content_session = m.group(1).decode()
                    cached = sum(1 for i in range(0, len(buf), PAGE) if any(buf[i : i + PAGE]))
                    detail.append(f"cache: {'+'.join(used)}")
                    if art.kind in _SCAN_KINDS:
                        nrec = sum(
                            1 for h in core.scan_buffer(buf) if core.record_from_hit(h, "filecache", red)
                        )
                        if nrec:
                            detail.append(f"records {nrec}")
                    # redact first, then cut: a cut must not leave half a secret unredacted
                    text = red.redact(buf.replace(b"\x00", b"").decode("utf-8", "replace"))
                    if nprev:
                        detail.append("text: " + " ".join(text[:nprev].split()))
                    if dump:
                        body = text.encode("utf-8")
                        name = safe_file_name(red.redact(art.path)) + ".redacted.txt"
                        write_private(os.path.join(dump, name), body)
                        manifest.append(
                            {
                                "path": red.redact(art.path),
                                "kind": art.kind,
                                "file": name,
                                "cached_bytes": len(buf),
                                "caches": used,
                                "raw_sha256": hashlib.sha256(buf).hexdigest(),
                                "redacted_sha256": hashlib.sha256(body).hexdigest(),
                            }
                        )
                        detail.append(f"dumped {name}")
                else:
                    detail.append("not cached")
            yield 0, (
                art.kind,
                red.redact(art.path),
                red.redact(core.session_from_path(art.path) or content_session) or renderers.NotAvailableValue(),
                size if size is not None else renderers.NotAvailableValue(),
                cached,
                modified or renderers.NotAvailableValue(),  # from the MFT record, if one is in RAM
                "; ".join(detail),
            )
        if dump:
            write_private(
                os.path.join(dump, "files-manifest.json"),
                json.dumps(
                    {
                        "plugin": "claudecode.Files",
                        "version": ".".join(map(str, self._version)),
                        "files": manifest,
                        "secrets_redacted": {k: n for k, (n, _h) in red.counts().items()},
                    },
                    indent=1,
                ).encode(),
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


__all__ = ["Sessions", "Commands", "Prompts", "Transcript", "Screen", "Files"]
