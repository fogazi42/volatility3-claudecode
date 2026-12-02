# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Volatility-independent core for recovering Claude Code transcript records from raw bytes.

This module has no Volatility import so that the same code runs inside the Volatility 3 plugins
(``linux.claudecode.*``), inside the standalone ``ccf-carve`` CLI (swap files, disk images) and
inside the unit tests.

Pieces:

* :data:`ANCHORS` / :func:`anchor_patterns` - byte patterns (UTF-8 and UTF-16LE) that mark
  transcript records and Claude API traffic in memory.
* :func:`extract_at` - tolerant extraction of the balanced JSON object around an anchor hit,
  falling back to a *fragment* (regex-recovered fields) when the object is incomplete.
* :class:`Redactor` - removes OAuth tokens, API keys, bearer headers, cookies, JWTs and e-mail
  addresses, replacing each with a kind and the first 12 hex digits of its SHA-256.
* :func:`build_timeline` - de-duplicates records by ``uuid`` and orders them by the
  ``parentUuid`` chain.

Secrets are never returned in clear text by any public function of this module.
"""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import json
import re
from array import array
from collections.abc import Iterable, Iterator, Sequence
from typing import Callable, Dict, List, Optional, Tuple

Reader = Callable[[int, int], bytes]
"""``read(offset, length) -> bytes``; may return fewer bytes (or zero-filled) at the edges."""

ENCODINGS: Tuple[str, ...] = ("utf-8", "utf-16-le")

# Anchors. The first one starts a transcript line exactly (Claude Code writes ``parentUuid``
# first); the others are found inside records and need a backward search for the outer object.
PRIMARY_ANCHOR = '{"parentUuid":'
SECONDARY_ANCHORS: Tuple[str, ...] = (
    '"sessionId":"',
    '"type":"tool_use"',
    '"tool_use_id":"',
    '"messageId":"',
)
ANCHORS: Tuple[str, ...] = (PRIMARY_ANCHOR,) + SECONDARY_ANCHORS

#: A fragment is only reported if its text starts like a transcript JSONL line.
FRAGMENT_STARTS = ('{"parentUuid":', '{"type":"')

#: Fields that make a JSON object a transcript record.
RECORD_KEYS = ("uuid", "sessionId")

DEFAULT_BACK = 64 * 1024
DEFAULT_FWD = 2 * 1024 * 1024
MAX_BACKTRACK_BRACES = 256


def anchor_patterns(anchors: Sequence[str] = ANCHORS) -> List[Tuple[bytes, str, str]]:
    """Return ``(pattern_bytes, anchor_text, encoding)`` for every anchor in every encoding."""
    out = []
    for enc in ENCODINGS:
        for a in anchors:
            out.append((a.encode(enc), a, enc))
    return out


# --------------------------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------------------------

_SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], int]] = [
    # (kind, pattern, group holding the secret)
    ("anthropic-key", re.compile(r"sk-ant-[A-Za-z0-9]{2,10}-[A-Za-z0-9_\-]{16,}"), 0),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), 0),
    (
        "json-secret",
        re.compile(
            r'"(?:accessToken|refreshToken|access_token|refresh_token|id_token|idToken|apiKey|api_key|'
            r'primaryApiKey|password|sessionKey|client_secret|code_verifier|authorization_code|code)"'
            r'\s*:\s*"([^"\\]{8,})"'
        ),
        1,
    ),
    ("bearer", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/=\-]{16,})"), 1),
    ("api-key-header", re.compile(r"(?i)\bx-api-key\s*[:=]\s*([^\s\"',;]{16,})"), 1),
    ("cookie", re.compile(r"(?i)\b(?:sessionKey|__Secure-[A-Za-z0-9_\-]+)=([^\s;\"']{16,})"), 1),
]
_ANT_KIND = re.compile(r"sk-ant-([A-Za-z0-9]{2,10})-([A-Za-z0-9_\-]+)")
#: Account identifiers are reported as hashes only (like Sessions does).
IDENTITY_KEYS = ("accountUuid", "organizationUuid", "emailAddress", "userId")
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}")


def hash12(value: str) -> str:
    """First 12 hex digits of the SHA-256 of ``value`` (UTF-8)."""
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:12]


@dataclasses.dataclass
class Redactor:
    """Replace secrets (and, by default, e-mail addresses) with ``[REDACTED:<kind>:<hash12>]``.

    The redactor also keeps an inventory of what it removed (kind -> {hash12: count}) so that
    callers can report secrets as counts and hash prefixes only.
    """

    redact_emails: bool = True
    inventory: Dict[str, Dict[str, int]] = dataclasses.field(default_factory=dict)

    def _note(self, kind: str, secret: str) -> str:
        h = hash12(secret)
        bucket = self.inventory.setdefault(kind, {})
        bucket[h] = bucket.get(h, 0) + 1
        return f"[REDACTED:{kind}:{h}]"

    def redact(self, text: str) -> str:
        """Return ``text`` with every secret replaced."""
        for kind, pat, grp in _SECRET_PATTERNS:

            def _sub(m: re.Match[str], kind: str = kind, grp: int = grp) -> str:
                if grp == 0:
                    k = kind
                    if kind == "anthropic-key":
                        km = _ANT_KIND.match(m.group(0))
                        if km:
                            k = "anthropic-" + km.group(1) + ("" if len(km.group(2)) >= 80 else "-partial")
                    return self._note(k, m.group(0))
                s, e = m.span(grp)
                ms = m.start(0)
                whole = m.group(0)
                return whole[: s - ms] + self._note(kind, m.group(grp)) + whole[e - ms :]

            text = pat.sub(_sub, text)
        if self.redact_emails:
            text = _EMAIL.sub(lambda m: self._note("email", m.group(0)), text)
        return text

    def redact_obj(self, obj):
        """Recursively redact every string inside a decoded JSON value."""
        if isinstance(obj, str):
            return self.redact(obj)
        if isinstance(obj, list):
            return [self.redact_obj(x) for x in obj]
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if k in IDENTITY_KEYS and isinstance(v, str):
                    out[k] = self._note("id-" + k, v)
                elif k in (
                    "accessToken",
                    "refreshToken",
                    "access_token",
                    "refresh_token",
                    "password",
                    "apiKey",
                    "primaryApiKey",
                    "sessionKey",
                    "idToken",
                    "id_token",
                ) and isinstance(v, str):
                    out[k] = self._note("json-secret", v)
                else:
                    out[k] = self.redact_obj(v)
            return out
        return obj

    def counts(self) -> Dict[str, Tuple[int, List[str]]]:
        """kind -> (number of distinct values, sorted hash prefixes)."""
        return {k: (len(v), sorted(v)) for k, v in self.inventory.items()}


# --------------------------------------------------------------------------------------------
# Extraction
# --------------------------------------------------------------------------------------------

_LBRACE, _RBRACE, _QUOTE, _BSLASH = 0x7B, 0x7D, 0x22, 0x5C
_WS = (0x09, 0x0A, 0x0D, 0x20)


def _units(data: bytes, enc: str) -> Sequence[int]:
    """Bytes -> sequence of code units (bytes for UTF-8, 16-bit units for UTF-16LE)."""
    if enc == "utf-8":
        return data
    if len(data) % 2:
        data = data[:-1]
    a = array("H")
    a.frombytes(data)
    if a.itemsize != 2:  # pragma: no cover - array('H') is 2 bytes on all supported platforms
        raise RuntimeError("unexpected array itemsize")
    return a


def _match_object(u: Sequence[int], start: int, limit: int) -> int:
    """Return the index one past the ``}`` that closes the object opened at ``u[start]``.

    Returns ``-1`` if the object is not closed within ``limit`` units or if a unit appears that
    can never occur in JSON text (a control character, or a NUL) - this is how a fragment ends.
    """
    depth = 0
    in_str = False
    esc = False
    end = min(len(u), start + limit)
    i = start
    while i < end:
        c = u[i]
        if in_str:
            if esc:
                esc = False
            elif c == _BSLASH:
                esc = True
            elif c == _QUOTE:
                in_str = False
            elif c < 0x20:
                return -1
        else:
            if c == _QUOTE:
                in_str = True
            elif c == _LBRACE:
                depth += 1
            elif c == _RBRACE:
                depth -= 1
                if depth == 0:
                    return i + 1
            elif c < 0x20 and c not in _WS:
                return -1
        i += 1
    return -1


def _decode(u: Sequence[int], s: int, e: int, enc: str) -> Optional[str]:
    try:
        if enc == "utf-8":
            return bytes(u[s:e]).decode("utf-8")
        return array("H", u[s:e]).tobytes().decode("utf-16-le")
    except (UnicodeDecodeError, ValueError):
        return None


def _is_record(obj) -> bool:
    """A transcript JSONL line: conversation records carry uuid+sessionId; metadata lines
    (mode, session-owner, api-request, last-prompt, file-history-*, ...) carry a top-level "type"
    plus sessionId or messageId."""
    if not isinstance(obj, dict):
        return False
    if all(k in obj for k in RECORD_KEYS):
        return True
    return isinstance(obj.get("type"), str) and ("sessionId" in obj or "messageId" in obj)


_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_FIELD_RE = re.compile(
    r'"(uuid|parentUuid|sessionId|timestamp|type|cwd|version|requestId|promptId|name|id|tool_use_id|command)"'
    r'\s*:\s*(null|"(?:[^"\\]|\\.)*")'
)


def fragment_fields(text: str) -> Dict[str, str]:
    """Best-effort field recovery from an incomplete record (first occurrence of each key)."""
    out: Dict[str, str] = {}
    for m in _FIELD_RE.finditer(text):
        k, v = m.group(1), m.group(2)
        if k in out:
            continue
        if v == "null":
            out[k] = None  # type: ignore[assignment]
        else:
            try:
                out[k] = json.loads(v)
            except ValueError:
                out[k] = v[1:-1]
    return out


@dataclasses.dataclass
class Hit:
    """One extracted object (complete) or fragment around an anchor."""

    offset: int  # absolute offset of the first byte of the object / fragment
    length: int  # bytes
    encoding: str
    complete: bool
    obj: Optional[dict]  # decoded JSON (complete) - NOT redacted
    text: str  # decoded text of the object or fragment - NOT redacted
    anchor: str

    @property
    def end(self) -> int:
        return self.offset + self.length


def extract_at(
    read: Reader,
    hit: int,
    anchor: str,
    enc: str,
    back: int = DEFAULT_BACK,
    fwd: int = DEFAULT_FWD,
    want_record: bool = True,
) -> Optional[Hit]:
    """Extract the JSON object that contains the anchor found at absolute offset ``hit``.

    The primary anchor ``{"parentUuid":`` starts the object itself. For the other anchors the
    function walks back over ``{`` characters (nearest first, at most
    :data:`MAX_BACKTRACK_BRACES`) and keeps the outermost object that balances, parses and - if
    ``want_record`` - has the transcript record keys. If nothing balances a fragment is returned.
    """
    width = 1 if enc == "utf-8" else 2
    if anchor == PRIMARY_ANCHOR:
        base = hit
        data = read(base, fwd)
    else:
        b = (min(back, hit) // width) * width
        base = hit - b
        data = read(base, b + fwd)
    u = _units(data, enc)
    rel = (hit - base) // width
    alen = len(anchor)

    starts: Iterable[int]
    if anchor == PRIMARY_ANCHOR:
        starts = [0]
    else:
        starts = _brace_positions_backwards(u, rel, MAX_BACKTRACK_BRACES)

    best: Optional[Tuple[int, int, dict, str]] = None
    first_start: Optional[int] = None
    for s in starts:
        if first_start is None:
            first_start = s
        e = _match_object(u, s, len(u) - s)
        if e < 0 or e < rel + alen:
            continue
        txt = _decode(u, s, e, enc)
        if txt is None:
            continue
        try:
            obj = json.loads(txt)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        if want_record and not _is_record(obj):
            if best is None:
                continue
            break
        best = (s, e, obj, txt)
        if anchor == PRIMARY_ANCHOR:
            break
    if best is not None:
        s, e, obj, txt = best
        return Hit(base + s * width, (e - s) * width, enc, True, obj, txt, anchor)

    # Fragment: from the anchor's object start (or the anchor) to the first impossible unit.
    s = 0 if anchor == PRIMARY_ANCHOR else (first_start if first_start is not None else rel)
    e = _fragment_end(u, s)
    if e - s < alen:
        return None
    txt = _decode_lenient(u, s, e, enc)
    return Hit(base + s * width, (e - s) * width, enc, False, None, txt, anchor)


def _brace_positions_backwards(u: Sequence[int], rel: int, limit: int) -> Iterator[int]:
    n = 0
    i = min(rel, len(u) - 1)
    while i >= 0 and n < limit:
        if u[i] == _LBRACE:
            n += 1
            yield i
        i -= 1


def _fragment_end(u: Sequence[int], s: int) -> int:
    """End of a fragment: first NUL or control unit that cannot be inside JSON text."""
    i = s
    n = len(u)
    while i < n:
        c = u[i]
        if c == 0 or (c < 0x20 and c not in _WS):
            break
        i += 1
    return i


def _decode_lenient(u: Sequence[int], s: int, e: int, enc: str) -> str:
    if enc == "utf-8":
        return bytes(u[s:e]).decode("utf-8", "replace")
    return array("H", u[s:e]).tobytes().decode("utf-16-le", "replace")


# --------------------------------------------------------------------------------------------
# Records and timeline
# --------------------------------------------------------------------------------------------


@dataclasses.dataclass
class Record:
    """A transcript record (complete or fragment) with the places it was found."""

    uuid: Optional[str]
    parent: Optional[str]
    session: Optional[str]
    timestamp: Optional[str]
    rtype: Optional[str]
    tools: List[str]
    summary: str
    complete: bool
    sources: List[str]
    raw: Optional[dict] = None  # redacted object when complete
    text: Optional[str] = None  # redacted text when fragment

    def key(self) -> str:
        if self.uuid:
            return self.uuid
        if self.raw is not None:
            return "obj:" + hash12(json.dumps(self.raw, sort_keys=True))
        return f"frag:{hash12(self.text or '')}"


def _content_text(content) -> Tuple[str, List[str]]:
    """Flatten ``message.content`` into a short text and the tool names it mentions."""
    tools: List[str] = []
    if isinstance(content, str):
        return content, tools
    parts: List[str] = []
    if isinstance(content, list):
        for item in content:
            if not isinstance(item, dict):
                continue
            t = item.get("type")
            if t == "text":
                parts.append(str(item.get("text", "")))
            elif t == "tool_use":
                name = str(item.get("name", "?"))
                tools.append(name)
                inp = item.get("input", {})
                arg = ""
                if isinstance(inp, dict):
                    arg = (
                        inp.get("command")
                        or inp.get("file_path")
                        or inp.get("pattern")
                        or json.dumps(inp)[:200]
                    )
                parts.append(f"{name}({arg})")
            elif t == "tool_result":
                c = item.get("content")
                if isinstance(c, list):
                    c = " ".join(str(x.get("text", "")) for x in c if isinstance(x, dict))
                parts.append(f"result: {c}")
            elif t == "thinking":
                parts.append("[thinking]")
    return " ".join(parts), tools


def summarize(text: str, width: int = 80) -> str:
    """One-line summary: control characters escaped, cut to ``width`` characters."""
    s = " ".join(text.split())
    return s if len(s) <= width else s[: width - 1] + "…"


def record_from_hit(h: Hit, source: str, red: Redactor) -> Optional[Record]:
    """Build a redacted :class:`Record` from an extraction hit."""
    if h.complete and h.obj is not None:
        o = red.redact_obj(h.obj)
        msg = o.get("message") if isinstance(o.get("message"), dict) else {}
        text, tools = _content_text(msg.get("content", o.get("content", "")))
        if not text:
            for k in ("summary", "lastPrompt", "aiTitle", "mode", "permissionMode", "querySource", "subtype"):
                if isinstance(o.get(k), str):
                    text = f"{k}={o[k]}"
                    break
            else:
                text = json.dumps(
                    {k: v for k, v in o.items() if k not in ("sessionId", "type")}, ensure_ascii=False
                )
        rtype = o.get("type")
        if rtype == "user" and any(
            isinstance(i, dict) and i.get("type") == "tool_result"
            for i in (msg.get("content") or [] if isinstance(msg.get("content"), list) else [])
        ):
            rtype = "user/tool_result"
        elif rtype == "assistant" and tools:
            rtype = "assistant/tool_use"
        return Record(
            o.get("uuid"),
            o.get("parentUuid"),
            o.get("sessionId"),
            o.get("timestamp"),
            rtype,
            tools,
            summarize(red.redact(text)),
            True,
            [source],
            raw=o,
        )
    txt = red.redact(h.text)
    if not txt.startswith(FRAGMENT_STARTS):
        return None  # not the start of a JSONL record (e.g. debug-log JSON, JS source in the binary)
    f = fragment_fields(txt)
    if not any(
        isinstance(f.get(k), str) and _UUID_RE.fullmatch(f[k]) for k in ("uuid", "sessionId", "parentUuid")
    ):
        return None  # e.g. anchor strings inside Claude's own JavaScript source
    return Record(
        f.get("uuid"),
        f.get("parentUuid"),
        f.get("sessionId"),
        f.get("timestamp"),
        f.get("type"),
        [f["name"]] if f.get("name") else [],
        summarize(txt[:400]),
        False,
        [source],
        text=txt,
    )


def merge(records: Iterable[Record]) -> Dict[str, Record]:
    """De-duplicate by uuid. A complete copy wins over fragments; sources are merged."""
    out: Dict[str, Record] = {}
    for r in records:
        k = r.key()
        cur = out.get(k)
        if cur is None:
            out[k] = r
            continue
        if r.complete and not cur.complete:
            r.sources = cur.sources + r.sources
            out[k] = r
        else:
            for s in r.sources:
                if s not in cur.sources:
                    cur.sources.append(s)
    return out


def build_timeline(records: Dict[str, Record]) -> List[Tuple[int, Record, bool]]:
    """Order records by the parentUuid chain.

    Returns ``(depth, record, parent_missing)``. Roots are records whose parent is null or was
    not recovered; children follow their parent, siblings by timestamp. Fragments without a uuid
    come last, by timestamp.
    """
    by_uuid = {r.uuid: r for r in records.values() if r.uuid}
    children: Dict[Optional[str], List[Record]] = {}
    for r in by_uuid.values():
        p = r.parent if r.parent in by_uuid else None
        children.setdefault(p, []).append(r)
    for lst in children.values():
        lst.sort(key=lambda r: (r.timestamp or "", r.uuid or ""))
    out: List[Tuple[int, Record, bool]] = []
    seen = set()
    roots = children.get(None, [])
    stack = [(0, r) for r in reversed(roots)]
    while stack:
        d, r = stack.pop()
        if r.uuid in seen:
            continue
        seen.add(r.uuid)
        out.append((d, r, bool(r.parent) and r.parent not in by_uuid))
        for c in reversed(children.get(r.uuid, [])):
            stack.append((d + 1, c))
    # cycles (should not happen) - append anything unseen
    for r in sorted(by_uuid.values(), key=lambda r: r.timestamp or ""):
        if r.uuid not in seen:
            out.append((0, r, True))
    for r in sorted((r for r in records.values() if not r.uuid), key=lambda r: r.timestamp or ""):
        out.append((0, r, True))
    return out


# --------------------------------------------------------------------------------------------
# Plain-buffer scanning (files, swap, tests)
# --------------------------------------------------------------------------------------------


def scan_buffer(buf: bytes, base: int = 0, anchors: Sequence[str] = ANCHORS) -> Iterator[Hit]:
    """Scan an in-memory buffer (or mmap) for anchors and yield extraction hits.

    Hits whose anchor falls inside an object already extracted (same encoding) are skipped.
    """
    n = len(buf)

    def read(off: int, length: int) -> bytes:
        o = off - base
        if o < 0:
            length += o
            o = 0
        return bytes(buf[o : max(o, min(n, o + length))])

    found: List[Tuple[int, str, str]] = []
    for pat, a, enc in anchor_patterns(anchors):
        i = buf.find(pat)
        while i >= 0:
            found.append((base + i, a, enc))
            i = buf.find(pat, i + 1)
    found.sort(key=lambda t: (t[0], t[1] != PRIMARY_ANCHOR))
    covered: Dict[str, int] = {}
    for off, a, enc in found:
        if off < covered.get(enc, -1):
            continue
        h = extract_at(read, off, a, enc)
        if h is None:
            continue
        if h.complete:
            covered[enc] = max(covered.get(enc, -1), h.end)
        yield h


# --------------------------------------------------------------------------------------------
# Bash tool command lines
# --------------------------------------------------------------------------------------------

#: How Claude Code's Bash tool wraps a command on Linux (observed in 2.1.334):
#: /bin/bash -c "source <snapshot> 2>/dev/null || true && ... && eval '<cmd>' < /dev/null && pwd -P >| /tmp/claude-XXXX-cwd"
_EVAL_RE = re.compile(r"eval '((?:[^']|'\\'')*)' < /dev/null && pwd -P >\| (/tmp/claude-[0-9a-f]+-cwd)")
_SNAPSHOT_RE = re.compile(r"source (\S*/\.claude/shell-snapshots/snapshot-[a-z]+-\d+-[a-z0-9]+\.sh)")


def parse_bash_wrapper(text: str) -> Optional[Dict[str, str]]:
    """Recover the agent's command from a Bash-tool wrapper string (argv or heap copy).

    Returns ``{"command", "cwd_file", "snapshot"}`` or None. Single quotes escaped by the wrapper
    as ``'\\''`` are restored.
    """
    m = _EVAL_RE.search(text)
    if not m:
        return None
    snap = _SNAPSHOT_RE.search(text)
    return {
        "command": m.group(1).replace("'\\''", "'"),
        "cwd_file": m.group(2),
        "snapshot": snap.group(1) if snap else "",
    }


def find_bash_wrappers(buf: bytes) -> Iterator[Tuple[int, Dict[str, str]]]:
    """Yield (offset, parsed) for every wrapper string in a buffer (UTF-8 only; argv is bytes)."""
    for m in re.finditer(rb"eval '", buf):
        # Decode prefix and tail separately: with errors="replace" a byte offset is not a str index.
        tail = bytes(buf[m.start() : m.start() + 65536]).decode("utf-8", "replace")
        em = _EVAL_RE.match(tail)
        if not em:
            continue
        prefix = bytes(buf[max(0, m.start() - 4096) : m.start()]).decode("utf-8", "replace")
        snaps = _SNAPSHOT_RE.findall(prefix)
        yield m.start(), {
            "command": em.group(1).replace("'\\''", "'"),
            "cwd_file": em.group(2),
            "snapshot": snaps[-1] if snaps else "",
        }


# --------------------------------------------------------------------------------------------
# Screen (TUI render buffers)
# --------------------------------------------------------------------------------------------

_ANSI = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b[=>78]"
)


def screen_lines(buf: bytes, hit: int, min_len: int = 8, max_len: int = 400) -> List[str]:
    """Text lines of the NUL-delimited run around ``hit`` (an ESC[ position) with ANSI stripped.

    Claude Code's Ink renderer writes ANSI-escaped frames; these write buffers stay in the heap and
    hold the conversation as displayed, even when no transcript JSON is left."""
    start = buf.rfind(b"\x00", 0, hit) + 1
    end = buf.find(b"\x00", hit)
    if end < 0:
        end = len(buf)
    txt = _ANSI.sub("", buf[start:end].decode("utf-8", "replace"))
    out = []
    for line in txt.splitlines():
        line = " ".join(line.split())
        if min_len <= len(line) <= max_len and line.count("�") * 4 < len(line):
            out.append(line)
    return out


# --------------------------------------------------------------------------------------------
# Prompts (API message objects, prompt history, last-prompt)
# --------------------------------------------------------------------------------------------

PROMPT_ANCHORS = ('"role":"user"', '"role":"assistant"', '"display":"', '"lastPrompt":"')
_INJECTED = ("<system-reminder>", "<command-", "<local-command", "<bash-", "Caveat: ")


def _block_texts(content) -> Iterator[Tuple[str, str]]:
    """(kind, text) for a message ``content`` (str or list of blocks)."""
    if isinstance(content, str):
        yield "text", content
        return
    for b in content if isinstance(content, list) else []:
        if not isinstance(b, dict):
            continue
        if b.get("type") == "text" and isinstance(b.get("text"), str):
            yield "text", b["text"]
        elif b.get("type") == "tool_use":
            inp = b.get("input") or {}
            arg = inp.get("command") or inp.get("file_path") or json.dumps(inp, ensure_ascii=False)
            yield "tool_use", f"[{b.get('name', '?')}] {arg}"


def _when(v) -> str:
    """ISO-8601 UTC from an epoch-milliseconds number or an ISO string; '' if neither."""
    if isinstance(v, (int, float)) and v > 1e12:
        return (
            datetime.datetime.fromtimestamp(v / 1000, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[
                :-3
            ]
            + "Z"
        )
    return v if isinstance(v, str) and re.match(r"\d{4}-\d\d-\d\dT", v) else ""


def messages_from_obj(obj) -> Iterator[Tuple[int, str, str, str, str]]:
    """Walk a parsed JSON value and yield (order, role, kind, text, when) for every conversation message.

    ``order`` is the index inside the longest ``messages`` array seen in ``obj`` (-1 if none), so a
    recovered API request body gives the conversation in its original order. Injected context blocks
    (system reminders, command caveats) are skipped."""
    stack = [(obj, -1)]
    while stack:
        o, idx = stack.pop()
        if isinstance(o, list):
            is_msgs = all(isinstance(x, dict) and x.get("role") in ("user", "assistant") for x in o) and o
            stack.extend((x, i if is_msgs else idx) for i, x in enumerate(o))
        elif isinstance(o, dict):
            role = o.get("role")
            if role in ("user", "assistant") and "content" in o:
                for kind, text in _block_texts(o["content"]):
                    if text.strip() and not text.lstrip().startswith(_INJECTED):
                        yield idx, role, kind, text, ""
                continue
            if isinstance(o.get("display"), str) and ("sessionId" in o or "project" in o or "timestamp" in o):
                if not o["display"].lstrip().startswith(_INJECTED):
                    yield idx, "user", "history", o["display"], _when(o.get("timestamp"))
            if isinstance(o.get("lastPrompt"), str):
                yield idx, "user", "last-prompt", o["lastPrompt"], ""
            stack.extend((v, idx) for v in o.values() if isinstance(v, (dict, list)))


def embedded_in_source(before: bytes, enc: str) -> bool:
    """True if the byte(s) right before an extracted object are a quote or backtick: the JSON is a
    literal inside program text (e.g. help examples), not data the program serialized."""
    ch = before[-2:-1] if enc == "utf-16-le" else before[-1:]
    return ch in (b"'", b'"', b"`")
