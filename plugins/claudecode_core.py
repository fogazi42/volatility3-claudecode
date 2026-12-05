# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Volatility-independent core for recovering Claude Code transcript records from raw bytes.

This module has no Volatility import so that the same code runs inside the Volatility 3 plugins
(``claudecode.*``), inside the standalone ``ccf-carve`` CLI (swap files, disk images) and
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
from typing import Callable, Dict, List, Optional, Set, Tuple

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

#: JSON keys whose string value is a secret (matched in parsed objects and, quote-escaped or not, in text).
SECRET_KEYS = (
    "accessToken",
    "refreshToken",
    "access_token",
    "refresh_token",
    "id_token",
    "idToken",
    "apiKey",
    "api_key",
    "primaryApiKey",
    "password",
    "passwd",
    "sessionKey",
    "client_secret",
    "clientSecret",
    "code_verifier",
    "authorization_code",
    "code",
    "secret",
    "token",
    "privateKey",
    "private_key",
)
#: Account identifiers are reported as hashes only (like Sessions does).
IDENTITY_KEYS = (
    "accountUuid",
    "organizationUuid",
    "emailAddress",
    "email",
    "userId",
    "organizationName",
    "displayName",
    "orgUuid",
    "org_uuid",
    "account_uuid",
    "organization_uuid",
    "accountId",
    "organizationId",
)
#: Identity values that are uuids: once seen, every later occurrence of the value is redacted, wherever it
#: is (paths, file names, dict keys, ``acct:<uuid>`` strings).
_ID_VALUE_KEYS = ("accountUuid", "organizationUuid", "userId", "orgUuid", "org_uuid", "account_uuid",
                  "organization_uuid", "accountId", "organizationId")
_Q = r'\\{0,3}"'  # a JSON quote, possibly escaped once or twice (JSON inside a JSON string)

_SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], int]] = [
    # (kind, pattern, group holding the secret). Order matters: specific formats first.
    (
        "private-key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"),
        0,
    ),
    ("anthropic-key", re.compile(r"sk-ant-[A-Za-z0-9]{2,10}-[A-Za-z0-9_\-]{16,}"), 0),
    ("anthropic-key-piece", re.compile(r"sk-ant-[A-Za-z0-9_\-]{6,}"), 0),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}(?:\.[A-Za-z0-9_\-]{8,})?"), 0),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"), 0),
    ("gitlab-token", re.compile(r"\bgl(?:pat|ft|dt|rt|cbt|ptt)-[A-Za-z0-9_\-]{16,}"), 0),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"), 0),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), 0),
    (
        "json-secret",
        re.compile(_Q + r"(?:" + "|".join(SECRET_KEYS) + r")" + _Q + r"\s*:\s*" + _Q + r"([^\"\\]{6,})"),
        1,
    ),
    (
        "aws-secret",
        re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*[\"']?([A-Za-z0-9/+=]{40})"),
        1,
    ),
    ("bearer", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/=\-]{16,})"), 1),
    ("api-key-header", re.compile(r"(?i)\bx-api-key\s*[:=]\s*([^\s\"',;]{16,})"), 1),
    ("cookie", re.compile(r"(?i)\b(?:sessionKey|__Secure-[A-Za-z0-9_\-]+)=([^\s;\"']{16,})"), 1),
    # `echo PASS | sudo -S ...` and `printf '%s\n' PASS | sudo -S ...`
    (
        "sudo-password",
        re.compile(r"(?i)\b(?:echo|printf(?:\s+'[^']*')?)\s+(?:-[a-z]+\s+)?[\"']?([^\s\"'|]{3,})[\"']?\s*\|\s*sudo\s+-S"),
        1,
    ),
    ("sudo-password", re.compile(r"\bsudo\s+-[A-Za-z]*S\b[^\n]*?<<<\s*[\"']?([^\s\"']{3,})"), 1),
    (
        "putty-key",
        re.compile(r"PuTTY-User-Key-File-\d+:[\s\S]*?(?:Private-MAC:\s*[0-9a-fA-F]+|$)"),
        0,
    ),
    ("private-key-body", re.compile(r"b3BlbnNzaC1rZXktdjE[A-Za-z0-9+/=\s\\n]{40,}"), 0),
    ("url-password", re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,20}://[^\s/:@'\"]{1,64}:([^\s/@'\"]{3,})@"), 1),
    ("cli-password", re.compile(r"(?:^|\s)--(?:password|passwd|pass)(?:=|\s+)['\"]?([^\s'\"]{3,})"), 1),
    ("cli-password", re.compile(r"\b(?:mysql|mariadb|mysqldump|mysqladmin)\b[^\n|;]*?\s-p([^\s'\"]{3,})"), 1),
    ("cli-password", re.compile(r"\bsshpass\s+-p\s*['\"]?([^\s'\"]{3,})"), 1),
    ("cli-password", re.compile(r"(?:^|\s)(?:-u|--user)\s+['\"]?[^\s:'\"]+:([^\s'\"]{3,})"), 1),
    (
        "form-secret",
        re.compile(
            r"(?:^|[?&\s\"'])(?:code|code_verifier|refresh_token|access_token|id_token|client_secret|password)"
            r"=([^&\s'\"]{6,})"
        ),
        1,
    ),
    # key=value / key: value assignments in shell commands, configs and prose; also DB_PASSWORD=, PGPASSWORD=
    (
        "assigned-secret",
        re.compile(
            r"(?i)(?<![A-Za-z0-9])[A-Za-z0-9_]*?"
            r"(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token)"
            r"(?![A-Za-z0-9])[\"']?\s*[=:]\s*[\"']?([^\s\"',;\\]{6,})"
        ),
        1,
    ),
]
_ANT_KIND = re.compile(r"sk-ant-([A-Za-z0-9]{2,10})-([A-Za-z0-9_\-]+)")
_IDENTITY_TEXT = re.compile(
    _Q + r"(" + "|".join(IDENTITY_KEYS) + r")" + _Q + r"\s*:\s*" + _Q + r"([^\"\\]{1,256})"
)
#: ``~/.claude/skills/synced/<organizationUuid>_<accountUuid>/`` (also plugins/synced): the account ids are
#: in the folder name, which stays in the dentry cache even when ~/.claude.json is no longer cached.
_SYNCED_IDS = re.compile(
    r"[/\\]synced[/\\]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})_"
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?"
)
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]{1,64}(?:@|%40)[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}")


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
    #: identity values (account/organization uuids) to redact wherever they occur; see :meth:`learn`
    known: Dict[str, str] = dataclasses.field(default_factory=dict)

    def learn(self, value: str, kind: str = "accountUuid") -> None:
        """Redact ``value`` everywhere from now on (paths, file names, dict keys, free text). Plugins call
        this with the account and organization ids they find before printing anything."""
        if isinstance(value, str) and len(value) >= 8 and not value.startswith("[REDACTED:"):
            self.known.setdefault(value, kind)

    def learn_from_text(self, text: str) -> None:
        """Learn every uuid-valued identity field in ``text`` (e.g. the content of ~/.claude.json)."""
        for m in _IDENTITY_TEXT.finditer(text or ""):
            if m.group(1) in _ID_VALUE_KEYS and _UUID_RE.fullmatch(m.group(2)):
                self.learn(m.group(2), m.group(1))
        for m in _SYNCED_IDS.finditer(text or ""):
            self.learn(m.group(1), "organizationUuid")
            if m.group(2):
                self.learn(m.group(2), "accountUuid")

    def _note(self, kind: str, secret: str) -> str:
        h = hash12(secret)
        bucket = self.inventory.setdefault(kind, {})
        bucket[h] = bucket.get(h, 0) + 1
        return f"[REDACTED:{kind}:{h}]"

    def redact(self, text: str) -> str:
        """Return ``text`` with every secret replaced.

        Best effort: it removes the formats listed in ``_SECRET_PATTERNS``, account identifiers by key
        (also inside escaped JSON) and e-mail addresses. A secret in a format it does not know (for
        example a password typed into a prompt as plain words) is not recognised."""

        def _id(m: re.Match[str]) -> str:
            s, e = m.span(2)
            ms = m.start(0)
            if m.group(2).startswith("[REDACTED:"):
                return m.group(0)
            return m.group(0)[: s - ms] + self._note("id-" + m.group(1), m.group(2)) + m.group(0)[e - ms :]

        self.learn_from_text(text)
        text = _IDENTITY_TEXT.sub(_id, text)
        for value, kind in self.known.items():
            if value in text:
                text = text.replace(value, self._note("id-" + kind, value))
        for kind, pat, grp in _SECRET_PATTERNS:

            def _sub(m: re.Match[str], kind: str = kind, grp: int = grp) -> str:
                if m.group(grp).startswith("[REDACTED:"):
                    return m.group(0)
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
                if k in _ID_VALUE_KEYS and isinstance(v, str) and _UUID_RE.fullmatch(v):
                    self.learn(v, k)
            for k, v in obj.items():
                k2 = self.redact(k) if isinstance(k, str) else k  # ids are also used as keys
                if k in IDENTITY_KEYS and isinstance(v, str):
                    out[k2] = self._note("id-" + k, v)
                elif k in SECRET_KEYS and k != "code" and isinstance(v, str) and len(v) >= 6:
                    out[k2] = self._note("json-secret", v)
                else:
                    out[k2] = self.redact_obj(v)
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
        # JavaScript strings may hold unpaired surrogates; keep the record and mark them with U+FFFD.
        return array("H", u[s:e]).tobytes().decode("utf-16-le", "replace")
    except (UnicodeDecodeError, ValueError):
        return None


#: Deeper JSON than this is not Claude Code data (its records nest < 20 levels) and would exhaust the
#: Python stack in later steps; such objects are skipped (a planted 20000-level object crashed v2.0).
MAX_DEPTH = 64


def _too_deep(obj, limit: int = MAX_DEPTH) -> bool:
    stack = [(obj, 0)]
    while stack:
        o, d = stack.pop()
        if d > limit:
            return True
        if isinstance(o, dict):
            stack.extend((v, d + 1) for v in o.values() if isinstance(v, (dict, list)))
        elif isinstance(o, list):
            stack.extend((v, d + 1) for v in o if isinstance(v, (dict, list)))
    return False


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


#: ``{"type":"X"`` values that start JSON-schema or content-block objects, never a transcript line.
NON_RECORD_TYPES = frozenset(
    (
        "string",
        "object",
        "array",
        "boolean",
        "number",
        "integer",
        "null",
        "text",
        "tool_use",
        "tool_result",
        "image",
        "thinking",
        "redacted_thinking",
        "document",
        "function",
        "enum",
        "any",
        "message",
        "input_json_delta",
        "text_delta",
        "content_block_start",
        "content_block_delta",
        "content_block_stop",
        "message_start",
        "message_delta",
        "message_stop",
        "ping",
        "error",
        "base64",
        "url",
        "ephemeral",
        "auto",
        "tool",
        "enabled",
        "disabled",
    )
)


def fragment_head(text: str) -> str:
    """The part of a fragment that belongs to its own record: cut at the start of the next record
    (``{"parentUuid":``) so fields of a following record are not attributed to this one."""
    nxt = text.find(PRIMARY_ANCHOR, 1)
    return text if nxt < 0 else text[:nxt]


def fragment_fields(text: str) -> Dict[str, str]:
    """Best-effort field recovery from an incomplete record (first occurrence of each key, only
    inside this record's own text; see :func:`fragment_head`)."""
    out: Dict[str, str] = {}
    for m in _FIELD_RE.finditer(fragment_head(text)):
        k, v = m.group(1), m.group(2)
        if k in out:
            continue
        if v == "null":
            out[k] = None  # type: ignore[assignment]
        else:
            try:
                out[k] = json.loads(v)
            except (ValueError, RecursionError):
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
        except (ValueError, RecursionError):
            continue
        if not isinstance(obj, dict) or _too_deep(obj):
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
    #: "ok", "spans-pages" (a physical-memory copy that crosses a 4 KiB page boundary: the two pages
    #: are adjacent in RAM but may belong to different owners, so the record can be spliced) or
    #: "self-parent" (fragment whose uuid equals its parentUuid).
    integrity: str = "ok"
    #: Other, different complete copies with the same uuid (forged, spliced, or edited/resumed).
    variants: List[Record] = dataclasses.field(default_factory=list)

    @property
    def conflict(self) -> bool:
        return bool(self.variants)

    @property
    def conflict_label(self) -> str:
        """``no``; ``damaged-copy`` if only copies that span pages, start mid-record or point to themselves
        differ (stitched or overwritten memory, expected in physical scans); ``yes`` if a clean copy
        disagrees (two different records claim this uuid: possible forgery)."""
        if not self.variants:
            return "no"
        return "yes" if any(v.integrity == "ok" for v in self.variants) else "damaged-copy"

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


PAGE_SIZE = 4096


def crosses_page(offset: int, length: int, page: int = PAGE_SIZE) -> bool:
    """True if ``[offset, offset+length)`` touches more than one page."""
    return length > 0 and offset // page != (offset + length - 1) // page


def source_rank(source: str) -> int:
    """How much a source can be trusted to be what the program itself held (lower is better):
    a Claude process's own memory, then the page cache of Claude's files, then raw physical memory."""
    if source.startswith("pid "):
        return 0
    if source.startswith(("pagecache", "filecache")):
        return 1
    return 2


def record_from_hit(h: Hit, source: str, red: Redactor) -> Optional[Record]:
    """Build a redacted :class:`Record` from an extraction hit.

    ``source`` should start with ``pid <n>``, ``pagecache``/``filecache`` or ``phys`` (see :func:`source_rank`);
    physical-memory and raw-file copies that cross a page boundary get ``integrity="spans-pages"``."""
    integ = "spans-pages" if source.startswith(("phys", "file")) and crosses_page(h.offset, h.length) else "ok"
    try:
        r = _record_from_hit(h, source, red)
    except (RecursionError, ValueError, TypeError, AttributeError):
        return None  # malformed or hostile data must never stop the scan
    if r is not None and r.integrity == "ok":
        r.integrity = integ
    return r


def _record_from_hit(h: Hit, source: str, red: Redactor) -> Optional[Record]:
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
    txt = fragment_head(red.redact(h.text))
    if not txt.startswith(FRAGMENT_STARTS):
        return _tail_record(red.redact(h.text), source)  # maybe the end of a record whose start is lost
    f = fragment_fields(txt)
    if txt.startswith('{"type":"'):
        # Metadata lines start with "type"; JSON-schema and content-block objects do too.
        if f.get("type") in NON_RECORD_TYPES or not (
            isinstance(f.get("sessionId"), str) and _UUID_RE.fullmatch(f["sessionId"])
        ):
            return _tail_record(red.redact(h.text), source)  # a schema object, maybe followed by a record tail
    if not any(
        isinstance(f.get(k), str) and _UUID_RE.fullmatch(f[k]) for k in ("uuid", "sessionId", "parentUuid")
    ):
        return None  # e.g. anchor strings inside Claude's own JavaScript source
    integ = "ok"
    parent = f.get("parentUuid")
    if parent and parent == f.get("uuid"):
        parent, integ = None, "self-parent"
    return Record(
        f.get("uuid"),
        parent,
        f.get("sessionId"),
        f.get("timestamp"),
        f.get("type"),
        [f["name"]] if f.get("name") else [],
        summarize(txt[:400]),
        False,
        [source],
        text=txt,
        integrity=integ,
    )


#: The end of a transcript line: ``..."uuid":"<uuid>","timestamp":"<iso>"``. Every 2.1.33x record ends this
#: way; its ``sessionId`` comes earlier in the same line (before the message body).
_UUID_PAT = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_TAIL_END_RE = re.compile(r'"uuid":"(' + _UUID_PAT + r')","timestamp":"(\d{4}-\d\d-\d\dT[0-9:.]+Z)"')
_SESSION_RE = re.compile(r'"sessionId":"(' + _UUID_PAT + r')"')


def _tail_record(txt: str, source: str) -> Optional[Record]:
    """A record whose beginning is lost (e.g. it started on a page that was reused) but whose end still
    holds its uuid and timestamp, and its session id in the same record (before or after them, depending
    on the record type). Only the first record in ``txt`` can be such a tail: any later one has a visible
    start and is found on its own. Kept as a fragment with ``integrity="tail-only"``."""
    start = txt.find(FRAGMENT_STARTS[0])
    end = _TAIL_END_RE.search(txt, 0, start if start >= 0 else len(txt))
    if end is None:
        return None
    nxt = txt.find(FRAGMENT_STARTS[0], end.end())
    nxt = len(txt) if nxt < 0 else nxt
    before = list(_SESSION_RE.finditer(txt, 0, end.start()))
    sess = before[-1] if before else None
    lo = sess.start() if sess else end.start()
    if sess is None:
        sess = _SESSION_RE.search(txt, end.end(), min(nxt, end.end() + 2000))
        if sess is None:
            return None
    tail = txt[lo : max(end.end(), sess.end())]
    return Record(
        end.group(1),
        None,
        sess.group(1),
        end.group(2),
        None,
        [],
        summarize(tail[:400]),
        False,
        [source],
        text=tail,
        integrity="tail-only",
    )


def _canonical(r: Record) -> str:
    return json.dumps(r.raw, sort_keys=True, ensure_ascii=False) if r.raw is not None else (r.text or "")


def _better(a: Record, b: Record) -> bool:
    """True if ``a`` is a better primary copy than ``b``: complete over fragment, then the more trusted
    source, then a copy that does not span pages."""
    ka = (not a.complete, min(map(source_rank, a.sources)), a.integrity != "ok")
    kb = (not b.complete, min(map(source_rank, b.sources)), b.integrity != "ok")
    return ka < kb


def merge(records: Iterable[Record]) -> Dict[str, Record]:
    """De-duplicate by uuid.

    Identical copies are merged (their sources listed). Complete copies with the same uuid but different
    content are NOT merged silently: the best copy (see :func:`_better`) becomes the primary and every
    other version is kept in ``variants``, so the output can show the conflict. A forged or spliced
    record that reuses a real uuid is therefore reported, never counted as corroboration."""
    groups: Dict[str, List[Record]] = {}
    for r in records:
        groups.setdefault(r.key(), []).append(r)
    out: Dict[str, Record] = {}
    for k, lst in groups.items():
        versions: Dict[str, Record] = {}
        frags: List[Record] = []
        for r in lst:
            if not r.complete:
                frags.append(r)
                continue
            c = _canonical(r)
            cur = versions.get(c)
            if cur is None:
                versions[c] = dataclasses.replace(r, sources=list(r.sources), variants=[])
            else:
                for s in r.sources:
                    if s not in cur.sources:
                        cur.sources.append(s)
                if cur.integrity != "ok" and r.integrity == "ok":
                    cur.integrity = "ok"  # one clean copy of identical content is enough
        cands = list(versions.values())
        if not cands:
            best = dataclasses.replace(frags[0], sources=list(frags[0].sources), variants=[])
            for f in frags[1:]:
                for s in f.sources:
                    if s not in best.sources:
                        best.sources.append(s)
            out[k] = best
            continue
        best = cands[0]
        for c in cands[1:]:
            if _better(c, best):
                best = c
        best.variants = [c for c in cands if c is not best]
        for f in frags:
            if not fragment_agrees(f, best):
                best.variants.append(dataclasses.replace(f, sources=list(f.sources), variants=[]))
                continue
            for s in f.sources:
                if s not in best.sources:
                    best.sources.append(s)
        best.sources.sort(key=source_rank)  # stable: process copies first, then file cache, then physical
        out[k] = best
    return out


def fragment_agrees(f: Record, full: Record) -> bool:
    """True if fragment ``f`` can be a piece of complete record ``full``: every field the fragment has
    (type, parent, session, timestamp) is equal, and its text occurs in the full record. A fragment that
    disagrees is a different record reusing the uuid and is reported as a variant (conflict), never as a
    supporting copy."""
    if not full.complete or full.raw is None:
        return True
    for a, b in ((f.session, full.session), (f.timestamp, full.timestamp)):
        if a and b and a != b:
            return False
    if f.parent and f.parent != full.parent:
        return False
    body = json.dumps(full.raw, ensure_ascii=False, separators=(",", ":"))
    # A fragment's "type" may be a nested one (an attachment's, a content block's): it only has to occur
    # somewhere in the full record.
    if f.rtype and f'"type":"{f.rtype}"' not in body:
        return False
    probe = (f.text or "")[:160]
    if f.integrity != "tail-only":
        probe = probe[: max(0, len(probe) - 40)]  # the end of a fragment can be cut mid-field
    return not probe or probe in body or _loose(probe) in _loose(body)


def _loose(s: str) -> str:
    """Text with JSON escapes and redaction tags normalised, for comparing a fragment with a record."""
    s = re.sub(r"\[REDACTED:[^\]]*\]", "#", s)
    return re.sub(r"\\.|[^A-Za-z0-9]", "", s)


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

#: How Claude Code's Bash tool wraps a command (seen in 2.1.334 and 2.1.335 on Linux; Git Bash on
#: Windows runs the same shell code with Windows temp paths):
#:   bash -c "source <snapshot> 2>/dev/null || true && ... && eval '<cmd>' < /dev/null && pwd -P >| <tmp>/claude-XXXX-cwd"
#: Only ``eval '<cmd>'`` is required. To avoid matching ``eval '`` in unrelated text, the wrapper must
#: also carry the cwd file (within 400 characters after) or a shell-snapshot path (within 4 KiB
#: before); the exact text in between may change between versions without hiding the command.
_EVAL_RE = re.compile(r"eval '((?:[^']|'\\'')*)'")
_CWD_FILE_RE = re.compile(r"[^\s'\"|>]*claude-[0-9a-f]{3,}-cwd")
_SNAPSHOT_RE = re.compile(r"(\S*[/\\]\.claude[/\\]shell-snapshots[/\\]snapshot-[a-z]+-\d+-[a-z0-9]+\.sh)")
#: Tool names whose input.command is a shell command line.
SHELL_TOOLS = ("Bash", "PowerShell")


def _wrapper_at(text: str, m: re.Match[str], prefix: str) -> Optional[Dict[str, str]]:
    cwd = _CWD_FILE_RE.search(text, m.end(), m.end() + 400)
    snaps = _SNAPSHOT_RE.findall(prefix)
    if not cwd and not snaps:
        return None
    return {
        "command": m.group(1).replace("'\\''", "'"),
        "cwd_file": cwd.group(0) if cwd else "",
        "snapshot": snaps[-1] if snaps else "",
    }


def parse_bash_wrapper(text: str) -> Optional[Dict[str, str]]:
    """Recover the agent's command from a Bash-tool wrapper string (argv or heap copy).

    Returns ``{"command", "cwd_file", "snapshot"}`` or None. Single quotes escaped by the wrapper
    as ``'\\''`` are restored."""
    for m in _EVAL_RE.finditer(text):
        got = _wrapper_at(text, m, text[max(0, m.start() - 4096) : m.start()])
        if got:
            return got
    return None


def find_bash_wrappers(buf: bytes, enc: str = "utf-8") -> Iterator[Tuple[int, Dict[str, str]]]:
    """Yield (offset, parsed) for every wrapper string in a buffer, in UTF-8 or UTF-16LE."""
    width = 1 if enc == "utf-8" else 2
    pat = re.escape("eval '".encode(enc))
    for m in re.finditer(pat, buf):
        st = m.start()
        if width == 2 and st % 2:
            continue
        # Decode prefix and tail separately: with errors="replace" a byte offset is not a str index.
        tail = bytes(buf[st : st + 65536 * width]).decode(enc, "replace")
        em = _EVAL_RE.match(tail)
        if not em:
            continue
        p0 = max(0, st - 4096 * width)
        p0 -= (st - p0) % width
        prefix = bytes(buf[p0:st]).decode(enc, "replace")
        got = _wrapper_at(tail, em, prefix)
        if got:
            yield st, got


def shell_tool_uses(obj) -> Iterator[Dict[str, str]]:
    """Every shell tool call (``{"type":"tool_use","name":"Bash","input":{"command":...}}``) anywhere in
    a parsed JSON value - a transcript record, an API request body or a bare content block - with the
    session, cwd and timestamp of the nearest enclosing record."""
    stack: List[Tuple[object, Dict[str, str]]] = [(obj, {})]
    while stack:
        o, ctx = stack.pop()
        if isinstance(o, list):
            stack.extend((x, ctx) for x in o)
            continue
        if not isinstance(o, dict):
            continue
        ctx = _context(o, ctx)
        if o.get("type") == "tool_use" and o.get("name") in SHELL_TOOLS and isinstance(o.get("input"), dict):
            cmd = o["input"].get("command")
            if isinstance(cmd, str) and cmd:
                yield {
                    "id": str(o.get("id") or ""),
                    "tool": str(o["name"]),
                    "command": cmd,
                    "description": str(o["input"].get("description") or ""),
                    **ctx,
                }
            continue
        stack.extend((v, ctx) for v in o.values() if isinstance(v, (dict, list)))


def _context(o: dict, ctx: Dict[str, str]) -> Dict[str, str]:
    """Inherit session/cwd/timestamp from an enclosing record (transcript line, history entry)."""
    new = dict(ctx)
    for k, dst in (("sessionId", "session"), ("cwd", "cwd"), ("project", "project"), ("timestamp", "when")):
        v = o.get(k)
        if isinstance(v, str) and v:
            new[dst] = v
        elif k == "timestamp" and isinstance(v, (int, float)):
            new[dst] = _when(v)
    return new


# --------------------------------------------------------------------------------------------
# Screen (TUI render buffers)
# --------------------------------------------------------------------------------------------

_ANSI = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b[=>78]"
)
#: Cursor moves that stand for whitespace in a frame. Claude Code 2.1.335's renderer positions words
#: with "cursor to column" (CSI n G) instead of writing spaces; without this, words glue together.
_CURSOR_COL = re.compile(r"\x1b\[\d*[CG]")
_CURSOR_ROW = re.compile(r"\x1b\[\d*(?:;\d*)?[Hf]|\x1b\[\d*[ABEFd]")


def screen_run(buf: bytes, hit: int, min_len: int = 8, max_len: int = 400) -> Tuple[int, List[str]]:
    """``(run_start, lines)`` for the NUL-delimited run around ``hit`` (an ESC[ position).

    Claude Code's terminal renderer writes ANSI-escaped frames; these write buffers stay in the heap
    and hold the conversation as displayed, even when no transcript JSON is left. ``run_start`` (offset
    of the run in ``buf``) lets a caller count each buffer once however many escapes it contains."""
    start = buf.rfind(b"\x00", 0, hit) + 1
    end = buf.find(b"\x00", hit)
    if end < 0:
        end = len(buf)
    txt = buf[start:end].decode("utf-8", "replace")
    txt = _CURSOR_ROW.sub("\n", txt)
    txt = _CURSOR_COL.sub(" ", txt)
    txt = _ANSI.sub("", txt)
    out = []
    for line in txt.splitlines():
        line = " ".join(line.split())
        if min_len <= len(line) <= max_len and line.count("�") * 4 < len(line):
            out.append(line)
    return start, out


#: Marks of Claude Code's renderer in a render buffer. STRONG ones are specific to Claude Code (tool-result
#: elbow, spinner star, interrupt hint, shortcut hint, its box frame). WEAK ones are common: the prompt
#: arrow and bullet (zsh/starship prompts, ``systemctl status``) and 24-bit colour codes (bat, delta, vim).
#: Measured on the PALL D3 image (physical memory, Claude exited): the weak+strong filter keeps 46 of 54
#: marker lines and drops 98% of other lines; strong alone keeps only 7, because most of Claude Code's
#: per-line writes carry nothing but colour codes. Physical Screen lines therefore carry their level.
CLAUDE_SCREEN_STRONG = (
    "\u23bf".encode(),  # tool result elbow
    "\u273b".encode(),  # spinner
    b"esc to interrupt",
    b"? for shortcuts",
    "\u256d\u2500".encode(),  # box frame top
    "\u2570\u2500".encode(),  # box frame bottom
)
CLAUDE_SCREEN_WEAK = (
    "\u276f".encode(),  # prompt arrow
    "\u25cf".encode(),  # message bullet
    b"\x1b[38;2;",
    b"\x1b[48;2;",
)
CLAUDE_SCREEN_SIGNS = CLAUDE_SCREEN_STRONG + CLAUDE_SCREEN_WEAK


def screen_level(raw: bytes) -> Optional[str]:
    """``"strong"``, ``"weak"`` or None: how much a render buffer looks like Claude Code's."""
    if any(x in raw for x in CLAUDE_SCREEN_STRONG):
        return "strong"
    if any(x in raw for x in CLAUDE_SCREEN_WEAK):
        return "weak"
    return None


def run_bytes(buf: bytes, hit: int) -> bytes:
    """The NUL-delimited run around ``hit``."""
    start = buf.rfind(b"\x00", 0, hit) + 1
    end = buf.find(b"\x00", hit)
    return buf[start : end if end >= 0 else len(buf)]


def looks_like_claude_screen(raw: bytes) -> bool:
    """True if a render buffer carries at least one of :data:`CLAUDE_SCREEN_SIGNS`."""
    return screen_level(raw) is not None


def screen_lines(buf: bytes, hit: int, min_len: int = 8, max_len: int = 400) -> List[str]:
    """Text lines of the NUL-delimited run around ``hit`` with ANSI stripped (see :func:`screen_run`)."""
    return screen_run(buf, hit, min_len, max_len)[1]


# --------------------------------------------------------------------------------------------
# Prompts (API message objects, prompt history, last-prompt)
# --------------------------------------------------------------------------------------------

PROMPT_ANCHORS = ('"role":"user"', '"role":"assistant"', '"display":"', '"lastPrompt":"')

#: Text that Claude Code itself puts into user-role messages (never typed by a person).
INJECTED_PREFIXES = (
    "<system-reminder>",
    "<local-command-caveat>",
    "Caveat: ",
    "[SUGGESTION MODE",
    "<task-notification>",
    "<session>",
    "<user-memory-input>",
)
#: Tags of things the user did type, wrapped by Claude Code: ``!cmd`` shell escapes and slash commands.
_BASH_INPUT = re.compile(r"^\s*<bash-input>([\s\S]*?)</bash-input>")
_SLASH = re.compile(r"<command-name>([\s\S]*?)</command-name>")
_SLASH_ARGS = re.compile(r"<command-args>([\s\S]*?)</command-args>")
#: Output of those, also wrapped by Claude Code (role "tool").
_TOOL_OUT = ("<bash-stdout>", "<bash-stderr>", "<local-command-stdout>", "<local-command-stderr>")
#: Longest text kept per tool input/output (characters, before redaction).
MAX_TOOL_TEXT = 4000

#: Kinds a person typed (history = the prompt-history file; the others are typed commands).
TYPED_KINDS = ("history",)


def _norm_typed(t: str) -> str:
    return " ".join(t.split()).lstrip("!").strip()


def is_typed(role: str, kind: str, text: str, history: Iterable[str]) -> bool:
    """Typed=yes rule shared by the Linux and Windows plugins: a prompt-history entry, or a user message
    (text, ``!command`` or slash command) whose text equals a history entry. A ``<bash-input>`` or
    ``<command-name>`` message alone is not enough: anyone can write those tags into memory."""
    if kind == "history":
        return True
    if role != "user" or kind not in ("text", "shell-escape", "slash-command"):
        return False
    h = history if isinstance(history, (set, frozenset)) else {_norm_typed(x) for x in history}
    return _norm_typed(text) in h


def history_set(texts: Iterable[str]) -> Set[str]:
    """Normalised history texts for :func:`is_typed`."""
    return {_norm_typed(t) for t in texts}


@dataclasses.dataclass(frozen=True, order=True)
class Message:
    """One conversation item recovered from memory."""

    order: int  # index in the longest ``messages`` array it came from, -1 if none
    role: str  # user, assistant, tool, system
    kind: str  # history, text, tool_use, tool_result, shell-escape, slash-command, shell-output, injected, last-prompt
    text: str  # NOT redacted
    when: str = ""  # ISO-8601 UTC (only history entries carry their own time)
    session: str = ""
    project: str = ""


def classify_user_text(text: str) -> Tuple[str, str, str]:
    """``(role, kind, text)`` for the text of a user-role message: typed text, a typed ``!command`` or
    slash command, tool/command output, or context Claude Code injected itself."""
    s = text.lstrip()
    m = _BASH_INPUT.match(s)
    if m:
        return "user", "shell-escape", m.group(1)
    m = _SLASH.search(s)
    if m and s.startswith(("<command-name>", "<command-message>")):
        args = _SLASH_ARGS.search(s)
        return "user", "slash-command", (m.group(1).strip() + " " + (args.group(1).strip() if args else "")).strip()
    if s.startswith(_TOOL_OUT):
        return "tool", "shell-output", s
    if s.startswith(INJECTED_PREFIXES):
        return "system", "injected", s
    return "user", "text", text


def _clip(s: str) -> str:
    return s if len(s) <= MAX_TOOL_TEXT else s[: MAX_TOOL_TEXT - 1] + "…"


def _block_texts(content) -> Iterator[Tuple[str, str]]:
    """(kind, text) for a message ``content`` (str or list of blocks). Tool calls include what was
    written: Write content, Edit old/new strings, the shell command; tool results include their text."""
    if isinstance(content, str):
        yield "text", content
        return
    for b in content if isinstance(content, list) else []:
        if not isinstance(b, dict):
            continue
        t = b.get("type")
        if t == "text" and isinstance(b.get("text"), str):
            yield "text", b["text"]
        elif t == "tool_use":
            yield "tool_use", tool_use_text(b)
        elif t == "tool_result":
            c = b.get("content")
            if isinstance(c, list):
                c = "\n".join(str(x.get("text", "")) for x in c if isinstance(x, dict) and x.get("type") == "text")
            if isinstance(c, str) and c.strip():
                yield "tool_result", _clip(c)


def tool_use_text(b: dict) -> str:
    """One readable line (plus body) for a tool_use block."""
    name = str(b.get("name", "?"))
    inp = b.get("input") if isinstance(b.get("input"), dict) else {}
    path = inp.get("file_path") or inp.get("notebook_path") or inp.get("path") or ""
    if isinstance(inp.get("command"), str):
        return f"[{name}] {inp['command']}"
    if name == "Write" and isinstance(inp.get("content"), str):
        body = inp["content"]
        return f"[Write] {path} ({len(body)} chars, sha256 {hash12(body)}):\n{_clip(body)}"
    if name in ("Edit", "MultiEdit"):
        edits = inp.get("edits") if isinstance(inp.get("edits"), list) else [inp]
        parts = []
        for e in edits:
            if isinstance(e, dict):
                parts.append(f"- {e.get('old_string', '')!s}\n+ {e.get('new_string', '')!s}")
        return f"[{name}] {path}:\n" + _clip("\n".join(parts))
    if name == "NotebookEdit" and isinstance(inp.get("new_source"), str):
        return f"[NotebookEdit] {path}:\n{_clip(inp['new_source'])}"
    if path:
        return f"[{name}] {path}"
    return f"[{name}] " + _clip(json.dumps(inp, ensure_ascii=False))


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


_HISTORY_NEXT = re.compile(r',"(?:pastedContents|timestamp|project|sessionId)":')


def salvage_history(text: str) -> Optional[dict]:
    """A prompt-history entry whose end was overwritten (``{"display":"...","pastedContents":{},
    "timestamp":17..,"project":<garbage>``). Kept only if it starts the object, the typed text is a
    complete JSON string and a history key follows it; the fields still intact are read back."""
    if not text.startswith('{"display":"'):
        return None
    try:
        disp, end = json.JSONDecoder().raw_decode(text, 11)
    except ValueError:
        return None
    rest = text[end : end + 600]
    if not isinstance(disp, str) or not _HISTORY_NEXT.match(rest):
        return None
    obj: dict = {"display": disp}
    m = re.search(r'"timestamp":(\d{10,13})[,}]', rest)
    if m:
        obj["timestamp"] = int(m.group(1))
    for key in ("project", "sessionId"):
        m = re.search('"' + key + r'":("(?:[^"\\\x00-\x1f]|\\.){1,400}")[,}]', rest)
        if m:
            try:
                obj[key] = json.loads(m.group(1))
            except ValueError:
                pass
    return obj if len(obj) > 1 else None


def prompt_object(h: Hit) -> Optional[dict]:
    """The object a Prompts anchor hit stands for: the parsed object, or a salvaged history entry."""
    if h.complete:
        return h.obj
    if h.anchor == '"display":"':
        return salvage_history(h.text)
    return None


def messages_from_obj(obj) -> Iterator[Message]:
    """Walk a parsed JSON value and yield a :class:`Message` for every conversation item.

    ``order`` is the index inside the longest ``messages`` array seen in ``obj`` (-1 if none), so a
    recovered API request body gives the conversation in its original order. Prompt-history entries
    (``{"display":..., "timestamp":..., "sessionId":..., "project":...}``) keep their session and project,
    so a prompt recovered from a freed page still says which session and directory it belonged to.
    Every item is classified (see :func:`classify_user_text`); nothing is dropped here."""
    stack: List[Tuple[object, int, Dict[str, str]]] = [(obj, -1, {})]
    while stack:
        o, idx, ctx = stack.pop()
        if isinstance(o, list):
            is_msgs = bool(o) and all(isinstance(x, dict) and x.get("role") in ("user", "assistant") for x in o)
            stack.extend((x, i if is_msgs else idx, ctx) for i, x in enumerate(o))
            continue
        if not isinstance(o, dict):
            continue
        ctx = _context(o, ctx)
        sess, proj = ctx.get("session", ""), ctx.get("project", "") or ctx.get("cwd", "")
        role = o.get("role")
        if role in ("user", "assistant") and "content" in o:
            for kind, text in _block_texts(o["content"]):
                if not text.strip():
                    continue
                r, k, t = (role, kind, text)
                if role == "user" and kind == "text":
                    r, k, t = classify_user_text(text)
                elif kind == "tool_result":
                    r = "tool"
                yield Message(idx, r, k, t, "", sess, proj)
            continue
        if isinstance(o.get("display"), str) and ("sessionId" in o or "project" in o or "timestamp" in o):
            # The prompt history holds only what a person typed, so nothing in it is "injected".
            r, k, t = classify_user_text(o["display"])
            if k not in ("shell-escape", "slash-command"):
                r, k, t = "user", "history", o["display"]
            yield Message(idx, r, k, t, _when(o.get("timestamp")), sess, proj)
        if isinstance(o.get("lastPrompt"), str):
            yield Message(idx, "user", "last-prompt", o["lastPrompt"], "", sess, proj)
        stack.extend((v, idx, ctx) for v in o.values() if isinstance(v, (dict, list)))


def embedded_in_source(before: bytes, enc: str) -> bool:
    """True if the byte(s) right before an extracted object are a quote or backtick: the JSON is a
    literal inside program text (e.g. help examples), not data the program serialized."""
    ch = before[-2:-1] if enc == "utf-16-le" else before[-1:]
    return ch in (b"'", b'"', b"`")


# --------------------------------------------------------------------------------------------
# Files Claude Code leaves outside the transcript (for page-cache / file-object listings)
# --------------------------------------------------------------------------------------------

#: (kind, regex on a path with / or \ separators). Purge removes transcripts, file history and the
#: prompt history; these survive it and prove that a session existed.
ARTIFACT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = tuple(
    (k, re.compile(p, re.I))
    for k, p in (
        ("transcript", r"[/\\]\.claude[/\\]projects[/\\][^/\\]+[/\\][^/\\]+\.jsonl$"),
        ("prompt-history", r"[/\\]\.claude[/\\]history\.jsonl$"),
        ("purge-tombstone", r"[/\\]\.claude[/\\]state[/\\]deleted-transcripts[/\\]"),
        ("session-registry", r"[/\\]\.claude[/\\]sessions[/\\]\d+\.json$"),
        ("session-env", r"[/\\]\.claude[/\\]session-env[/\\]"),
        ("shell-snapshot", r"[/\\]\.claude[/\\]shell-snapshots[/\\]"),
        ("file-history", r"[/\\]\.claude[/\\]file-history[/\\]"),
        ("todos", r"[/\\]\.claude[/\\]todos[/\\]"),
        ("config-backup", r"[/\\]\.claude[/\\]backups[/\\]"),
        # the OAuth token file and the temp copies Claude Code writes before renaming them over it
        ("credentials", r"[/\\]\.claude[/\\]\.credentials\.json(?:\.tmp\.[^/\\]*)?$"),
        # per-process session key (sessions/<pid>.<hash>.key): a secret too
        ("session-key", r"[/\\]\.claude[/\\]sessions[/\\][^/\\]+\.key(?:\.tmp\.[^/\\]*)?$"),
        ("config", r"[/\\]\.claude\.json$"),
        ("claude-install", r"[/\\]\.claude[/\\](?:plugins|skills|cache|statsig|ide|local)(?:[/\\]|$)"),
        ("claude-other", r"[/\\]\.claude[/\\]"),
        # Linux /tmp/claude-<uid>/<project>/<session>/tasks/, Windows %TEMP%\claude\<hash>\<session>\tasks\
        ("bash-tool-output", r"[/\\]claude(?:-\d+)?[/\\].+[/\\]tasks[/\\][^/\\]+\.output$"),
        ("bash-tool-cwd", r"[/\\]claude-[0-9a-f]{3,}-cwd$"),
        ("claude-tmp", r"[/\\](?:tmp|temp)[/\\]claude(?:-|[/\\])"),
        # MCP server logs per project: ~/.cache/claude-cli-nodejs/<project>/, %LOCALAPPDATA%\claude-cli-nodejs\Cache\<project>\
        ("mcp-log", r"[/\\]claude-cli-nodejs[/\\]"),
    )
)
#: Installed plugins, skills and caches: hundreds of files that say nothing about a session.
NOISE_FILE_KINDS = ("claude-install",)
#: Files read first so the account/organization ids in them are redacted everywhere (see Redactor.learn).
PRELEARN_KINDS = ("config", "config-backup", "session-registry")
#: Never read or preview these (they hold credentials).
SECRET_FILE_KINDS = ("credentials", "session-key")


def artifact_kind(path: str) -> Optional[str]:
    """Kind of a Claude Code artifact path (see :data:`ARTIFACT_PATTERNS`), or None."""
    for k, p in ARTIFACT_PATTERNS:
        if p.search(path or ""):
            return k
    return None


_ENCODED_PROJECT = re.compile(
    r"(?:[/\\](?:tmp|temp)[/\\]claude-\d*|[/\\]\.claude[/\\]projects|[/\\]claude-cli-nodejs(?:[/\\]Cache)?)"
    r"[/\\]([^/\\]+)(?:[/\\]|$)",
    re.I,
)
#: Folders inside a project that are not listed (unless asked): they hold thousands of files.
PROJECT_SKIP = ("/.git/", "/node_modules/", "\\.git\\", "\\node_modules\\")


#: Folders too broad to list as a project even if Claude Code was started there (/, /tmp, a home folder,
#: a drive root, the Windows temp folder): they would list the whole system.
_BROAD_DIR = re.compile(
    r"^(?:/|/tmp|/var/tmp|/root|/home/[^/]+|/Users/[^/]+|[A-Za-z]:\\?|[A-Za-z]:\\Users\\[^\\]+|\\|\\Users\\[^\\]+"
    r"|.*[/\\]AppData[/\\]Local[/\\]Temp)$",
    re.I,
)


def encode_project(path: str) -> str:
    """Claude Code's folder name for a project path: every character that is not a letter or digit
    becomes '-' (``/home/u/work/pall`` -> ``-home-u-work-pall``, ``C:\\w`` -> ``C--w``)."""
    return re.sub(r"[^A-Za-z0-9]", "-", path)


def project_dirs(paths: Iterable[str]) -> Set[str]:
    """Project folders whose encoded names appear under ``/tmp/claude-<uid>/``, ``~/.claude/projects/`` or
    the MCP log cache (``claude-cli-nodejs``).
    The encoding is lossy, so a folder counts only if it is itself among ``paths``."""
    paths = list(paths)
    encoded = {m.group(1) for p in paths for m in [_ENCODED_PROJECT.search(p or "")] if m}
    # Windows kernel paths have no drive letter (\Users\u\w): C--Users-u-w also matches -Users-u-w
    encoded |= {e[2:] for e in encoded if re.match(r"^[A-Za-z]--", e)}
    return {
        p.rstrip("/\\")
        for p in paths
        if p and encode_project(p.rstrip("/\\")) in encoded and not _BROAD_DIR.match(p.rstrip("/\\") or "/")
    }


def in_project(path: str, dirs: Set[str], include_skipped: bool = False) -> bool:
    """True if ``path`` lies under one of ``dirs`` (and not under .git/node_modules unless asked)."""
    for d in dirs:
        if path.startswith(d) and path[len(d) : len(d) + 1] in ("/", "\\"):
            return include_skipped or not any(s in path for s in PROJECT_SKIP)
    return False


#: A session uuid is a whole path component (``.../session-env/<uuid>/``, ``.../<uuid>/tasks/``) or a
#: transcript file name (``<uuid>.jsonl``). Uuids inside a folder name (``synced/<org>_<account>``) are not.
_SESSION_UUID_IN_PATH = re.compile(
    r"(?:^|[/\\])([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\.jsonl?)?(?=$|[/\\])", re.I
)


def session_from_path(path: str) -> str:
    """The session uuid in a Claude Code artifact path (transcript, session-env, tasks dir), or ''."""
    m = _SESSION_UUID_IN_PATH.search(path or "")
    return m.group(1) if m else ""
