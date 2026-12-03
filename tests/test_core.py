# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Unit tests for claudecode_core on synthetic blobs (no memory images needed)."""

import json
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "plugins"))

import claudecode_core as cc  # noqa: E402

SID = "0b9f6a52-1111-4222-8333-944455556666"
FAKE_OAT = "sk-ant-oat01-" + "A" * 40 + "_fakefakefake"
FAKE_RT = "sk-ant-ort01-" + "B" * 40 + "-fakefakefake"


def rec(uuid, parent, rtype="user", content="hello", ts="2026-12-02T10:00:00.000Z"):
    """A record with Claude Code's key order (parentUuid first)."""
    return {
        "parentUuid": parent,
        "isSidechain": False,
        "userType": "external",
        "cwd": "/home/ccfv/work/R1",
        "sessionId": SID,
        "version": "2.1.334",
        "type": rtype,
        "message": {"role": rtype, "content": content},
        "uuid": uuid,
        "timestamp": ts,
    }


def line(o):
    return json.dumps(o, separators=(",", ":"))


def noise(n, seed=1):
    r = random.Random(seed)
    return bytes(r.randrange(0, 256) for _ in range(n))


def test_complete_utf8_record():
    o = rec("u1", None)
    buf = noise(1000) + line(o).encode() + b"\x00" + noise(500, 2)
    hits = list(cc.scan_buffer(buf))
    comp = [h for h in hits if h.complete]
    assert len(comp) == 1
    assert comp[0].obj == o
    assert comp[0].offset == 1000
    assert comp[0].encoding == "utf-8"


def test_complete_utf16_record():
    o = rec("u2", "u1", content="café ☃ snowman")
    data = line(o).encode("utf-16-le")
    buf = noise(1001) + data + noise(300, 3)  # odd prefix: UTF-16 at an odd offset
    comp = [h for h in cc.scan_buffer(buf) if h.complete]
    assert len(comp) == 1 and comp[0].obj == o
    assert comp[0].encoding == "utf-16-le"
    assert comp[0].offset == 1001 and comp[0].length == len(data)


def test_fragment_truncated_record():
    o = rec("u3", "u2", content="x" * 200)
    t = line(o).encode()
    cut = t[: t.index(b'"uuid"') + 20]  # uuid key present, value cut
    buf = noise(64) + t[:150] + b"\x00\x00" + noise(64, 4)
    hits = list(cc.scan_buffer(buf))
    assert hits and not hits[0].complete
    f = cc.fragment_fields(hits[0].text)
    assert f["sessionId"] == SID and f["parentUuid"] == "u2"
    assert cut  # silence linter


def test_split_across_pages_is_fragment_on_each_side():
    o = rec("u4", "u3", content="y" * 5000)
    t = line(o).encode()
    page = 4096
    # first part ends at a page boundary followed by an unrelated (zero) page
    buf = t[:page] + b"\x00" * page + t[page:]
    hits = list(cc.scan_buffer(buf))
    assert any(not h.complete and h.offset == 0 for h in hits)
    assert not any(h.complete for h in hits)


def test_secondary_anchor_finds_outer_record():
    o = rec(
        "u5",
        "u4",
        rtype="assistant",
        content=[
            {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": "echo hi; sleep 90"}}
        ],
    )
    t = line(o).encode()
    # destroy the primary anchor so only secondary anchors remain
    t2 = t.replace(b'{"parentUuid":', b'{"parentUUID":', 1)
    hits = [h for h in cc.scan_buffer(noise(77) + t2 + b"\x00") if h.complete]
    assert hits and hits[0].obj["uuid"] == "u5" and hits[0].offset == 77


def test_redaction_and_inventory():
    o = rec("u6", None, content=f"token {FAKE_OAT} and Authorization: Bearer {FAKE_RT} mail a.b@example.org")
    o["oauth"] = {"accessToken": FAKE_OAT, "refreshToken": FAKE_RT}
    red = cc.Redactor()
    h = [h for h in cc.scan_buffer(line(o).encode()) if h.complete][0]
    r = cc.record_from_hit(h, "test", red)
    dumped = json.dumps(r.raw) + r.summary
    assert FAKE_OAT not in dumped and FAKE_RT not in dumped
    assert "a.b@example.org" not in dumped
    assert "[REDACTED:" in dumped
    counts = red.counts()
    hashes = {h for _, hs in counts.values() for h in hs}
    assert cc.hash12(FAKE_OAT) in hashes and cc.hash12(FAKE_RT) in hashes


def test_redact_plain_text_formats():
    red = cc.Redactor()
    s = red.redact(f"x-api-key: {FAKE_OAT}\ncookie sessionKey={FAKE_RT};")
    assert FAKE_OAT not in s and FAKE_RT not in s


def test_timeline_order_and_dedupe():
    a = rec("a", None, ts="2026-12-02T10:00:00Z")
    b = rec("b", "a", rtype="assistant", ts="2026-12-02T10:00:05Z")
    c = rec("c", "b", ts="2026-12-02T10:00:09Z")
    blob = b"\x00".join(line(x).encode() for x in (c, a, b, a)) + b"\x00"
    red = cc.Redactor()
    recs = [cc.record_from_hit(h, f"off:{h.offset}", red) for h in cc.scan_buffer(blob)]
    merged = cc.merge(r for r in recs if r)
    tl = cc.build_timeline(merged)
    assert [r.uuid for _, r, _ in tl] == ["a", "b", "c"]
    assert len(merged["a"].sources) == 2
    assert [d for d, _, _ in tl] == [0, 1, 2]


def test_missing_parent_flagged():
    b = rec("b", "a")
    red = cc.Redactor()
    recs = [cc.record_from_hit(h, "x", red) for h in cc.scan_buffer(line(b).encode())]
    tl = cc.build_timeline(cc.merge(r for r in recs if r))
    assert tl[0][2] is True


def test_no_false_positive_on_noise():
    buf = noise(200000, 9) + b'"sessionId":"' + noise(1000, 10)
    recs = [h for h in cc.scan_buffer(buf) if h.complete]
    assert recs == []


def test_token_kinds_full_and_partial():
    red = cc.Redactor()
    full = "sk-ant-oat01-" + "C" * 95
    part = "sk-ant-oat01-" + "D" * 20
    red.redact(f"{full} and {part}")
    kinds = red.counts()
    assert kinds["anthropic-oat01"][0] == 1
    assert kinds["anthropic-oat01-partial"][0] == 1


WRAP = (
    "/bin/bash -c source /home/u/.claude/shell-snapshots/snapshot-bash-1796204590113-c3zudp.sh 2>/dev/null || true "
    "&& { \\builtin unalias -- 'which'; } >/dev/null 2>&1 || true && eval 'echo it'\\''s; sleep 1' < /dev/null "
    "&& pwd -P >| /tmp/claude-4a49-cwd"
)


def test_parse_bash_wrapper():
    p = cc.parse_bash_wrapper(WRAP)
    assert p["command"] == "echo it's; sleep 1"
    assert p["cwd_file"] == "/tmp/claude-4a49-cwd"
    assert p["snapshot"].endswith("snapshot-bash-1796204590113-c3zudp.sh")


def test_find_bash_wrappers_in_blob():
    blob = b"\x00" * 100 + WRAP.encode() + b"\x00" * 50
    hits = list(cc.find_bash_wrappers(blob))
    assert len(hits) == 1 and hits[0][1]["command"] == "echo it's; sleep 1"


def test_metadata_lines_are_records_and_not_collapsed():
    a = {"type": "mode", "mode": "normal", "sessionId": SID}
    b = {"type": "ai-title", "aiTitle": "x", "sessionId": SID}
    blob = line(a).encode() + b"\n" + line(b).encode() + b"\x00"
    red = cc.Redactor()
    recs = [cc.record_from_hit(h, "x", red) for h in cc.scan_buffer(blob) if h.complete]
    assert len(recs) == 2
    assert len(cc.merge(recs)) == 2


def test_identity_keys_hashed():
    o = {
        "type": "session-owner",
        "accountUuid": "11111111-2222-3333-4444-555555555555",
        "organizationUuid": "66666666-7777-8888-9999-000000000000",
        "sessionId": SID,
    }
    red = cc.Redactor()
    r = cc.record_from_hit(
        next(h for h in cc.scan_buffer(line(o).encode() + b"\x00") if h.complete), "x", red
    )
    dumped = json.dumps(r.raw) + r.summary
    assert "11111111-2222" not in dumped and "66666666-7777" not in dumped
    assert "[REDACTED:id-accountUuid:" in dumped


def test_screen_lines_strip_ansi():
    buf = b"\x00junk\x00\x1b[2K\x1b[1G\x1b[38;5;246m\xe2\x9d\xaf Use the Bash tool to run it\x1b[39m\r\nok line here\x00tail"
    lines = cc.screen_lines(buf, buf.index(b"\x1b["))
    assert "❯ Use the Bash tool to run it" in lines
    assert "ok line here" in lines


def test_js_source_with_anchor_is_not_a_fragment():
    js = b"\x00'),ye=Buffer.from('{\"parentUuid\":'),Z=Buffer.from('\"uuid\":\"'),q=e.indexOf(10,Ae)\x00"
    red = cc.Redactor()
    recs = [cc.record_from_hit(h, "x", red) for h in cc.scan_buffer(js)]
    assert all(r is None for r in recs)


def test_wrapper_found_after_binary_prefix():
    # Non-UTF-8 bytes before the wrapper used to shift the decoded index past "eval '".
    w = (
        b"source /home/u/.claude/shell-snapshots/snapshot-bash-1796225103478-k958v3.sh 2>/dev/null || true"
        b" && eval 'echo it'\\''s; sleep 9' < /dev/null && pwd -P >| /tmp/claude-126a-cwd\x00"
    )
    buf = b"\xff\xfe\x80\xc3" * 300 + w + b"\x00" * 64
    got = list(cc.find_bash_wrappers(buf))
    assert len(got) == 1
    assert got[0][1]["command"] == "echo it's; sleep 9"
    assert got[0][1]["cwd_file"] == "/tmp/claude-126a-cwd"
    assert got[0][1]["snapshot"].endswith("snapshot-bash-1796225103478-k958v3.sh")


def test_messages_from_api_request_body():
    body = {
        "model": "m",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "<system-reminder>ctx</system-reminder>"},
                    {"type": "text", "text": "Create notes.txt"},
                ],
            },
            {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "t", "name": "Bash", "input": {"command": "echo hi; sleep 9"}}
                ],
            },
            {"role": "user", "content": "Read it back"},
        ],
    }
    got = sorted((m.order, m.role, m.kind, m.text) for m in cc.messages_from_obj(body))
    assert got == [
        (0, "system", "injected", "<system-reminder>ctx</system-reminder>"),
        (0, "user", "text", "Create notes.txt"),
        (1, "assistant", "tool_use", "[Bash] echo hi; sleep 9"),
        (2, "user", "text", "Read it back"),
    ]
    h = list(cc.messages_from_obj({"display": "hello", "sessionId": "s", "timestamp": 1796225064123}))
    assert [(m.role, m.kind, m.text, m.when, m.session) for m in h] == [
        ("user", "history", "hello", "2026-12-02T15:24:24.123Z", "s")
    ]
    lp = list(cc.messages_from_obj({"lastPrompt": "x"}))
    assert [(m.role, m.kind, m.text) for m in lp] == [("user", "last-prompt", "x")]


def test_embedded_in_source():
    assert cc.embedded_in_source(b"x'", "utf-8")
    assert cc.embedded_in_source(b"`\x00", "utf-16-le")
    assert not cc.embedded_in_source(b"\x00\x12", "utf-8")
    assert not cc.embedded_in_source(b",", "utf-8")
