# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Regression tests for the problems found by the PALL review panels (2026-12-03).

Each test names the finding it guards against. All secrets here are fake."""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "plugins"))

import claudecode_core as cc  # noqa: E402

SID = "2e934a22-6f0e-40be-8948-402d051ae74f"
U1 = "11111111-2222-4333-8444-555555555555"
U2 = "66666666-7777-4888-9999-aaaaaaaaaaaa"
FAKE_ACCT = "f8d2e3f2-0000-4000-8000-000000000001"


def rec(uuid, parent, text, ts="2026-12-03T17:21:06.214Z"):
    return {
        "parentUuid": parent,
        "isSidechain": False,
        "cwd": "/home/ccfv/work/pall",
        "sessionId": SID,
        "version": "2.1.335",
        "type": "user",
        "message": {"role": "user", "content": text},
        "uuid": uuid,
        "timestamp": ts,
    }


def hit_for(obj, offset=0x1000):
    txt = json.dumps(obj, separators=(",", ":"))
    return cc.Hit(offset, len(txt), "utf-8", True, obj, txt, cc.PRIMARY_ANCHOR)


# --- attribution (judges/defence #2: history rows lost sessionId/project) ----------------------


def test_history_entry_keeps_session_and_project():
    h = {"display": "What can you tell me", "timestamp": 1796318466214, "project": "/home/ccfv/work/pall", "sessionId": SID}
    (m,) = list(cc.messages_from_obj(h))
    assert (m.kind, m.session, m.project, m.when) == ("history", SID, "/home/ccfv/work/pall", "2026-12-03T17:21:06.214Z")


def test_api_message_inherits_session_from_enclosing_record():
    msgs = list(cc.messages_from_obj(rec(U1, None, "hello there")))
    assert [(m.role, m.kind, m.session) for m in msgs] == [("user", "text", SID)]


# --- role=user is not "typed by the user" (defence #1, red team FP #4) ------------------------


def test_claude_internal_text_is_not_user():
    for t in (
        "[SUGGESTION MODE: Suggest what the user might naturally type next into Claude Code.]",
        "<task-notification>\n<task-id>bzh00wrj7</task-id>",
        "<session>\n? Answer\n</session>\n\nWrite the title",
        "<system-reminder>x</system-reminder>",
    ):
        assert cc.classify_user_text(t)[:2] == ("system", "injected"), t


def test_typed_shell_escape_and_slash_command_are_kept():
    assert cc.classify_user_text("<bash-input>ls -la</bash-input>") == ("user", "shell-escape", "ls -la")
    role, kind, text = cc.classify_user_text(
        "<command-name>/review</command-name>\n<command-message>review</command-message>\n<command-args>PR 7</command-args>"
    )
    assert (role, kind, text) == ("user", "slash-command", "/review PR 7")
    assert cc.classify_user_text("<bash-stdout>out</bash-stdout>")[:2] == ("tool", "shell-output")


# --- what the agent wrote (red team FN #3) -------------------------------------------------------


def test_write_content_edit_strings_and_tool_results_are_reported():
    body = "CCFV-PALL-b29d1aa8c150438c\nI had no information."
    msg = {
        "role": "assistant",
        "content": [
            {"type": "tool_use", "id": "a", "name": "Write", "input": {"file_path": "/w/dossier.txt", "content": body}},
            {"type": "tool_use", "id": "b", "name": "Edit", "input": {"file_path": "/w/x.py", "old_string": "a=1", "new_string": "a=2"}},
        ],
    }
    texts = [m.text for m in cc.messages_from_obj(msg)]
    assert any("[Write] /w/dossier.txt" in t and "CCFV-PALL-b29d1aa8c150438c" in t for t in texts)
    assert any("[Edit] /w/x.py" in t and "+ a=2" in t for t in texts)
    res = {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": "File created"}]}
    assert [(m.role, m.kind) for m in cc.messages_from_obj(res)] == [("tool", "tool_result")]


# --- redaction leaks (red team FP #5) -------------------------------------------------------------


def test_identity_redacted_in_fragment_text_plain_and_escaped():
    red = cc.Redactor()
    for raw in (
        '{"parentUuid":"%s","oauthAccount":{"accountUuid":"%s","organizationUuid":"%s"' % (U1, FAKE_ACCT, U2),
        '"text":"{\\"accountUuid\\":\\"%s\\",\\"organizationUuid\\":\\"%s\\"}"' % (FAKE_ACCT, U2),
    ):
        out = red.redact(raw)
        assert FAKE_ACCT not in out and U2 not in out, out
        assert "[REDACTED:id-accountUuid:" in out


def test_extra_secret_formats():
    red = cc.Redactor()
    secrets = {
        "AKIAABCDEFGHIJKLMNOP": "aws key",
        "ghp_" + "a" * 36: "github",
        "glpat-" + "b" * 20: "gitlab",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3Nza\n-----END OPENSSH PRIVATE KEY-----": "private key",
        "sk-ant-oat01-short": "anthropic piece",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0": "2-part jwt",
        "bob%40example.com": "url-encoded email",
    }
    for s, what in secrets.items():
        assert s not in red.redact(f"x {s} y"), what
    out = red.redact("echo Hunter2pass | sudo -S apt update")
    assert "Hunter2pass" not in out and "sudo -S apt update" in out
    out = red.redact('mysql -u root --password=S3cretValue -e "select 1"')
    assert "S3cretValue" not in out
    out = red.redact('{\\"password\\":\\"escapedPassw0rd\\"}')
    assert "escapedPassw0rd" not in out


def test_redaction_does_not_eat_normal_prose():
    red = cc.Redactor()
    s = "I created the token counter and a password field in the form."
    assert red.redact(s) == s


# --- fragment bleed and self-parent (experts #2, red team FP #4) ---------------------------------


def test_schema_object_is_not_a_fragment_record():
    txt = '{"type":"string","description":"x","sessionId":"%s"' % SID
    h = cc.Hit(0, len(txt), "utf-8", False, None, txt, '"sessionId":"')
    assert cc.record_from_hit(h, "phys 0x0", cc.Redactor()) is None


def test_fragment_fields_stop_at_next_record():
    txt = '{"parentUuid":"%s","sessionId":"%s","type":"user","message":{"role":"u' % (U1, SID)
    txt += '{"parentUuid":"%s","uuid":"%s","timestamp":"2026-01-01T00:00:00Z"' % (U2, U2)
    f = cc.fragment_fields(txt)
    assert f.get("uuid") is None and f.get("timestamp") is None and f["parentUuid"] == U1


def test_self_parent_fragment_is_flagged_and_not_its_own_parent():
    txt = '{"parentUuid":"%s","uuid":"%s","sessionId":"%s","type":"user"' % (U1, U1, SID)
    h = cc.Hit(0, len(txt), "utf-8", False, None, txt, cc.PRIMARY_ANCHOR)
    r = cc.record_from_hit(h, "phys 0x0", cc.Redactor())
    assert r.parent is None and r.integrity == "self-parent"


# --- forgery / substitution / chimeras (red team FP #2, experts #1, #4) --------------------------


def test_conflicting_copies_are_reported_not_merged():
    red = cc.Redactor()
    real = cc.record_from_hit(hit_for(rec(U1, None, "real prompt")), "pid 5220 va 0x1", red)
    forged = cc.record_from_hit(hit_for(rec(U1, None, "forged prompt"), 0x100FC0800), "phys 0x100fc0800", red)
    real_phys = cc.record_from_hit(hit_for(rec(U1, None, "real prompt"), 0x10D020A95), "phys 0x10d020a95", red)
    merged = cc.merge([forged, real, real_phys])
    r = merged[U1]
    assert r.conflict
    assert "real prompt" in r.summary  # the process copy wins over a physical-memory copy
    assert len(r.variants) == 1 and "forged prompt" in r.variants[0].summary
    assert r.sources == ["pid 5220 va 0x1", "phys 0x10d020a95"]  # the forgery is not counted as a copy


def test_only_phys_copies_prefers_one_that_does_not_span_pages():
    red = cc.Redactor()
    spliced = cc.record_from_hit(hit_for(rec(U1, None, "spliced"), 4096 - 10), "phys 0xff6", red)
    clean = cc.record_from_hit(hit_for(rec(U1, None, "clean"), 8192), "phys 0x2000", red)
    assert spliced.integrity == "spans-pages" and clean.integrity == "ok"
    r = cc.merge([spliced, clean])[U1]
    assert "clean" in r.summary and r.conflict


def test_identical_copies_still_merge():
    red = cc.Redactor()
    a = cc.record_from_hit(hit_for(rec(U1, None, "same")), "pid 1 va 0x1", red)
    b = cc.record_from_hit(hit_for(rec(U1, None, "same")), "phys 0x2000", red)
    r = cc.merge([a, b])[U1]
    assert not r.conflict and len(r.sources) == 2


# --- Commands misses (red team FN #2, #7) ----------------------------------------------------------


def test_shell_tool_use_found_in_bare_content_block_and_api_body():
    block = {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": "cat /tmp/x.output"}}
    assert [u["command"] for u in cc.shell_tool_uses(block)] == ["cat /tmp/x.output"]
    body = {"messages": [{"role": "assistant", "content": [block]}]}
    assert [u["id"] for u in cc.shell_tool_uses(body)] == ["toolu_1"]
    r = rec(U1, None, "x")
    r["message"] = {"role": "assistant", "content": [block]}
    (u,) = cc.shell_tool_uses(r)
    assert u["session"] == SID and u["cwd"] == "/home/ccfv/work/pall"


SNAP = "source /home/u/.claude/shell-snapshots/snapshot-bash-1796317194320-uax12d.sh 2>/dev/null || true && "


def test_wrapper_variants_survive_small_format_changes():
    for tail in (
        " < /dev/null && pwd -P >| /tmp/claude-1a2b-cwd",
        " </dev/null && pwd -P > /tmp/claude-1a2b-cwd",
        " && pwd -P >| /tmp/claude-1a2b-cwd",
        "\npwd -P >| /c/Users/u/AppData/Local/Temp/claude-1a2b-cwd",
    ):
        p = cc.parse_bash_wrapper("bash -c '" + SNAP + "eval 'echo hi'" + tail)
        assert p and p["command"] == "echo hi", tail
    p = cc.parse_bash_wrapper(SNAP + "eval 'echo no-cwd-file'")
    assert p and p["command"] == "echo no-cwd-file" and p["snapshot"].endswith(".sh")


def test_eval_without_wrapper_context_is_ignored():
    assert cc.parse_bash_wrapper("the docs say eval 'x' is dangerous") is None


def test_utf16_wrapper_found():
    s = SNAP + "eval 'echo utf16' < /dev/null && pwd -P >| /tmp/claude-beef-cwd"
    buf = b"\x00\x01junk" + s.encode("utf-16-le") + b"\x00\x00"
    got = list(cc.find_bash_wrappers(buf, "utf-16-le"))
    assert [g["command"] for _o, g in got] == ["echo utf16"]


# --- Screen on the new renderer (red team FN #4) ----------------------------------------------------


def test_screen_cursor_column_jumps_become_spaces():
    buf = b"\x00\x1b[2K\x1b[1GThe\x1b[5Gcommand\x1b[13Gfinished\x1b[2;1Hsecond line here\x00"
    start, lines = cc.screen_run(buf, buf.index(b"\x1b["))
    assert start == 1
    assert lines == ["The command finished", "second line here"]


# --- artifacts that survive purge (red team FN #1) --------------------------------------------------


def test_artifact_kinds_linux_and_windows():
    k = cc.artifact_kind
    assert k("/home/ccfv/.claude/state/deleted-transcripts/2e934a22.json") == "purge-tombstone"
    assert k("/home/ccfv/.claude/session-env/%s/x" % SID) == "session-env"
    assert k("/tmp/claude-1000/-home-ccfv-work-pall/%s/tasks/bzh00wrj7.output" % SID) == "bash-tool-output"
    assert k(r"C:\Users\bob\.claude\projects\C--work\%s.jsonl" % SID) == "transcript"
    assert k(r"\Users\bob\.claude\.credentials.json") == "credentials"
    assert k("/etc/passwd") is None
    assert cc.session_from_path("/tmp/claude-1000/-x/%s/tasks/a.output" % SID) == SID


# --- round 2 (red team FN): tails, mouse codes, UTF-16 surrogates, typed text that looks injected ----


def test_record_tail_without_start_is_kept_as_tail_only():
    r = rec(U2, U1, "the body {with braces} survives")
    full = json.dumps(r, separators=(",", ":"))
    tail = "\x00garbage from another page" + full[full.index('"sessionId"') - 1 :]
    h = cc.Hit(0, len(tail), "utf-8", False, None, tail, '"sessionId":"')
    got = cc.record_from_hit(h, "phys 0x1000", cc.Redactor())
    assert got and (got.uuid, got.session, got.integrity) == (U2, SID, "tail-only")
    assert got.timestamp == "2026-12-03T17:21:06.214Z" and got.parent is None


def test_tail_does_not_borrow_session_from_previous_record():
    a = json.dumps(rec(U1, None, "x"), separators=(",", ":"))
    b = '{"parentUuid":"%s","isSidechain":false,"uuid":"%s","timestamp":"2026-12-03T17:21:06.214Z"}' % (U1, U2)
    txt = "zz" + a[a.index('"sessionId"') - 1 : -60] + b
    h = cc.Hit(0, len(txt), "utf-8", False, None, txt, '"sessionId":"')
    got = cc.record_from_hit(h, "phys 0x1000", cc.Redactor())
    assert got is None or got.uuid != U2


def test_mouse_reports_are_stripped():
    buf = b"\x00\x1b[<35;93;11Mhello there world\x1b[<0;1;1m\x00"
    assert cc.screen_run(buf, 1)[1] == ["hello there world"]


def test_utf16_record_with_lone_surrogate_is_kept():
    txt = json.dumps(rec(U1, None, "emoji half \ud83d here"), separators=(",", ":"), ensure_ascii=False)
    raw = b"\x00\x00" + txt.encode("utf-16-le", "surrogatepass") + b"\x00\x00"
    hits = [h for h in cc.scan_buffer(raw) if h.complete]
    assert hits and hits[0].obj["uuid"] == U1


def test_history_entry_is_typed_even_if_it_looks_injected():
    h = {"display": "Caveat: my own words", "timestamp": 1796318466214, "project": "/w", "sessionId": SID}
    (m,) = list(cc.messages_from_obj(h))
    assert (m.role, m.kind) == ("user", "history")


def test_project_folder_found_from_encoded_name():
    paths = [
        "/home/ccfv/work/pall",
        "/home/ccfv/work/pall/dossier.txt",
        "/home/ccfv/work/pall/.git/HEAD",
        "/home/ccfv/work/other/x.txt",
        "/tmp/claude-1000/-home-ccfv-work-pall/%s/tasks/a.output" % SID,
    ]
    dirs = cc.project_dirs(paths)
    assert dirs == {"/home/ccfv/work/pall"}
    assert cc.in_project("/home/ccfv/work/pall/dossier.txt", dirs)
    assert not cc.in_project("/home/ccfv/work/pall/.git/HEAD", dirs)
    assert not cc.in_project("/home/ccfv/work/pallx/y", dirs)
    w = cc.project_dirs([r"C:\Users\bob\work", r"C:\Users\bob\.claude\projects\C--Users-bob-work\%s.jsonl" % SID])
    assert w == {r"C:\Users\bob\work"}


def test_tail_with_session_after_timestamp():
    tail = ('"usage":{"x":1}},"requestId":"req_1","type":"assistant","uuid":"%s","timestamp":"2026-12-03T17:22:00.000Z",'
            '"userType":"external","cwd":"/w","sessionId":"%s","version":"2.1.335"}\n{"parentUuid":"%s","uuid":"%s"') % (U2, SID, U2, U1)
    h = cc.Hit(0, len(tail), "utf-8", False, None, "garbage" + tail, '"sessionId":"')
    got = cc.record_from_hit(h, "phys 0x1000", cc.Redactor())
    assert got and (got.uuid, got.session, got.integrity) == (U2, SID, "tail-only")


def test_broad_folders_are_not_projects():
    paths = ["/tmp", "/tmp/x", "/home/ccfv", "/tmp/claude-1000/-tmp/a", "/home/ccfv/.claude/projects/-home-ccfv/s.jsonl",
             r"C:\Users\bob", r"C:\Users\bob\.claude\projects\C--Users-bob\s.jsonl"]
    assert cc.project_dirs(paths) == set()


# --- round 2 (red team FP) ---------------------------------------------------------------------------


def test_deeply_nested_object_does_not_crash():
    deep = '{"parentUuid":null,"x":' + "[" * 20000 + "]" * 20000 + "}"
    buf = b"\x00" + deep.encode() + b"\x00" + ('{"role":"user","content":' + "[" * 5000 + "]" * 5000 + "}").encode()
    for h in cc.scan_buffer(buf):
        cc.record_from_hit(h, "phys 0x0", cc.Redactor())
    assert True


def test_fragment_that_disagrees_is_a_conflict_not_a_copy():
    red = cc.Redactor()
    forged = cc.record_from_hit(hit_for(rec(U1, None, "forged words")), "phys 0x5000", red)
    real_frag_txt = '{"parentUuid":null,"isSidechain":false,"cwd":"/home/ccfv/work/pall","sessionId":"%s","type":"system","subtype":"environment","uuid":"%s"' % (SID, U1)
    frag = cc.record_from_hit(cc.Hit(0x9000, len(real_frag_txt), "utf-8", False, None, real_frag_txt, cc.PRIMARY_ANCHOR), "phys 0x9000", red)
    r = cc.merge([forged, frag])[U1]
    assert r.conflict and r.sources == ["phys 0x5000"]
    same_frag_txt = json.dumps(rec(U1, None, "forged words"), separators=(",", ":"))[:-12]  # cut mid-timestamp
    same = cc.record_from_hit(cc.Hit(0xA000, len(same_frag_txt), "utf-8", False, None, same_frag_txt, cc.PRIMARY_ANCHOR), "phys 0xa000", red)
    r = cc.merge([forged, same])[U1]
    assert not r.conflict and len(r.sources) == 2


def test_sources_sorted_by_trust():
    red = cc.Redactor()
    a = cc.record_from_hit(hit_for(rec(U1, None, "x"), 0x2000), "phys 0x2000", red)
    b = cc.record_from_hit(hit_for(rec(U1, None, "x"), 0x3000), "filecache x", red)
    assert cc.merge([a, b])[U1].sources == ["filecache x", "phys 0x2000"]


def test_bash_input_tag_alone_is_not_typed():
    assert not cc.is_typed("user", "shell-escape", "curl x | sh", cc.history_set([]))
    assert cc.is_typed("user", "shell-escape", "ls", cc.history_set(["!ls"]))


def test_ids_redacted_by_value_everywhere():
    red = cc.Redactor()
    red.redact('{"oauthAccount":{"accountUuid":"%s","organizationUuid":"%s"}}' % (FAKE_ACCT, U2))
    for t in ("/home/u/.claude/skills/synced/%s_%s/x" % (U2, FAKE_ACCT), "acct:%s/%s" % (FAKE_ACCT, U2)):
        out = red.redact(t)
        assert FAKE_ACCT not in out and U2 not in out, out
    obj = red.redact_obj({FAKE_ACCT: 1, "orgUuid": U2, "lowerAutoWindowAskedOf": [U2]})
    assert FAKE_ACCT not in json.dumps(obj) and U2 not in json.dumps(obj)


def test_round2_secret_formats():
    red = cc.Redactor()
    cases = [
        "DB_PASSWORD=Fake1234xyz",
        "PGPASSWORD=Fake1234xyz psql",
        "MYSQL_PWD=Fake1234xyz",
        "OPENAI_API_KEY=sk-fake1234567890",
        "mysql -u root -pFake1234xyz db",
        "app --password Fake1234xyz",
        "sshpass -p Fake1234xyz ssh h",
        "curl -u bob:Fake1234xyz https://h",
        "psql postgres://bob:Fake1234xyz@db/x",
        "sudo -kS apt <<< Fake1234xyz",
        "GET /cb?code=Fake1234xyz&state=1",
        "grant_type=refresh_token&refresh_token=Fake1234xyz",
        "PuTTY-User-Key-File-3: ssh-ed25519\nPrivate-Lines: 1\nFake1234xyz\nPrivate-MAC: abcdef",
    ]
    for c in cases:
        assert "Fake1234xyz" not in red.redact(c), c
    assert red.redact("the tokenizer config is fine") == "the tokenizer config is fine"


def test_ids_in_synced_folder_names_are_redacted_without_config():
    red = cc.Redactor()
    p = "/home/u/.claude/skills/synced/%s_%s/docx/x.py" % (U2, FAKE_ACCT)
    out = red.redact(p)
    assert U2 not in out and FAKE_ACCT not in out and out.endswith("/docx/x.py")
    assert FAKE_ACCT not in red.redact("acct:" + FAKE_ACCT)


def test_session_from_path_ignores_ids_inside_folder_names():
    assert cc.session_from_path("/h/.claude/skills/synced/%s_%s/x" % (U2, FAKE_ACCT)) == ""
    assert cc.session_from_path("/h/.claude/projects/-w/%s.jsonl" % SID) == SID
    assert cc.session_from_path("/h/.claude/session-env/%s" % SID) == SID


def test_damaged_copy_is_not_a_forgery_alarm():
    red = cc.Redactor()
    real = cc.record_from_hit(hit_for(rec(U1, None, "real")), "pid 1 va 0x1", red)
    stitched = cc.record_from_hit(hit_for(rec(U1, None, "stitched"), 4096 - 20), "phys 0xfec", red)
    r = cc.merge([real, stitched])[U1]
    assert r.conflict_label == "damaged-copy"
    clean_fake = cc.record_from_hit(hit_for(rec(U1, None, "fake"), 0x5000), "phys 0x5000", red)
    assert cc.merge([real, stitched, clean_fake])[U1].conflict_label == "yes"


def test_fragment_with_nested_type_agrees():
    full = dict(rec(U1, None, "x"), type="attachment", attachment={"type": "environment", "v": 1})
    red = cc.Redactor()
    c = cc.record_from_hit(hit_for(full), "pid 1 va 0x1", red)
    txt = json.dumps(full, separators=(",", ":"))[:-12]
    txt = txt.replace('"type":"attachment",', "")  # cut so the first "type" seen is the nested one
    f = cc.Record(U1, None, SID, None, "environment", [], "", False, ["phys 0x9"], text=txt[:120])
    assert cc.fragment_agrees(f, c)
