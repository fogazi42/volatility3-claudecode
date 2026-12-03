# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Unit tests for the pure (image-free) helpers of plugins/windows/claudecode.py.

The module is imported through volatility3's plugin path, so volatility3 must be installed; no memory
image is needed."""

import os

import pytest

constants = pytest.importorskip("volatility3.framework.constants")

PLUGINS = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "plugins"))
if PLUGINS not in constants.PLUGINS_PATH:
    constants.PLUGINS_PATH.insert(0, PLUGINS)

from volatility3.plugins import claudecode_core as core  # noqa: E402
from volatility3.plugins.windows import claudecode as w  # noqa: E402

SID = "0b9f6a52-1111-4222-8333-944455556666"


def test_split_cmdline_msvc_rules():
    assert w.split_cmdline('"C:\\Program Files\\Git\\bin\\bash.exe" -c "echo hi"') == [
        "C:\\Program Files\\Git\\bin\\bash.exe",
        "-c",
        "echo hi",
    ]
    # 2n backslashes + quote -> n backslashes, quote toggles; 2n+1 -> literal quote
    assert w.split_cmdline('a.exe "x\\\\" y') == ["a.exe", "x\\", "y"]
    assert w.split_cmdline('a.exe x\\"y') == ["a.exe", 'x"y']
    assert w.split_cmdline('a.exe "a ""b"" c"') == ["a.exe", 'a "b" c']
    assert w.split_cmdline("a.exe C:\\dir\\ file") == ["a.exe", "C:\\dir\\", "file"]
    assert w.split_cmdline("a.exe   ") == ["a.exe"]
    assert w.split_cmdline("") == [""]


def test_is_claude_process():
    assert w.is_claude_process("claude.exe", None, None)
    assert w.is_claude_process("2.1.335", "C:\\Users\\u\\.local\\share\\claude\\versions\\2.1.335", None)
    assert w.is_claude_process(
        "node.exe",
        "C:\\Program Files\\nodejs\\node.exe",
        '"C:\\Program Files\\nodejs\\node.exe" '
        "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js",
    )
    assert w.is_claude_process("x.exe", None, '"C:\\Users\\u\\.local\\bin\\claude.exe" --resume')
    assert w.is_claude_process("x.exe", None, "claude -p hi")
    assert not w.is_claude_process(
        "bash.exe", "C:\\Program Files\\Git\\usr\\bin\\bash.exe", 'bash -c "claude --version"'
    )
    assert not w.is_claude_process("notepad.exe", "C:\\Windows\\notepad.exe", "notepad C:\\claude.txt")


def test_claude_version():
    assert w.claude_version("C:\\Users\\u\\.local\\share\\claude\\versions\\2.1.335") == "2.1.335"
    assert w.claude_version(None, "npx @anthropic-ai/claude-code@2.0.1") == "2.0.1"
    assert w.claude_version("C:\\Users\\u\\.local\\bin\\claude.exe") is None


def test_parse_env_block():
    block = "=C:=C:\\work\x00CLAUDECODE=1\x00PATH=C:\\a;C:\\b\x00broken\x00\x00JUNK=after-end\x00".encode(
        "utf-16-le"
    )
    env = w.parse_env_block(block)
    assert env == {"=C:": "C:\\work", "CLAUDECODE": "1", "PATH": "C:\\a;C:\\b"}
    assert w.parse_env_block(b"A\x00=\x00b\x00\x00\x00x") == {"A": "b"}  # odd length is tolerated


def test_bash_wrapper_in_cmdline_unescapes_windows_quotes():
    cl = (
        '"C:\\Program Files\\Git\\bin\\bash.exe" -c "source /c/Users/u/.claude/shell-snapshots/'
        "snapshot-bash-1764790000000-abc123.sh 2>/dev/null || true && eval 'echo \\\"hi there\\\"' "
        '< /dev/null && pwd -P >| /c/Users/u/AppData/Local/Temp/claude-1a2b-cwd"'
    )
    got = w.bash_wrapper_in_cmdline(cl)
    assert got["command"] == 'echo "hi there"'
    assert got["cwd_file"] == "/c/Users/u/AppData/Local/Temp/claude-1a2b-cwd"
    assert w.bash_wrapper_in_cmdline("notepad.exe x.txt") is None


def test_find_bash_wrappers_utf16():
    s = "junk eval 'dir C:\\\\x' < /dev/null && pwd -P >| C:\\Users\\u\\AppData\\Local\\Temp\\claude-9f3e-cwd"
    hits = list(core.find_bash_wrappers(s.encode("utf-16-le"), "utf-16-le"))
    assert hits and hits[0][1]["command"] == "dir C:\\\\x"


def test_chain_to_roots_and_pid_reuse():
    parents = {
        100: (4, 10.0),  # claude
        200: (100, 20.0),  # bash
        300: (200, 30.0),  # child of bash
        400: (100, 5.0),  # created BEFORE pid 100: its parent was an older process with pid 100
        500: (999, 50.0),  # parent gone
    }
    assert w.chain_to_roots(300, parents, {100}) == [100, 200, 300]
    assert w.chain_to_roots(200, parents, {100}) == [100, 200]
    assert w.chain_to_roots(400, parents, {100}) is None
    assert w.chain_to_roots(500, parents, {100}) is None
    loop = {1: (2, None), 2: (1, None)}
    assert w.chain_to_roots(1, loop, {7}) is None


def test_owner_label_and_phys_source():
    names = {4: "System", 1234: "claude.exe", 99: "svchost.exe"}
    assert w.owner_label([], names) == "unowned"
    assert w.owner_label([1234], names) == "pid 1234 claude.exe"
    assert w.owner_label([99, 1234, 99], names, prefer=[1234]) == "pid 1234 claude.exe +1 more"
    src = w.phys_source(0x1234, "unowned")
    assert src == "phys 0x1234 (unowned)"
    assert core.source_rank(src) == 2
    # record_from_hit must still see a physical source (spans-pages check)
    h = core.Hit(
        0xFF0, 0x40, "utf-8", False, None, '{"parentUuid":null,"uuid":"' + SID + '"', core.PRIMARY_ANCHOR
    )
    r = core.record_from_hit(h, w.phys_source(0xFF0, "pid 1 x"), core.Redactor())
    assert r is not None and r.integrity == "spans-pages"


def test_typed_flag_and_sort():
    hist = {"fix the build"}
    assert w.typed_flag("user", "history", "x", hist) == "yes"
    assert w.typed_flag("user", "slash-command", "/clear", hist) == "no"  # a tag alone is not proof
    assert w.typed_flag("user", "slash-command", "/clear", hist | {"/clear"}) == "yes"
    assert w.typed_flag("user", "shell-escape", "ls -la", hist | {"!ls -la"}) == "yes"
    assert w.typed_flag("user", "text", "fix the build", hist) == "yes"
    assert w.typed_flag("user", "text", "something else", hist) == "no"
    assert w.typed_flag("assistant", "text", "fix the build", hist) == "no"
    keys = [
        w.prompt_sort_key("", 3, 10),
        w.prompt_sort_key("2026-12-01T10:00:05.000Z", -1, 50),
        w.prompt_sort_key("", -1, 5),
        w.prompt_sort_key("", 1, 99),
        w.prompt_sort_key("2026-12-01T10:00:01.000Z", 7, 60),
    ]
    order = sorted(range(len(keys)), key=lambda i: keys[i])
    assert order == [4, 1, 3, 0, 2]


def test_safe_file_name():
    n = w.safe_file_name("\\Users\\x\\.claude\\projects\\C--Users-x-work\\" + SID + ".jsonl")
    assert "/" not in n and "\\" not in n and n.startswith("Users_x_.claude_projects")


def test_windows_artifact_paths():
    assert (
        core.artifact_kind("\\Users\\x\\.claude\\projects\\C--Users-x-work\\" + SID + ".jsonl")
        == "transcript"
    )
    assert core.artifact_kind("\\Users\\x\\.claude\\history.jsonl") == "prompt-history"
    assert core.artifact_kind("\\Users\\x\\.claude\\.credentials.json") in core.SECRET_FILE_KINDS
    assert core.artifact_kind("\\Users\\x\\.claude.json") == "config"
    assert core.artifact_kind("\\Users\\x\\AppData\\Local\\Temp\\claude-1a2b-cwd") == "bash-tool-cwd"
