"""Prompt-history entries whose end was overwritten in freed memory (seen on Windows after exit)."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "plugins"))

import claudecode_core as core  # noqa: E402


def test_overwritten_end_keeps_text_and_time():
    t = '{"display":"what about \\"case\\" 42?","pastedContents":{},"timestamp":1796480675600,"project":\x8b]\xec'
    o = core.salvage_history(t)
    assert o == {"display": 'what about "case" 42?', "timestamp": 1796480675600}
    msgs = list(core.messages_from_obj(o))
    assert [(m.role, m.kind) for m in msgs] == [("user", "history")]


def test_intact_fields_are_read_back():
    t = '{"display":"a","pastedContents":{},"timestamp":1796480675600,"project":"C:\\\\w","sessionId":"x"}'
    o = core.salvage_history(t)
    assert o["project"] == "C:\\w" and o["sessionId"] == "x"


def test_not_history_shaped():
    assert core.salvage_history('{"display":"text cut') is None  # typed text itself is incomplete
    assert core.salvage_history('{"display":"x","foo":1}') is None  # no history key after it
    assert core.salvage_history('x{"display":"x","timestamp":1}') is None  # does not start the object
