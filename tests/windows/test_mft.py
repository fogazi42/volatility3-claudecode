"""NTFS MFT record parsing for claudecode.Files on Windows (synthetic records, no image needed)."""

import os
import struct

import pytest

pytest.importorskip("volatility3")

from volatility3.framework import constants  # noqa: E402

PLUGINS = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "plugins"))
if PLUGINS not in constants.PLUGINS_PATH:
    constants.PLUGINS_PATH.insert(0, PLUGINS)

from volatility3.plugins.windows import claudecode as w  # noqa: E402

T0 = 134409542750000000  # 2026-12-05T14:24:35Z as FILETIME


def attr(atype, body, name_len=0):
    hdr = struct.pack("<IIBBHHH", atype, 0, 0, name_len, 0, 0, 0) + struct.pack("<IHBB", len(body), 24, 0, 0)
    a = hdr + body
    a += b"\x00" * (-len(a) % 8)
    return a[:4] + struct.pack("<I", len(a)) + a[8:]


def file_name(name, parent, pseq=1, size=0):
    n = name.encode("utf-16-le")
    return struct.pack("<QQQQQQQIIBB", parent | (pseq << 48), T0, T0, T0, T0, 0, size, 0x20, 0, len(name), 1) + n


def record(number, name, parent, flags=1, data=None, seq=1):
    attrs = attr(0x10, struct.pack("<QQQQ", T0, T0 + 10**7, T0, T0) + b"\x00" * 16)
    attrs += attr(0x30, file_name(name, parent, size=len(data or b"")))
    if data is not None:
        attrs += attr(0x80, data)
    attrs += b"\xff\xff\xff\xff\x00\x00\x00\x00"
    used = 0x38 + len(attrs)
    hdr = b"FILE" + struct.pack("<HHQHHHHIIQHHI", 0x30, 3, 0, seq, 1, 0x38, flags, used, 1024, 0, 0, 0, number)
    rec = bytearray(hdr + b"\x00" * (0x38 - len(hdr)) + attrs + b"\x00" * (1024 - used))
    rec[0x30:0x32] = b"\x07\x00"  # update sequence number; real sector-end bytes go to the array
    for i in (1, 2):
        rec[0x30 + 2 * i : 0x32 + 2 * i] = rec[i * 512 - 2 : i * 512]
        rec[i * 512 - 2 : i * 512] = b"\x07\x00"
    return bytes(rec)


def test_parse_deleted_record_with_resident_data():
    r = w.parse_mft_record(record(179450, "s.jsonl", 40, flags=0, data=b'{"x":1}'))
    assert r is not None and not r.in_use and not r.is_dir
    assert (r.number, r.name, r.names[0][1]) == (179450, "s.jsonl", 40)
    assert r.data == b'{"x":1}' and r.size == 7
    assert w.wintime(r.created).startswith("2026-12-05T14:24:35")
    assert w.wintime(r.modified).startswith("2026-12-05T14:24:36")


def test_record_already_fixed_up_in_ram():
    # NTFS restores the sector-end bytes on read: a cached record no longer ends sectors with the USN
    rec = bytearray(record(10, "a.txt", 5))
    rec[510:512], rec[1022:1024] = rec[0x32:0x34], rec[0x34:0x36]
    r = w.parse_mft_record(bytes(rec))
    assert r is not None and r.name == "a.txt"
    assert w.parse_mft_record(b"FILE" + b"\x00" * 1020) is None


def test_paths_follow_parent_records():
    recs = [
        w.parse_mft_record(record(30, "Users", 5, flags=3)),
        w.parse_mft_record(record(31, ".claude", 30, flags=3)),
        w.parse_mft_record(record(32, "history.jsonl", 31)),
        w.parse_mft_record(record(33, "lost.txt", 99)),
    ]
    paths = {p for p, _r in w.mft_paths(recs)}
    assert "\\Users\\.claude\\history.jsonl" in paths
    assert "\\?\\lost.txt" in paths


@pytest.mark.parametrize(
    "path",
    [
        r"\Users\t\.claude\.credentials.json",
        r"\Users\t\.claude\.credentials.json.tmp.029759ae",
        r"\Users\t\.claude\sessions\3576.b3e6a03b.key",
        r"\Users\t\.claude\sessions\3576.b3e6a03b.key.tmp.a055c18e",
        "/home/u/.claude/sessions/4388.00ca3eab.key",
    ],
)
def test_secret_files_are_never_read(path):
    from volatility3.plugins import claudecode_core as core

    assert core.artifact_kind(path) in core.SECRET_FILE_KINDS
