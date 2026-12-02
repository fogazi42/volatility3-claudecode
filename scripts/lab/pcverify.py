#!/usr/bin/env python3
"""pcverify.py DUMP PATH_IN_GUEST TRUTH_FILE : rebuild a cached file with the plugin's folio-aware walker
and compare it byte-exactly with the ground-truth copy (prefix compare: the truth may be longer if the
file grew after the dump). Prints sizes, hashes and the result only - no content."""

import hashlib
import sys

sys.path.insert(0, "/home/bassel/ccf-vol/plugin/plugins")
import volatility3.plugins  # noqa: E402
import volatility3.symbols  # noqa: E402
from volatility3 import framework  # noqa: E402
from volatility3.framework import automagic, contexts, plugins  # noqa: E402

dump, gpath, truth = sys.argv[1:4]
volatility3.symbols.__path__ = ["/home/bassel/ccf-vol/symbols"] + volatility3.symbols.__path__
volatility3.plugins.__path__ = ["/home/bassel/ccf-vol/plugin/plugins"] + volatility3.plugins.__path__
framework.import_files(volatility3.plugins, True)
from volatility3.plugins.linux import claudecode, pagecache, pslist  # noqa: E402

ctx = contexts.Context()
ctx.config["automagic.LayerStacker.single_location"] = "file://" + dump
am = automagic.choose_automagic(automagic.available(ctx), pslist.PsList)
p = plugins.construct_plugin(ctx, am, pslist.PsList, "plugins", None, None)
k = p.config["kernel"]
for ino in pagecache.Files.get_inodes(ctx, k):
    if ino.path == gpath:
        got = claudecode.read_cached_file(ctx, k, ino.inode)
        break
else:
    sys.exit("inode not found")
buf, pas = got
t = open(truth, "rb").read()
print("i_size/rebuilt", len(buf), "cached pages", len(pas), "truth size", len(t))
print("rebuilt sha256", hashlib.sha256(buf).hexdigest())
print("truth[:len] sha256", hashlib.sha256(t[: len(buf)]).hexdigest())
print("PREFIX MATCH" if t[: len(buf)] == buf else "MISMATCH")
zero_pages = sum(1 for i in range(0, len(buf), 4096) if (i // 4096) not in pas)
print("pages not cached (zero-filled):", zero_pages)
