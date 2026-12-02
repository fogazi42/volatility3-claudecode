# Draft upstream issues for volatilityfoundation/volatility3 (NOT filed - the user files them)

Common environment for all three:
- volatility3 2.28.2 (pip; source tag v2.28.2, commit 881e9701), Python 3.12.3
- Guest: Ubuntu 26.04.1 LTS, `Linux version 7.0.0-44-generic ... #44-Ubuntu SMP PREEMPT_DYNAMIC Fri Nov 6 02:38:04 UTC 2026 (Ubuntu 7.0.0-44.44-generic 7.0.14)`, x86-64
- ISF: `dwarf2json v0.9.0 linux --elf vmlinux-7.0.0-44-generic (linux-image-unsigned-7.0.0-44-generic-dbgsym 7.0.0-44.44) --system-map System.map-7.0.0-44-generic`
- Image: QEMU 8.2.2 `dump-guest-memory` ELF (paging=false), 4 GiB guest. `banners.Banners` matches the ISF.

---

## Issue 1 - Linux boot time / task creation time: "Unsupported" on kernel 7.0 (`tk_core` -> `timekeeper_data[]`)

**Repro**
```
vol -s <symbols> -f mem.elf linux.pslist          # CREATION TIME column is '-' for every task
python - <<'EOF'   # or any plugin calling task.get_create_time()
...task.get_create_time()
EOF
```
`task.get_create_time()` raises `VolatilityException("Unsupported")` from
`volatility3/framework/symbols/linux/extensions/__init__.py:798` (`_get_boottime_raw`); pslist hides it
behind `contextlib.suppress` and prints `-`.

**Cause.** `_get_boottime_raw` looks for the symbol `tk_core` (kernels 3.17-6.x). In this 7.0 kernel the
timekeeper is in `timekeeper_data`, an array of `struct tk_data` (ISF: `'timekeeper_data': array[9] of tk_data`;
`tk_data` = {lock, seq, shadow_timekeeper, timekeeper}). `tk_core` no longer exists.

**Suggested fix** (verified on the image above, gives the same start time as `linux.bash` timestamps):
```python
elif vmlinux.has_symbol("timekeeper_data"):
    timekeeper = vmlinux.object_from_symbol("timekeeper_data")[0].timekeeper   # TIMEKEEPER_CORE == 0
    boottime_nsec = timekeeper.offs_real - timekeeper.offs_boot
    return Timespec64Concrete.new_from_nsec(boottime_nsec)
```

---

## Issue 2 - `struct page` has no `index` on kernel 7.0 (`__folio_index`)

**Repro**
```
vol -s <symbols> -f mem.elf linux.pagecache.InodePages --inode <addr of any cached regular inode>
```
-> `AttributeError: StructType has no attribute: symbol_table_name1!page.index`
(`plugins/linux/pagecache.py:570` `page_index = page_obj.index`; also
`symbols/linux/extensions/__init__.py:2662` in `inode.get_contents()`).

**Cause.** In this kernel `page.index` lives as `__folio_index` inside an anonymous union
(ISF: page.unnamed_field_0.unnamed_field_0.unnamed_field_1.__folio_index, offset 24).

**Suggested fix.** A `page` extension property:
```python
@property
def index(self):
    for name in ("index", "__folio_index"):
        if self.has_member(name):
            return self.member(name)
    raise AttributeError("page has no index")
```

---

## Issue 3 - Page cache walk aborts on large folios ("Invalid cached page address at 0x8")

**Repro**
```
vol -s <symbols> -f mem.elf linux.pagecache.Files        # lists the file: 77 cached pages, i_size 313827
# any consumer of inode.get_pages()/get_contents() on that inode:
```
`ERROR volatility3.framework.symbols.linux: Invalid cached page address at 0x8, aborting`
(`symbols/linux/__init__.py:970`) after yielding 3 of the 77 pages.

**Cause.** ext4 in 7.0 caches files in large folios. In the page-cache XArray a folio of order *n* occupies
one slot with the folio pointer followed by 2^n-1 *sibling* entries, `xa_mk_internal(offset)` =
`(offset << 2) | 2` (e.g. `0xa`). `IDStorage._iter_node` (`__init__.py:733-751`) untags internal entries at
the leaf level (`0xa & ~2 = 0x8`) and yields them as page pointers; `get_cached_pages` then aborts the whole
walk on the first sibling.

**Suggested fix.** At the leaf level skip sibling entries (`xa_is_sibling`: internal and
`< xa_mk_internal(XA_CHUNK_SIZE - 1)`), and expand a folio entry to its 2^order pages - their `struct page`s
are contiguous, so page *k* of the folio is `head + k * sizeof(struct page)` (physically `head_pfn + k`).
Also a multi-index entry can sit at a non-leaf level (order >= XA_CHUNK_SHIFT); it must not be treated as
a node pointer. A reference implementation is `cached_file_pages()` in
`volatility3-claudecode/plugins/linux/claudecode.py` (walks the XArray tracking indices, counts siblings per
slot, yields (index, paddr) for every page of every folio); with it all 77 cached pages are recovered and the rebuilt
313,827 bytes are byte-identical to the first 313,827 bytes of the ground-truth copy of the file
(sha256 814e1468..., receipt results/A-memory/R1/pcverify-D1-transcript.txt).

**Impact.** On 7.0 kernels `linux.pagecache.InodePages --dump`, `RecoverFs` and anything using
`inode.get_contents()` silently lose most of any file larger than a few pages.
