# volatility3-claudecode

**Recover Claude Code activity from a RAM image — on Linux and Windows — even after `claude purge`.**

Volatility 3 plugins that find **Claude Code** sessions in a memory image. **One set of plugins for Linux
and Windows**: each plugin detects the operating system of the image and gives the same columns on both.
They tell you what the person typed, what Claude answered, which commands it ran, which files it wrote,
and which traces are left, even after `claude purge --all` has deleted everything on disk.

> Linux: tested on real Claude Code sessions (Claude Code 2.1.334 and 2.1.335). Windows: tested on a real
> session on Windows 11 (Claude Code 2.1.337, `docs/windows-investigation.md`) and on a planted Windows 10 image.
> Volatility 3 2.28.2 (the latest release). `main` is the current version (v2); the original v1 is preserved at tag `v1.0`.

## Quick start (5 minutes)

```bash
# 1. Install Volatility 3
python3 -m venv venv && . venv/bin/activate          # Windows: py -m venv venv && venv\Scripts\activate
pip install volatility3==2.28.2 pytest

# 2. Get the plugins (unzip the release, or clone the repository) and check they load
cd volatility3-claudecode
python -m pytest -q tests                            # should end with "passed"

# 3. Run on a memory image
vol -p plugins -f memory.raw claudecode.Sessions                  # Windows image
vol -p plugins -s symbols -f memory.lime claudecode.Sessions      # Linux image: needs the kernel's symbols
```

If `Sessions` prints nothing, Claude was not running when the image was taken. That is normal after a
purge: go on with `Prompts --physical`, `Commands --physical` and `Files`.

Everything at once, saved to one folder: `python scripts/run_all.py memory.raw` (add `--symbols <dir>` for
a Linux image, `--quick` to skip the slow full-memory scans). Testing on Windows for someone else? Send them
`WINDOWS-QUICKSTART.md`.

## The six plugins

| Run this | It answers | Works after Claude exits? |
|---|---|---|
| `claudecode.Sessions` | Which Claude Code process, version, folder, session ID, is an account logged in | No (needs the process) |
| `claudecode.Prompts --physical` | What the person typed (with the time), what Claude answered, wrote and ran | Yes, for a while |
| `claudecode.Commands --physical` | Every shell command Claude's Bash tool ran | Yes, for a while |
| `claudecode.Files` | Claude's files the OS still knows about, including what purge leaves behind, and files in the project folder (e.g. what Claude wrote) | Yes |
| `claudecode.Transcript --physical` | The raw transcript records, in conversation order | Yes, for a while |
| `claudecode.Screen` | The conversation as it was drawn on Claude's terminal | Best while running |

Useful options: `--pid 1234` (one process), `--physical` (also search all of RAM, including freed memory),
`--owners` (with `--physical`: name the process that holds each hit), `--scan-processes` (also find Claude
by scanning for process structures, for smeared or unlinked process lists). `Prompts --injected` also shows
text Claude Code adds itself. `Transcript --filecache` also reads cached pages of Claude's files;
`--dump-dir out/` writes the records as JSONL plus a manifest with offsets and SHA-256 hashes. `Files --all`
also lists installed plugins and caches; `Files --preview 0` hides the redacted text preview.

One-shot case summary (bash): `scripts/demo_case.sh memory.raw [symbols]`.

## How to read the output (important)

* **`Typed=yes` in Prompts** means the text has the form of something a person typed: a prompt-history
  entry (which also gives the typing time), a `!command`, a slash command, or a message identical to one
  of those. It is the best evidence of typing that memory holds, but it is not proof: a planted
  history line looks exactly the same (tested, see `docs/v2-changes.md`). Rows with `Typed=no` and role
  `user` can be text Claude Code generated itself.
* **Role `system`, kind `injected`** is context Claude Code added (system reminders, title generation,
  suggestion mode). Hidden unless `--injected`.
* **Sources starting with `pid`** were in Claude's own memory. **`phys`** means "somewhere in RAM": no
  owner, could come from any program or user. Add `--owners`: `(unowned)` is normal for freed memory
  after Claude exits; **an owner that is not Claude Code or its shell (for example `gnome-shell`) is a
  red flag** for planted or copied data. In our forgery test every plant that landed in a live page
  showed a foreign owner.
* **`Integrity=spans-pages`** means the record crosses a 4 KiB page boundary in physical memory. The two
  halves may come from different, unrelated pages. Do not rely on it alone.
* **`Conflict=yes`** means memory holds two different, undamaged versions of the same record (same
  uuid). The plugin shows the best-sourced one first (process > file cache > physical) and each other
  version in a `variant of` row. Someone may have planted one of them: report both.
  **`Conflict=damaged-copy`** means only a damaged copy differs (it spans pages, or its start is lost):
  normal in physical memory, not a sign of forgery. On the real test images: 0 `yes`, 2 `damaged-copy`.
* **`pid` or an owner proves where the bytes are, not who wrote them.** A program running as the same
  user could write fake conversation data into Claude's own memory (tested by the red team: it shows as
  `pid <claude>` and, for a history line, `Typed=yes`). Memory alone cannot rule that out.
* **Screen `--physical` lines** say `phys strong` (the buffer has marks only Claude Code draws, such as
  the tool-result elbow or "esc to interrupt") or `phys weak` (only colour codes or common glyphs, which
  other programs like vim, bat or a zsh prompt also produce). Treat `weak` lines as leads.
* **`Integrity=tail-only`** is a record whose start was overwritten; only its end (session, uuid, time)
  survives.
* **Times** are the guest's clock, in UTC. Check the clock offset of the machine before you quote them.
* **Write tool calls** show the file content Claude wrote (first 4000 characters plus its SHA-256 prefix).

## Linux

You need an ISF symbol file for the exact kernel of the image (`-s symbols`).

```bash
# on the machine, or from its debug package (Ubuntu: linux-image-$(uname -r)-dbgsym)
dwarf2json linux --elf /usr/lib/debug/boot/vmlinux-<kernel> --system-map /boot/System.map-<kernel> \
  | xz > symbols/linux/<kernel>.json.xz
vol -s symbols -p plugins -f mem.lime claudecode.Prompts --physical
```

Take the image with a hypervisor dump if you can (`virsh dump --memory-only`, QEMU `dump-guest-memory`).
On a physical machine use AVML or LiME and write to an external disk. Imaging from inside the machine
changes memory: in our tests it destroyed about 40% of the records (see Validation).

## Windows

Volatility downloads the Windows symbols from Microsoft by itself (needs internet the first time).

1. Capture memory with WinPmem, DumpIt or Magnet RAM Capture (run as Administrator, save to a USB disk).
2. Run:

```bash
vol -p plugins -f memory.raw windows.pslist | grep -i claude    # is Claude there?
vol -p plugins -f memory.raw claudecode.Sessions
vol -p plugins -f memory.raw claudecode.Prompts --physical
vol -p plugins -f memory.raw claudecode.Commands --physical
vol -p plugins -f memory.raw claudecode.Files
```

What it looks for: `claude.exe` (native install, `%USERPROFILE%\.local\bin`) or `node.exe` running
Claude Code's `cli.js` (npm install), files under `%USERPROFILE%\.claude\`, and the Bash tool's Git Bash
shells. On Windows `Files` also reads the NTFS MFT records cached in RAM: a purged transcript still shows
with its name, size, times and the state DELETED, and small files (under about 700 bytes) keep their content
there. Windows wipes a process's memory within a minute after it exits, so after exit `Files` is the main
source. Details: `docs/windows.md`; real-session test: `docs/windows-investigation.md`.

**If you test it on a real Windows image, please report back:** the Claude Code version, how you took the
image, and the output of `Sessions`, `Prompts --physical | head` and `Files` (all redacted already).

## Without Volatility (swap files, raw dumps, disk images)

```bash
python3 volatility3-claudecode/scripts/ccf_carve.py swap.img                 # transcript records
python3 volatility3-claudecode/scripts/ccf_carve.py swap.img --prompts       # prompts and answers
```

Same parser and redaction as the plugins. A raw file has no process owner: read every row like `phys`.

## Redaction

All output is redacted and there is no option to turn it off. Replaced by
`[REDACTED:<kind>:<sha256[:12]>]`: OAuth and API tokens, JWTs, cloud and Git hosting keys, private keys,
cookies, `Authorization` headers, `password=`-style values, `sudo -S` passwords, e-mail addresses and
account/organization IDs. The hash prefix lets you match the same secret across rows without seeing it.

Redaction is best effort (pattern based). The memory image itself still holds everything, including the
user's live login token: treat it as credential-bearing evidence.

## Validation (Linux, real sessions)

Lab: Ubuntu 26.04 VM, Claude Code 2.1.335. One session with three prompts (a question with a unique
marker, "create a file", "run this command"), then `claude purge --all`. Images taken by the hypervisor:
D1 while Claude runs the command, D2 after the purge with Claude still open, D3 one minute after Claude
exits, D4 after 15 more minutes of normal use (browser, apt).

| What the plugins recovered (v2) | D1 live | D2 purged, Claude open | D3 Claude exited | D4 +15 min use |
|---|---|---|---|---|
| The 3 typed prompts, with typing time and session ID (`Prompts`) | 3/3 | 3/3 | 3/3 | 0/3 |
| Claude's answers, and the file content it wrote (`Prompts`) | yes | yes | yes | no |
| Bash commands run so far (`Commands`) | 1/1 | 2/2 | 2/2 | 0/2 |
| Complete transcript records (`Transcript --physical`) | 70 | 41 | 44 | 0 |
| Screen lines containing a marker (`Screen --physical`) | 56 | 33 | 21 | 0 |
| Claude process, version, folder (`Sessions`) | yes | yes | no | no |
| Session ID, purge time, Bash output file with marker (`Files`) | yes | yes | yes | **yes** |
| Control string (never typed): false hits | 0 | 0 | 0 | 0 |

Compared with v1 on the same images: v1 found 1 of 2 Bash commands after the purge, no file content,
no screen text after exit, and nothing at all at D4. Run time per plugin on these 4.3 GB images:
15 s to 3 min.

What this means: memory is a strong lead after a purge, for minutes to tens of minutes, as long as the
machine is not used much. It is not a full record: answer "was X said?" with the copies you find and the
gaps you see, not with the plugin's word alone.

Unit tests: `python -m pytest -q tests` (core parser, redaction, every problem the review panels found,
Windows helpers). Plugin regression on images: `tests/run_validation.py`.

## Limits

* Claude Code changes its formats often. Tested: 2.1.334 and 2.1.335. A new version can hide records
  until the anchors are updated; the unit tests show what the parser expects.
* `phys` hits have no owner and no proof of who typed them. Planted or forged records are not detected,
  only flagged when they conflict with another copy.
* Records that cross a page boundary in physical memory can be stitched from unrelated pages.
* Memory paged out to swap, zram or `pagefile.sys` is not searched by the plugins (use `ccf_carve.py` on
  the swap or page file).
* After about 15 minutes of normal use the conversation was gone from RAM in our tests. `Files` still
  shows that a session existed.
* Windows: tested on one real session (Windows 11, 4 GiB) and planted data. The memory compression store is
  not decompressed. macOS images are recognised and reported as not supported.

## Files in this repository

| Path | What |
|---|---|
| `plugins/claudecode.py` | The six plugins (`claudecode.*`): detect the OS and run the matching implementation |
| `plugins/linux/claudecode.py`, `plugins/windows/claudecode.py` | The Linux and Windows implementations (same columns) |
| `plugins/claudecode_core.py` | Parser, redaction, merging. No Volatility import, shared by everything |
| `scripts/run_all.py` | Run all plugins on one image, results in one folder (any OS) |
| `scripts/ccf_carve.py`, `scripts/demo_case.sh` | Carver for raw files, one-shot case summary (bash) |
| `WINDOWS-QUICKSTART.md` | One page for someone testing on a Windows image |
| `tests/` | Unit and regression tests, Windows synthetic test (`tests/windows/`) |
| `docs/` | Contest write-up (`writeup.md`), proof on one image (`proof.md`), Windows notes, what changed in v2 |

## Licence

Volatility Software License 1.0 (see LICENSE).
