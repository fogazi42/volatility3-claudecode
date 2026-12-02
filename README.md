# volatility3-claudecode

Volatility 3 plugins that recover **Claude Code** sessions from Linux memory: which process ran the
agent, which shell commands its Bash tool spawned, and the session transcript records - including
after `claude purge` has deleted the transcript files from disk.

> Status: contest submission draft. Tested on Ubuntu 26.04.1 (kernel 7.0.0-44-generic),
> Claude Code 2.1.334, Volatility 3 2.28.2. Validation numbers below come from a controlled lab
> (see "Validation"); every number traces to a receipt in the study repository.

## The problem

Claude Code is an agentic coding CLI. It runs shell commands and edits files on the user's behalf and
logs every turn to `~/.claude/projects/<project>/<session>.jsonl`. `claude purge` deletes those
transcripts, the per-session file history and the project's prompt history. An investigator who
images the disk afterwards may find nothing; memory is often the only place left where the session
can be reconstructed. Stock Volatility can list the process and its environment, but it does not
know what a Claude Code transcript record is, how the Bash tool hands commands to the shell, or how
to tie spawned shells back to a session.

## Plugins

| Plugin | What it reports |
|---|---|
| `linux.claudecode.Sessions` | One row per Claude Code process: PID, PPID, start time, binary and version, cwd, session IDs (from open files and from transcript records in its memory), number of records in memory, whether an account is present (`yes` + sha256[:12] of the accountUuid) and an inventory of secrets as counts and sha256[:12] prefixes |
| `linux.claudecode.Commands` | Every shell the agent spawned, with its process chain back to Claude, the decoded command (`eval '<cmd>'` of the Bash-tool wrapper), the session ID from the child's environment, and the `/tmp/claude-*-cwd` file. With `--history` (default) also commands recovered from Claude's own memory: Bash `tool_use` records and spawn strings of shells that already exited; `--physical` adds the same from freed physical pages |
| `linux.claudecode.Prompts` | What the user asked and what the agent answered or called: role-tagged API message objects (`{"role":"user",...}`), prompt-history entries (`{"display":...}`, with the time each prompt was typed) and `lastPrompt` values, from Claude's heap and, with `--physical`, freed pages (e.g. the old `history.jsonl` that purge rewrote). One row per unique text with role, kind, copy count and sources; injected system context is skipped; redacted |
| `linux.claudecode.Screen` | The conversation as rendered by Claude Code's terminal UI, recovered from ANSI-escaped render buffers in its heap (de-duplicated lines, copy counts, first address). Screen-derived: no uuids, no ordering - but it survives `claude purge` while the process lives |
| `linux.claudecode.Transcript` | Transcript records ordered by the `parentUuid` chain, with timestamp, type, uuid, parent, tools, an 80-character redacted summary, complete/fragment and where each copy was found. Scope: Claude's process memory (default), `--physical` (all of RAM, including freed pages) and `--pagecache` (cached pages of `~/.claude` files). `--dump-dir DIR` writes `transcript.redacted.jsonl` and `manifest.json` (offsets, encodings, SHA-256 of every recovered record) |

All output is **redacted by default and there is no option to print secrets**: OAuth access and
refresh tokens, API keys, bearer headers, cookies, JWTs and e-mail addresses are replaced by
`[REDACTED:<kind>:<sha256[:12]>]`.

## Install

```bash
python3 -m venv venv && . venv/bin/activate
pip install volatility3==2.28.2
git clone <this repository> volatility3-claudecode
```

You need an ISF symbol file for the exact kernel of the memory image (see the Volatility 3 docs:
`dwarf2json linux --elf vmlinux --system-map System.map | xz > <symbols>/linux/<kernel>.json.xz`).

## Usage

```bash
vol -s <symbols> -p volatility3-claudecode/plugins -f memory.elf linux.claudecode.Sessions
vol -s <symbols> -p volatility3-claudecode/plugins -f memory.elf linux.claudecode.Commands
vol -s <symbols> -p volatility3-claudecode/plugins -f memory.elf linux.claudecode.Prompts --physical
vol -s <symbols> -p volatility3-claudecode/plugins -f memory.elf linux.claudecode.Transcript \
    --physical --pagecache --dump-dir out/
```

Example (lab image R1-D1, Ubuntu 26.04 guest; columns and rows shortened, full files in `examples/`):

```text
$ vol -s symbols -p plugins -f R1-D1.elf linux.claudecode.Sessions
PID	PPID	COMM	Start	Binary	Version	CWD	SessionIDs	RecordsInMem
3791	3777	claude	2026-12-02T09:41:48+00:00	/home/ccfv/.local/share/claude/versions/2.1.334	2.1.334	/home/ccfv/work/R1	4199de4d-4241-4a60-a215-7a6dfd6bdcf0	18

$ vol ... linux.claudecode.Commands
Source	PID	PPID	Command(redacted)	SessionID
live:bash-tool	3936	3791	echo CCFV-R1-1c268558674faf92; sleep 90	4199de4d-4241-4a60-a215-7a6dfd6bdcf0
live:child	3937	3936	sleep 90	4199de4d-4241-4a60-a215-7a6dfd6bdcf0
memory:tool_use	N/A	3791	echo CCFV-R1-1c268558674faf92; sleep 90	4199de4d-4241-4a60-a215-7a6dfd6bdcf0

$ vol ... linux.claudecode.Transcript --physical --pagecache --dump-dir out/
Timestamp	Type	Tools	Summary(redacted)	State
2026-12-02T09:42:28.026Z	user		Create a file notes.txt in this directory that contains the line CCFV-R1-1c2685…	complete
* 2026-12-02T09:42:28.022Z	attachment		{"parentUuid": "d8befa04-be93-479d-a79f-7f7c3b457c7f", "isSidechain": false, "a…	complete
** 2026-12-02T09:42:28.022Z	attachment		{"parentUuid": "c0b10b9d-c138-4494-a245-1450fe7961a2", "isSidechain": false, "a…	complete
*** 2026-12-02T09:42:28.022Z	attachment		{"parentUuid": "8b31ed82-13e3-4035-8742-0ffbf17ba9ad", "isSidechain": false, "a…	complete
**** 2026-12-02T09:42:28.022Z	attachment		{"parentUuid": "ba4e389e-857a-4d3a-ac55-b68421f3142a", "isSidechain": false, "a…	complete
***** 2026-12-02T09:42:28.023Z	attachment		{"parentUuid": "1f563071-677e-42bb-85e1-96a0b5767782", "isSidechain": false, "a…	complete
****** 2026-12-02T09:42:28.023Z	attachment		{"parentUuid": "38ca7d42-e4e4-4289-ba7c-37f9b0f4da07", "isSidechain": false, "a…	complete
******* 2026-12-02T09:42:28.023Z	attachment		{"parentUuid": "ed6fe2af-6580-4f8f-a19e-0465d66c9f7a", "isSidechain": false, "a…	complete
```

One command for the whole case (who / asked / ran / did / when): `scripts/demo_case.sh memory.elf <symbols>`;
see `docs/proof.md` for a worked example on an image taken after `claude purge`.

All plugins accept `--pid` and `--scan-tasks` (find Claude by scanning for `task_struct`s when the task
list is smeared, e.g. in a slow in-guest LiME image).

The same scanner is available without Volatility for swap files and raw images:

```bash
python3 volatility3-claudecode/scripts/ccf_carve.py swap.img --dump-dir out-swap/
```

## How it works

* **Process identification.** `mm->exe_file` under `~/.local/share/claude/versions/<version>`,
  `comm == "claude"` or argv[0]. Start time comes from `task->start_boottime` plus the kernel's boot
  time (with a fallback for kernel 7.0, where `tk_core` became `timekeeper_data[]`).
* **Commands.** On Linux the Bash tool runs
  `/bin/bash -c "source <shell-snapshot> ... && eval '<cmd>' < /dev/null && pwd -P >| /tmp/claude-XXXX-cwd"`;
  the child environment carries `CLAUDECODE=1`, `CLAUDE_PID`, `CLAUDE_CODE_SESSION_ID` and
  `CLAUDE_CODE_EXECPATH`. The plugin walks Claude's descendants, decodes the wrapper and, for exited
  shells, finds the same wrapper strings in Claude's heap.
* **Transcript.** A `MultiStringScanner` searches for anchors (`{"parentUuid":`, `"sessionId":"`,
  `"type":"tool_use"`, `"tool_use_id":"`, `"messageId":"`) in UTF-8 and UTF-16LE. Around each hit a
  string-aware brace matcher extracts the balanced JSON object; objects that parse and look like a
  JSONL line (uuid+sessionId, or type+sessionId/messageId) are *complete* records, otherwise a
  *fragment* with the fields that could be recovered. Records are de-duplicated by uuid and ordered by
  the `parentUuid` chain.
* **Page cache on kernel 7.0.** ext4 caches files in large folios; Volatility 3 2.28.2's page-cache
  walker stops at the first sibling entry. The plugin has its own folio-aware XArray walk and
  rebuilds each cached `~/.claude` file so that records spanning page boundaries are recovered whole.
* The scanner, extractor, redactor and timeline builder live in `plugins/claudecode_core.py`, which
  has no Volatility import and is shared with `ccf_carve.py` and the unit tests.

## Validation

Controlled lab: Ubuntu 26.04.1 guest (4 GiB), Claude Code 2.1.334, three prompts (create a file, run
`echo <marker>; sleep 90`, read the file), then `claude purge` from a second terminal while the session is
open. Memory dumps: D1 during the Bash command, D2 after the purge, D3 60 s after `/exit`, D4 30 min later.
Ground truth: the transcript copied from a disk snapshot taken before the purge. Byte-exact scoring
(sha256 of each JSONL line), denominator = lines that existed at dump time.

| Run | D1 (live) | D2 (purged, open) | D3 (exited) | D4 (+30 min) |
|---|---|---|---|---|
| R1 (development) | 52/56 | 7/68 | 17/68 | 17/68 |
| **R2b (held-out, plugin frozen)** | **52/57** | **28/68** | **26/68** | **22/68** |

- Held-out plugin checks (process count, session id, records, recovered Bash command, no secret in output):
  12/12 pass. Control string never planted: 0 hits in every dump. Clean baseline image: 0 records.
- After the purge, conversation records disappear quickly; what survives is metadata lines
  (`api-request-blob`, `last-prompt`, `ai-title`, `session-owner`) and - while the process lives - the
  rendered conversation (`Screen`).
- Decay: light activity after exit (apt update, browser) left 0/67 records after 30 min; pure idle kept 17-22.
  Swap never held the evidence (Ubuntu's systemd-oomd intervenes before swapping).
- In-guest acquisition (same run, R4): host dump 57/63, AVML 41/68, LiME after AVML 6/68. Writing the image
  inside the guest changed 44% of RAM pages and destroyed most of the evidence.
- Full tables, receipts and limits: `docs/writeup.md`.

## Tested versions

Volatility 3 2.28.2; Claude Code 2.1.334 (native installer); Ubuntu 26.04.1 LTS, kernel
7.0.0-44-generic, x86-64; QEMU 8.2.2 `dump-guest-memory` ELF images and AVML/LiME images.

## Limitations

* Claude Code's record format and Bash-tool wrapper change between versions; anchors and the wrapper
  regex may need updating.
* Memory paged out to swap or zram is not visible to the process/physical scans (use `ccf_carve.py`
  on the swap file).
* An ISF for the exact kernel is required.
* Linux only; no macOS or Windows support yet.
* Transcript JSON in Claude's heap is short-lived; after a purge most of the evidence lives in freed
  physical pages, which the kernel zeroes when it reuses them (`init_on_alloc`).

## Privacy

Memory images of a logged-in Claude Code session contain OAuth tokens. The plugins never print them,
but the images themselves must be handled as credential-bearing evidence.

## Licence

Volatility Software License 1.0 (see LICENSE).
