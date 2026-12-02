# Proof: what one memory image shows after `claude purge`

This is the simplest end-to-end demonstration of the plugins: one short Claude Code session, a purge,
one memory image taken after the purge, and the five case questions answered from that image alone.
Everything below is real output (redacted by the plugins; nothing edited except line shortening).

## 1. What really happened (the DEMO run, all times UTC, 2026-12-02)

| Time | Action (typed by a scripted host-side virtual keyboard, not a human) |
|---|---|
| 15:23:48 | user `ccfv` runs `mkdir -p ~/work/demo && cd ~/work/demo && claude` |
| 15:24:27 | prompt 1: *Create a file notes.txt in this directory that contains the line CCFV-DEMO-535c4b2e959d8f2a followed by one sentence about memory forensics.* |
| 15:24:31 | Claude writes `notes.txt` (Write tool) |
| 15:25:02 | prompt 2: *Use the Bash tool to run exactly this command: echo CCFV-DEMO-535c4b2e959d8f2a; sleep 90* |
| 15:27:01 | second terminal: `claude purge ~/work/demo`, confirmed with `y` - "Purged 4 items" |
| 15:27:50 | **memory image DEMO-D2** taken from the hypervisor (QEMU `dump-guest-memory`, ELF), Claude still open |

`CCFV-DEMO-535c4b2e959d8f2a` is a random marker planted for this run only.

**The disk after the purge** (copied read-only from the VM's disk after shutdown):
`~/.claude/projects/` is empty, the prompt history no longer holds the two prompts, and two tombstone
files sit in `~/.claude/state/deleted-transcripts/`. Only the user's own `notes.txt` remains -
purge deletes Claude's records, not the files the agent created.

## 2. What stock Volatility 3 shows

```text
$ vol -f DEMO-D2.elf linux.pslist          ->  3854  3839  claude  (uid 1000)
$ vol -f DEMO-D2.elf linux.bash            ->  4040  bash  15:27:01  claude purge ~/work/demo
```

That a Claude process ran and that someone purged `~/work/demo` - but nothing about what the agent was
asked, what it wrote or what it ran.

## 3. One command with the plugins

```text
$ scripts/demo_case.sh DEMO-D2.elf symbols
```

Full output: [`examples/DEMO-D2.case.txt`](../examples/DEMO-D2.case.txt). The parts that answer each question:

**Who** - `linux.claudecode.Sessions`
```text
PID   PPID  COMM    Start                      Version  CWD                  SessionIDs                            Account
3854  3839  claude  2026-12-02T15:23:48+00:00  2.1.334  /home/ccfv/work/demo 2a7c6e51-b1cf-4ca4-beb9-5ad0e939e5e6  yes 2885ca0dd469
```
(`Account` = an account is logged in; the value is the first 12 hex of SHA-256 of its account UUID, never the UUID.)

**What was asked** - `linux.claudecode.Prompts --physical`
```text
When                      Role       Kind         Copies  Sources        Text
2026-12-02T15:24:27.684Z  user       history      2       phys           Create a file notes.txt in this directory that contains the line CCFV-DEMO-535c4b2e959d8f2a followed by one sentence about memory forensics.
2026-12-02T15:25:02.460Z  user       history      3       phys           Use the Bash tool to run exactly this command: echo CCFV-DEMO-535c4b2e959d8f2a; sleep 90
-                         user       last-prompt  1       phys           Create a file notes.txt in this directory ...
-                         assistant  tool_use     1       phys           [Write] /home/ccfv/work/demo/notes.txt
-                         user       text         1       phys           Create a file notes.txt in this directory ...
-                         user       text         2       phys,pid 3854  Use the Bash tool to run exactly this command: ...
```
Three independent sources: `history` = entries of the old `history.jsonl` that purge rewrote (its pages were
freed, not wiped - and they carry the typing time); `text` = the API messages Claude keeps in its heap;
`last-prompt` = a transcript metadata record.

**What it ran** - `linux.claudecode.Commands --physical`
```text
Source             PPID  COMM  Command                                     Extra
memory:spawn-argv  3854  bash  echo CCFV-DEMO-535c4b2e959d8f2a; sleep 90   /tmp/claude-126a-cwd @va 0x3e595d24966
```
The shell had already exited; the command comes from the Bash-tool wrapper string
(`bash -c "source <snapshot> && eval '<cmd>' < /dev/null && pwd -P >| /tmp/claude-XXXX-cwd"`) still in Claude's heap.

**What it did** - `linux.claudecode.Transcript --physical --pagecache`
```text
2026-12-02T15:24:31.189Z  user/tool_result  ...  result: File created successfully at: /home/ccfv/work/demo/notes.txt
```
The record's `toolUseResult.content` (in `--dump-dir` output) is the file content Claude wrote.

**When was it purged** - stock `linux.bash`
```text
4040  bash  2026-12-02 15:27:01 UTC  claude purge ~/work/demo
```
(Lines with identical times at the top of each shell's history are the history file loaded at shell start;
the last line is the one typed in that shell.)

## 4. Checked against the truth

| Question | Truth | Recovered from DEMO-D2 | Match |
|---|---|---|---|
| Who | user ccfv, claude in ~/work/demo, started 15:23:48 | PID 3854, cwd /home/ccfv/work/demo, start 15:23:48, session 2a7c6e51… | yes |
| Asked | 2 prompts | both, character-for-character, with typing times | 2/2 exact |
| Did | wrote notes.txt (208 bytes) | Write call + content; SHA-256 of recovered content = SHA-256 of the real file (`d2b55b42fbd7…`) | byte-identical |
| Ran | `echo CCFV-DEMO-535c4b2e959d8f2a; sleep 90` | same string | exact |
| Purged | 15:27:01 | 15:27:01 (linux.bash) | exact |

Image: `DEMO-D2.elf`, 4,303,556,371 bytes, SHA-256 `5874ba7620dbcfd8…` (full hash in the custody log).

## 5. Does it hold beyond one demo?

The same check on every scored run, counting only what existed when each image was taken
(ground truth = the transcript from a disk snapshot before the purge; exact string match).

**Prompts** (`Prompts --physical`, user prompts recovered word for word)

| Run | D1 live | D2 after purge | D3 60 s after exit | D4 30 min later |
|---|---|---|---|---|
| R1 | 2/2 | 3/3 | 3/3 | 3/3 |
| R2b (held-out) | 2/2 | 3/3 | 3/3 | 3/3 |
| R4 | 2/2 | 3/3 | 3/3 | - |
| R5 | 2/2 | 3/3 | 3/3 | **0/3** (light use, see below) |
| DEMO | 2/2 | 2/2 | - | - |

**Commands** (`Commands --physical`, Bash commands the agent ran)

| Run | D1 live | D2 after purge | D3 60 s after exit | D4 30 min later |
|---|---|---|---|---|
| R1 | 1/1 | 1/2 | 0/2 | 0/2 |
| R2b (held-out) | 1/1 | 1/1 | 0/1 | 0/1 |
| R4 | 1/1 | 1/2 | 1/2 | - |
| R5 | 1/1 | 1/2 | 0/2 | 0/2 |
| DEMO | 1/1 | 1/1 | - | - |

**Transcript records** (frozen code, held-out run R2b, byte-exact SHA-256 per line): 52/57 live, 28/68 after
purge, 26/68 at exit + 60 s, 22/68 after 30 min idle.

What this means:
- **Prompts are the most durable evidence.** All prompts were recovered in every run after the purge and
  even 30 minutes after Claude exited, as long as the machine sat idle. In R5 an `apt update` and a browser
  start after exit wiped them within 30 minutes (and every transcript line too): acquire fast.
- **Commands are reliable while the shell runs and right after the purge**, then fade: the command that was
  running is always found, a second short command often is not, and after exit mostly nothing is left.
- R4 also has D1b, a host image taken after AVML and LiME had run inside the guest: prompts 1/2, commands 1/1 -
  in-guest acquisition tools overwrite evidence.
- The never-planted control string was found 0 times in every image; the baseline image (no session)
  gives 0 records.
- Honesty notes: `Prompts` and the `Commands` fix were written after looking only at the DEMO image;
  R1-R5 were scored afterwards without changes. The held-out transcript numbers use the code frozen
  before R2b (tag `heldout-R2b`). Scores: `lab/tools/rescore_at.py`; receipts in the project results.

## 6. Reproduce

```bash
pip install volatility3==2.28.2
git clone <this repo> && cd volatility3-claudecode
scripts/demo_case.sh /path/to/memory.elf /path/to/symbols   # ISF for the image's kernel
```
About 5 minutes of CPU for a 4 GiB image.

**Memory sample.** The submission includes a sanitised copy of exactly this image,
`ccfv-demo-D2.sanitized.elf` (ELF, 4,303,556,371 bytes, SHA-256 `bd9a04afcc6b57b2…`; zstd-compressed
937,275,900 bytes, SHA-256 `7ec0392ae2997fe0…`). OAuth tokens (and every 20-byte piece of them), all
`sk-ant-` strings, the account's e-mail, names and account/organisation UUIDs and the guest password were
overwritten with same-length `X` filler, so all offsets are unchanged. `demo_case.sh` on the sanitised copy
gives the same output as above, except `Account` reads `no`, because the account UUID it looks for was removed.
