# volatility3-claudecode: recovering Claude Code sessions from Linux and Windows memory, even after `claude purge`

*Write-up for the 2026 Volatility Plugin Contest. Team: Bassel Abdelkader, Mahmoud Ikhlaf, Kaloyan Andreev
(University of Amsterdam). One entry.*

## 1. Summary

AI coding agents run shell commands and edit files on the machines they are installed on. Claude Code,
Anthropic's agentic command-line tool, keeps a full transcript of every session on disk, and since 2026 it
ships `claude purge --all`, which deletes all of it. We built six Volatility 3 plugins that answer the
investigator's questions from a memory image instead:

| Plugin | Question |
|---|---|
| `claudecode.Sessions` | Which Claude Code process ran, which version, in which folder, which session, is an account logged in? |
| `claudecode.Prompts` | What did the person type (and when), what did Claude answer, what files did it write? |
| `claudecode.Commands` | Which shell commands did the agent run? |
| `claudecode.Files` | Which Claude Code files does the OS still know about, including what purge leaves behind? |
| `claudecode.Transcript` | The transcript records themselves, in conversation order, with forged copies flagged |
| `claudecode.Screen` | What was on Claude's terminal? |

One command works for Linux and Windows images: each plugin detects the operating system and runs the
matching implementation, with the same columns on both. All output is redacted (tokens, keys, e-mail,
account ids) and there is no switch to turn that off.

On a real session wiped with `claude purge --all`, the plugins recovered all three typed prompts with their
typing times, Claude's answers, the file it wrote and both shell commands, one minute after Claude had
exited; 15 minutes later the conversation was gone from RAM, but `Files` still showed the session id, the
time of the purge and the output of the agent's command. Two rounds of adversarial testing (forgery,
redaction bypass, crash attempts, missed evidence) were run against the plugins and every finding fixed.

## 2. Motivation

Claude Code records every turn (prompts, model replies, tool calls and their results) in
`~/.claude/projects/<project>/<session>.jsonl`, plus a prompt history, per-file edit history and session
registry. `claude purge` deletes a project's records; `claude purge --all` deletes every transcript, the
file history and the prompt history. For an incident responder or a forensic examiner the questions are:
*what did the agent do on this host, on whose request, and can that still be shown after the user purged
it?*

Memory helps in three ways: the running process holds the live conversation and the commands it spawned;
the kernel keeps file pages in its cache; and freed pages keep their content until they are reused. Stock
Volatility can show that a `claude` process existed, and `linux.bash` can show that someone typed
`claude purge`, but it does not know what a transcript record is, how the Bash tool hands a command to the
shell, or which traces purge leaves behind.

## 3. What is new

We checked the contest results 2013-2025 (all entries), the community plugin repositories, and published
work on agent forensics:

- Application-artefact plugins have precedent (Facebook/Twitter JSON carving 2013, Python strings 2015, zsh
  heap 2017, AnyDesk 2022, journald 2025), but no entry targets AI agents or a JavaScript-engine heap. The
  2025 entry MemoryInvestigator uses an LLM to analyse memory, the reverse direction.
- Closest prior work: Satter et al., DFRWS USA 2026 (MCP activity in agentic LLM systems): a standalone
  raw-image carver for MCP JSON-RPC messages, not a Volatility plugin, and not Claude Code transcripts,
  page cache, deleted-session recovery, UTF-16 or redaction. Gruber and Hilgert 2026 (OpenClaw) are
  disk-only. Several disk-side Claude Code parsers exist; none reads RAM.

New in this entry:

1. The first Volatility 3 plugins for an AI coding agent, recovering its conversation, commands and files
   from process memory, freed physical memory and the file cache, after the user's own deletion.
2. One plugin set for Linux and Windows with identical output, through OS detection on the kernel symbols.
3. Evidence quality built in: every row says where it came from (`pid`, file cache or `phys`, with the
   owning process on request); copies of the same record that disagree are shown as a conflict instead of
   merged; records stitched across page boundaries or with an overwritten start are labelled; text Claude
   Code injects itself is separated from what the person typed.
4. Redaction by default, including account ids learned from the image and redacted wherever they appear.
5. Fixes for three Volatility 3 gaps on Linux 7.0 (boot time, `page.index`, large-folio page cache; draft
   upstream issues in `docs/upstream-issues-draft.md`) and a Windows guard against page-table entries that
   Volatility mis-decodes as 1 GiB pages (`docs/windows.md`).

## 4. How it works

**OS detection.** `plugins/claudecode.py` defines the six plugins. Volatility's automagic finds the kernel
of any OS for them (they are not in an OS namespace, like `timeliner`); the plugin checks which kernel symbol
exists (`init_task`, `PsActiveProcessHead`) and runs `linux.claudecode.<Name>` or `windows.claudecode.<Name>`
with the same configuration. Those implementations are hidden from the plugin list so there is one name per
job.

**Shared core.** `claudecode_core.py` (no Volatility import) holds the scanner, a string-aware JSON
extractor that works in UTF-8 and UTF-16LE, the record and message parsers, conflict-aware merging, the
`parentUuid` timeline and the redactor. The OS implementations only decide *where* to read: process memory
(VMAs on Linux, VADs on Windows), all physical memory, or cached file pages.

**Finding Claude.** Linux: `mm->exe_file` under `~/.local/share/claude/versions/<v>`, `comm` or argv. Windows:
`claude.exe` in EPROCESS, the PEB image path or command line (native and npm installs).

**Commands.** Claude's Bash tool runs `bash -c "source <snapshot> ... && eval '<cmd>' < /dev/null && pwd -P >|
<tmp>/claude-XXXX-cwd"` (Git Bash on Windows). The plugin walks Claude's child processes and decodes the
wrapper; for shells that already exited it recovers tool calls from any JSON in memory and wrapper strings
in UTF-8 and UTF-16LE.

**Prompts.** Prompt-history entries (`{"display":..., "timestamp":..., "sessionId":..., "project":...}`) give
what was typed, when, in which session and folder; API request bodies give the conversation in order,
including Claude's replies, the content of files it wrote and tool results. `Typed=yes` needs a history
entry: a message alone does not prove typing.

**Files.** Linux: the dentry/inode cache (`pagecache.Files`) with our folio-aware page walk; Windows:
FILE_OBJECTs. Matches purge tombstones (`~/.claude/state/deleted-transcripts/`), session-env, the Bash
tool's output files, shell snapshots and the project folder, with a redacted preview of cached content.

**Screen.** Claude's terminal renderer leaves ANSI-escaped frames in its heap; cursor moves are turned back
into spaces and line breaks. In physical memory each line is labelled `strong` (marks only Claude Code
draws) or `weak` (only colour codes).

## 5. Usage

```bash
pip install volatility3==2.28.2
vol -p plugins -f windows.raw claudecode.Prompts --physical
vol -p plugins -s symbols -f linux.lime claudecode.Commands --physical --owners
python scripts/run_all.py memory.raw            # all six, results in one folder
```

The README explains each column and how to read it; `docs/proof.md` walks through one image end to end.

## 6. Validation

**Lab.** Ubuntu 26.04.1 guest (KVM, 4 GiB, kernel 7.0.0-44), Claude Code 2.1.334 and 2.1.335. All input by
a host-side virtual keyboard; memory images taken by the hypervisor (QMP `dump-guest-memory`); ground truth
from a disk snapshot before the purge. Each run plants random markers; a never-typed control string of the
same shape checks for false matches.

**`claude purge --all` (run PALL, Claude Code 2.1.335).** Three prompts (a question with a marker, "create a
file", "run this command"), then `claude purge --all`. D1 while the command runs, D2 after the purge with
Claude open, D3 one minute after exit, D4 after 15 more minutes of normal use.

| Recovered | D1 live | D2 purged, open | D3 exited | D4 +15 min |
|---|---|---|---|---|
| The 3 typed prompts, with time and session | 3/3 | 3/3 | 3/3 | 0/3 |
| Claude's answers and the written file's content | yes | yes | yes | no |
| Bash commands run so far | 1/1 | 2/2 | 2/2 | 0/2 |
| Complete transcript records | 70 | 41 | 44 | 0 |
| Session id, purge time, command output (`Files`) | yes | yes | yes | yes |
| Control string false hits | 0 | 0 | 0 | 0 |

**Earlier runs (v1, `claude purge <project>`, byte-exact scoring against ground truth).** Held-out run R2b,
analysed once with the plugin frozen: 52/57 records live, 28/68 after the purge with the session open,
26/68 after exit, 22/68 after 30 min idle; 12/12 held-out checks; baseline image 0 records. Imaging from
inside the guest destroyed evidence (host dump 57/63, AVML 41/68, LiME after AVML 6/68). Swap never held
the evidence.

**Windows (run WALL, real session).** Windows 11 build 26300 on KVM, Claude Code 2.1.337, the same three
prompts and `claude purge --all`, images D0 (baseline) to D4. Every row below is checked against a byte-level
count of the markers in the raw image (`docs/windows-investigation.md`).

| Recovered on Windows | D1 live | D2 purged, open | D3 exited | D4 +15 min |
|---|---|---|---|---|
| Typed question, with typing time | yes | yes | yes | yes |
| Written file's content | yes | yes | yes | yes |
| Bash command | yes | yes | yes | yes |
| Complete transcript records | 40 | 11 | 1 | 1 |
| Purged transcript named in the MFT (DELETED, size, times) | yes | yes | yes | yes |
| Purge tombstones | 2 | 4 | 4 | 4 |
| Baseline D0 / control string false hits | 0 / 0 | 0 | 0 | 0 |

Windows wipes a dead process's memory within a minute (93% of the marker copies are gone at D3, Linux loses
none at exit), so after exit the evidence comes from NTFS MFT records still cached in RAM and from damaged
prompt-history entries. A public Windows 10 image with a session planted through the real structures also
passes 86/86 checks (`tests/windows/`).

**Adversarial testing.** Four review panels (skeptical judges, forensic experts, a red team trying to make the
plugins report false things, one trying to make them miss real things), then a second red-team round against
the fixed code. Findings included a forged record replacing a real one, account ids leaking through folder
names, a crash from one crafted page and a dozen redaction gaps; all are fixed with a regression test each
(`docs/v2-changes.md`, 88 unit tests). On a forged image with seven plants, the plugins flag six (conflict
or a non-Claude owner); v1 flagged none.

## 7. Memory samples

Two sanitised images of the Ubuntu guest are provided (links in the submission e-mail). In both, the OAuth
tokens (and every 20-byte piece of them), all `sk-ant-` strings, the account's e-mail, names and account and
organisation ids and the guest password are overwritten with same-length filler, so offsets are unchanged.
The guest's Claude login is revoked before the images are released, so even a missed piece of a token is
useless.

- `ccfv-pall-D3.sanitized.elf`: after `claude purge --all`, Claude exited (the D3 row above).
- `ccfv-demo-D2.sanitized.elf`: after `claude purge <project>`, Claude still open (`docs/proof.md`).

Both need the ISF for Ubuntu kernel 7.0.0-44-generic (included as `symbols/`).

## 8. Why this entry should win

- **Creativity:** the first memory forensics for an AI agent, a new and fast-growing class of software that
  acts on hosts with the user's rights. It treats the agent's own anti-forensics (`claude purge`) as the
  test case.
- **Usefulness:** answers concrete case questions (who, what was asked, what ran, what was written, when
  was it wiped) on Linux and Windows with one command, and states how far each answer can be trusted.
- **Effort:** a hypervisor-driven lab with ground truth, held-out runs, decay and acquisition-method
  studies, a Windows synthetic test harness, four review panels and two red-team rounds, and three
  kernel-7.0 fixes.
- **Completeness:** six plugins, a Volatility-free carver for swap and raw files, a one-command runner,
  88 unit tests, image regression scripts, samples with symbols.
- **Documentation:** a README written for first-time users, a one-page quick start for testers, an
  end-to-end proof, and an honest list of limits.

## 9. Limits and future work

One Linux guest configuration, Claude Code 2.1.334-2.1.335, short sessions, machine-generated input.
Windows is tested on one real session (Windows 11 build 26300) and on planted data. Claude Code's formats change often; anchors will need maintenance.
`phys` rows have no owner unless `--owners` finds one, and a program running as the same user could plant
data inside Claude's own memory: the plugins report where data is, not who wrote it. Future work: macOS,
JavaScriptCore heap object parsing instead of string carving, decompressing the Windows memory compression store, other agents
(Codex CLI, Gemini CLI) through the same core, upstreaming the kernel fixes.
