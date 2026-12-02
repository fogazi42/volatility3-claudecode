# volatility3-claudecode: recovering purged Claude Code sessions from Linux memory

*Draft write-up for the 2026 Volatility Plugin Contest. Team: Bassel Abdelkader, Mahmoud Ikhlaf,
Kaloyan Andreev (University of Amsterdam). Licence and author lines are drafts pending team confirmation.*

## 1. Motivation

AI coding agents now run shell commands and edit files on users' machines. Claude Code, Anthropic's
agentic CLI, records every turn - prompts, model replies, tool calls and their results - in
`~/.claude/projects/<project>/<session>.jsonl`. Since 2026 the CLI ships `claude purge`, which deletes a
project's transcripts, file-edit history and prompt history from the local machine. For an investigator
this is the question: *what did the agent do on this host, on whose account, and can that still be shown
after the user purged it?*

Disk tools for these transcripts already exist (section 2). Memory has three advantages: the process
holds the live session, including commands it spawned; the kernel keeps file pages in the page cache;
and freed pages keep their content until the allocator reuses them. Stock Volatility 3 can list the
process, but it does not know what a transcript record is, how the Bash tool passes a command to the
shell, or how to tie a spawned shell back to a session - and on current kernels (7.0) several of its
building blocks break (section 4).

## 2. Novelty - what we checked

- **Volatility Plugin Contest results 2013-2025** (all 13 results pages read): application-artefact
  recovery has precedent - JSON regex carving of Facebook/Twitter messages (Bryner 2013), Python heap
  strings (Li 2015), zsh history from the heap (Block 2017), AnyDesk and journald logs from memory
  (2022, 2025) - but no entry targets AI/LLM agents or a JavaScript-engine heap. The 2025 entry
  MemoryInvestigator uses an LLM to analyse memory, the reverse direction.
- **community3 / community** plugin repositories: nothing for JavaScriptCore, V8, Bun, Node, Electron or
  AI agents.
- **Closest prior work: Satter et al., DFRWS USA 2026**, "With or Without Logs: Memory Forensic
  Reconstruction of MCP Activity in Agentic LLM Systems". We could read only the abstract (paper PDF
  blocked) and the released tool MCPRecon: a standalone raw-image carver for MCP JSON-RPC messages
  (UTF-8, request/response pairing; Volatility only optional for pslist scoping), evaluated on Codex,
  Cursor and Copilot. It is not a Volatility plugin and does not cover Claude Code transcripts, page
  cache, freed-page recovery after deletion, UTF-16 strings or redaction.
- **Gruber & Hilgert 2026** (OpenClaw): disk-only, memory explicitly left as future work.
- **Disk-side Claude Code tools** (claude-forensics, DoubleAgent, AgentDFIR, AI-Forensic-Suite,
  coding-agent-forensics): parse the JSONL schema from disk; none reads RAM.
- **V8MapScan (DFRWS 2022)**: V8 objects, Volatility 2 - nothing comparable for JavaScriptCore/Bun.

Our claim is therefore narrow: the first Volatility 3 plugins for Claude Code on Linux that (a) recover
transcript records from process memory, freed physical pages and the page cache and order them by
`parentUuid`, (b) recover the agent's shell commands from live shells and from Claude's heap, (c) work on
kernel 7.0 including large-folio page caches, and (d) redact secrets by default - validated against
ground truth after `claude purge`, with a held-out run. Generic mechanisms (JSON carving, page-cache
dumping) are not new.

## 3. Method

**Lab.** Ubuntu 26.04.1 Desktop guest (KVM, 4 GiB, kernel 7.0.0-44), Claude Code 2.1.334 (native
installer, subscription login), ext4 with a swap file. Every run starts from the same frozen baseline.
All guest input came from host-side virtual input (QMP key/mouse events driven by an AI agent reading
screenshots), not a human; no agent ran inside the guest in clean runs. Capture is host-side: QMP
`dump-guest-memory` ELF images (root-free, via a passed fd), QEMU `filter-mirror` pcap, external disk
snapshots. Each run plants a unique marker; a never-planted control string of the same shape checks for
false matches.

**Session.** Three prompts: create `notes.txt` containing the marker; run `echo <marker>; sleep 90` with the
Bash tool; read the file back. D1 is dumped during the sleep; a disk snapshot (ground truth) after the
third reply; `claude purge <project>` from a second terminal while the session stays open; D2; `/exit`;
D3 after 60 s; D4 after 30 min idle.

**Runs.** R0 baseline; R1 clean (development); R2 deviation (a stray keystroke reached Claude after the
purge; kept, not scored); **R2b clean held-out**; R3 instrumented (auditd + strace, mechanism only); R4
in-guest acquisition (AVML 0.21.0, LiME 1.12); R5 decay and memory pressure.

**Plugins.**
`Sessions` identifies Claude processes (exe under `~/.local/share/claude/versions/<v>`), start time,
cwd, session ids (from `~/.claude/sessions/<pid>.json` in the page cache and from records in memory),
account presence (hash) and a secret inventory (counts and SHA-256 prefixes).
`Commands` walks Claude's descendants and decodes the Bash-tool wrapper - on Linux the command travels
in argv: `bash -c "source <shell-snapshot> … && eval '<cmd>' < /dev/null && pwd -P >| /tmp/claude-XXXX-cwd"`,
with `CLAUDECODE=1`, `CLAUDE_PID` and `CLAUDE_CODE_SESSION_ID` in the child's environment - and recovers
commands of exited shells from `tool_use` records and wrapper strings in Claude's heap or freed pages.
`Transcript` scans with `MultiStringScanner` for record anchors in UTF-8 and UTF-16LE, extracts the
balanced JSON object around each hit with a string-aware brace matcher, keeps fragments when an object is
cut, de-duplicates by uuid and orders by the `parentUuid` chain; `--physical` and `--pagecache` widen the
scope. `Screen` recovers the conversation as rendered from Claude's ANSI render buffers. A
Volatility-independent core (`claudecode_core.py`) holds scanner, extractor, redactor and timeline builder
and also powers `ccf_carve.py` for swap files and raw images.

**Kernel 7.0.** Three volatility3 2.28.2 gaps had to be worked around (draft upstream issues included):
boot time (`tk_core` became `timekeeper_data[]`), `page.index` (now `__folio_index`), and the page-cache
XArray walk, which aborts on large-folio sibling entries after 3 of 77 pages of the transcript. Our
folio-aware walk rebuilds the cached transcript byte-identical to the ground truth.

**Scoring.** Byte-exact: a recovered record counts only if its UTF-8 text has the same SHA-256 as a
ground-truth JSONL line; the denominator is the lines that existed at dump time. Records found that are not
in the ground truth (written after the purge) are reported as unverified, not as correct.

## 4. Results

| Run | D1 live | D2 purged, open | D3 exited | D4 +30 min |
|---|---|---|---|---|
| R1 development | 52/56 | 7/68 | 17/68 | 17/68 |
| **R2b held-out** | **52/57** | **28/68** | **26/68** | **22/68** |

- Held-out validation checks 12/12; control string 0 hits; baseline image 0 records; no secret in any
  output.
- While the session runs, almost the whole transcript is recoverable: the page cache holds the file and
  the heap holds recent records. All prompts, replies and tool calls existing at D1 were recovered.
- `claude purge` unlinks and renames; it never overwrites. It writes tombstones in
  `~/.claude/state/deleted-transcripts/` (one named `sha256("<session>.jsonl")`); the still-open session
  sees the tombstone, refuses to recreate the transcript ("Transcript saving is off") and keeps post-purge
  messages only in memory.
- After the purge, conversation records vanish from memory within minutes: freed page-cache pages are
  reused and zeroed (`init_on_alloc`). What survives exit is metadata - `api-request-blob` (message
  content), `last-prompt`, `ai-title`, `session-owner` - plus, while the process lives, the rendered
  conversation (`Screen`: all prompts recovered at D2 in R1).
- The agent's commands: always recovered from live shells (argv + session id); after exit only
  sometimes (R4: 1 of 2).
- The purge can be dated from memory (`linux.bash` of the purging shell), the network (a short burst of
  separate API/telemetry connections) and the tombstone mtime.
- In-guest acquisition destroys evidence: in R4 the host dump recovered 57/63, AVML 41/68 and LiME (after
  AVML) 6/68; writing the images inside the guest changed 44% of all RAM pages. The plugins work on all
  three formats; on the smeared LiME task list they fall back to task_struct scanning.
- Decay: in a run with light activity after exit (an `apt update`, a browser start, then 30 min idle) no
  transcript record was left at +30 min (21/67 at exit -> 0/67), while pure idle kept 17-22/68. Acquire
  immediately.
- Swap never received the evidence: identical to baseline in every run, even under deliberate memory pressure
  (Ubuntu's systemd-oomd killed the workload at 8.4 MB of swap use).

## 5. Limitations and future work

One guest configuration and kernel, one Claude Code version, small three-prompt sessions, two scored
clean runs, machine-generated input. Claude Code's formats change between versions; anchors and the
wrapper pattern will need maintenance. An ISF is needed per kernel. No Windows/macOS yet. Future work:
JavaScriptCore heap object parsing (instead of string carving), macOS and Windows support, other agents
(Codex CLI, Gemini CLI) through the same core, and upstreaming the kernel-7.0 fixes.
