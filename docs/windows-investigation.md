# Windows: what survives `claude purge --all`, and who misses what

Question: on Windows the plugins found much less after Claude exited than on Linux. Is that Volatility,
the plugins, NTFS, or Windows itself?

Answer: mostly Windows itself. It wipes a dead process's memory within a minute; Linux does not. Volatility
reads the images correctly. The plugins had real gaps (MFT records, Windows paths, damaged history entries),
which are now fixed. What is still missed after that is plain text with no structure left, which no tool can
attribute.

## 1. The run (WALL)

Windows 11 Enterprise evaluation (build 26300) on KVM, 4 GiB, Claude Code 2.1.337, Opus 5.5. Same script as
the Linux run PALL: a question with marker M1, "create dossier.txt" with marker M2, "run `echo M3; sleep 90`",
then `claude purge --all`. Input by a host-side virtual keyboard, memory by QMP `dump-guest-memory`.

| Image | When |
|---|---|
| D0 | baseline, Claude installed and logged in, no session |
| D1 | during the `sleep 90` |
| D2 | after `claude purge --all`, Claude still open |
| D3 | 1 minute after `/exit` |
| D4 | 15 minutes later: two Edge pages, a recursive walk of System32, then idle |

## 2. Three independent layers

1. **Ground truth without Volatility** (`lab/tools/groundtruth.py`): every copy of each marker in the raw
   image, UTF-8 and UTF-16LE, any case, with the kind of data around it.
2. **Stock Volatility 3** (`windows.info`, `pslist`, `filescan`, `mftscan`, `vadinfo`, `memmap`).
3. **The plugins**, before (v2) and after (v3) the fixes below.

## 3. Findings

**F1. Windows destroys the evidence at exit; Linux keeps it.** Marker copies in RAM (ground truth):

| | D1 live | D2 purged, open | D3 1 min after exit | D4 +15 min |
|---|---|---|---|---|
| Linux (PALL) | 1000 | 407 | 436 | 14 |
| Windows (WALL) | 747 | 860 | 60 | 36 |

Windows loses 93% in the minute after exit. Linux loses nothing at exit and loses it later, when normal use
reuses the memory. The cause is visible in the images: all-zero pages jump from 148 MiB (D2) to 329 MiB
(D3) on Windows, while Claude had 390 MiB of private memory at D2 (`vadinfo`). The Windows zero-page thread
overwrites a dead process's pages. On Linux, zero pages stay flat at 680 MiB in all four images: freed pages
keep their content until reused.

**F2. Volatility is not the problem.** `windows.info`, `pslist`, `filescan`, `mftscan` and `vadinfo` all work
on every image. Stock `mftscan` even finds the purged transcript's MFT record. The plugins simply did not use
it.

**F3. The plugins had five gaps; all are fixed (v3).**

| Gap | Effect before | Fix |
|---|---|---|
| No NTFS MFT source | purged transcript, tombstones, dossier.txt invisible after exit | `Files` parses MFT records in RAM, rebuilds paths, shows DELETED/in use, times, size, small files' content |
| Windows paths unknown | `%TEMP%\claude\<hash>\<session>\tasks\*.output`, MCP logs not listed | patterns for both, MCP logs fill the Session column |
| No project files on Windows | `dossier.txt` not listed | project folders found from `claude-cli-nodejs` and `.claude\projects` names |
| Damaged prompt-history entries dropped (both OSes) | the typed question with its time lost at D3/D4 | strict salvage: object start, complete typed text, history key after it |
| Session key and credential temp copies treated as normal files | a session key was previewed in a results file | both are secret kinds: listed, never read |

Effect on Windows (v2 = before, v3 = after):

| | D1 | D2 | D3 | D4 |
|---|---|---|---|---|
| Typed question, with typing time | yes / yes | yes / yes | no / **yes** | no / **yes** |
| dossier.txt content | yes / yes | yes / yes | no / **yes** | no / **yes** |
| Bash command | yes / yes | yes / yes | yes / yes | yes / yes |
| Purged transcript named (MFT, DELETED, 415,642 bytes) | no / yes | no / yes | no / **yes** | no / **yes** |
| Purge tombstones | 0 / 2 | 0 / 4 | 0 / **4** | 0 / **4** |
| Control string false hits | 0 | 0 | 0 | 0 |

**F4. What is still missed cannot be attributed.** At D3 the remaining copies are: M1 in plain prose (Claude's
answer quoted it), M2 in plain file text, M3 only inside the Bash tool's shell wrapper line, and the session
id in MCP server logs from the first three seconds of the session. None has JSON around it any more.

**F5. Memory compression hides nothing extra here.** Most of what survives exit on Windows sits in pages of
the MemCompression process (D3: 10 of 17 M1 copies, 8 of 12 M2), and that count is the same at D2 and D3:
those pages are not wiped when Claude dies. They are readable text, not compressed data, and searching for
each half of the markers (which would catch copies split by compression) finds no more than the full
markers.

**F6. The guest clock was 60 minutes slow, and each acquisition pause added more.** `windows.info`
SystemTime vs. the host's dump time: D0 0 s, D1 60:00, D2 60:13, D3 60:31, D4 60:48. A cold reboot made
Windows read the hardware clock as local time (1 hour); each step after that equals the previous dump's
pause (13, 18, 17 s). Corrected, the tombstones date the purge to 10 s before D2. Two more tombstones
(guest 15:17:29, before the reboot) are a first, aborted attempt: the MFT records both purges.

**F7. Secrets are found, not printed.** `Sessions` inventories tokens by type and hash; `Files` lists the
credentials file, 14 temp copies of it and the session key, with MFT state and times, and never reads them.

## 4. Linux vs Windows (same plugins, v3)

![What the plugins recover](img/3-plugin-recovery.png)

| | Linux D1 / D2 / D3 / D4 | Windows D1 / D2 / D3 / D4 |
|---|---|---|
| Typed question, with typing time | yes / yes / yes / no | yes / yes / yes / yes |
| Content of the file Claude wrote | yes / yes / yes / no | yes / yes / yes / yes |
| Bash command | yes / yes / yes / no | yes / yes / yes / yes |
| Complete transcript records | 61 / 41 / 44 / 0 | 40 / 11 / 1 / 1 |
| Purge tombstones (2 at D1 are from an earlier purge) | 2 / 4 / 4 / 4 | 2 / 4 / 4 / 4 |
| Purged transcript named | before purge only | all four (MFT) |
| Run time of all six plugins | 9 / 7 / 6 / 7 min | 7 / 5 / 1.5 / 2.5 min |
| Control string false hits | 0 | 0 |

Read it with F1: Linux keeps the whole conversation until the memory is reused, so up to D3 the plugins
rebuild 41-61 complete records; after 15 minutes of use only unstructured prose is left (9, 4 and 1 marker
copies, none inside JSON). Windows wipes the conversation at exit, so after exit the plugins rebuild
the typed question (from a damaged history entry), the written file (from its MFT record) and the command,
plus the purge itself from NTFS metadata. In this pair of runs the small Windows remnant lasted longer than
the Linux one; with one run per OS that is an observation, not a rule.

![Marker copies in RAM](img/1-ram-ground-truth.png)
![Zero pages](img/2-zero-pages.png)

## 5. Limits

One run per OS, one Windows build, a 4 GiB guest. Windows timing depends on load: on an idle machine the
zero-page thread is fast, on a busy one freed pages may last longer. Volatility 3 has no decompressor for the
Windows memory compression store; in this run it did not matter (F5), in another it might.
