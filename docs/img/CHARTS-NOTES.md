# Charts: what they show and what to say

Same experiment on both OSes: a question with marker M1, "write dossier.txt" with M2, "run echo M3; sleep 90",
then `claude purge --all`. Memory images: D1 live, D2 purged with Claude open, D3 1 min after exit, D4 after
15 more minutes of normal use (2 browser pages, a disk-heavy command, idle).
Each chart comes as PNG (300 dpi), SVG and PDF. Use SVG or PDF in Keynote/PowerPoint for sharp text.

## 1-ram-ground-truth: "After claude purge --all: what is still in RAM"

Counts every copy of the 3 markers in the raw memory image. No Volatility, no plugin: this is the ground truth.

- Purge does not clean memory: at D2 both OSes still hold hundreds of copies.
- Windows: 860 -> 60 in the minute after exit (-93%).
- Linux: 407 -> 436 after exit (nothing lost); 14 after 15 min of use.

Say: "Purge deletes files, not memory. What survives after exit depends on the OS, not on the tool."

## 2-zero-pages: "Why Windows loses it"

All-zero 4 KiB pages in each image.

- Windows: 148 MiB -> 329 MiB right after Claude exits (+181 MiB). Claude had 390 MiB of private memory.
  The Windows zero-page thread overwrites a dead process's memory.
- Linux: flat at about 680 MiB. Freed memory keeps its content until something reuses it.

Say: "This is the proof that Windows, not our plugin, destroys the evidence."

## 3-plugin-recovery: "What the plugins recover"

Filled = the plugins recovered it. Grey number = copies physically left in RAM.

- Linux: everything up to D3 (41-61 complete transcript records); nothing structured left at D4.
- Windows: the typed question (with time), the file content and the command at every stage, even after exit,
  plus purge tombstones from the NTFS file table.
- The 2 tombstones at D1 are from an earlier purge, before the session.
- 0 false hits on a never-typed control string, on both OSes.

Say: "Same plugin on both OSes. Where data is left, we get it; where it is gone, it is gone for every tool."

## Limits to state

One run per OS, 4 GiB VMs, Claude Code 2.1.335 (Linux) and 2.1.337 (Windows). Windows guest clock was 60
minutes slow (cold reboot), each acquisition pause added 13-18 s; corrected times match to the second.
