# What changed in v2

v1 (tag `v1.0`, branch `main`) was assessed on 2026-12-03: one real session, `claude purge --all`, four memory
images, then four review panels (skeptic judges, forensic experts, and two red teams: one trying to make the
plugins report false things, one trying to make them miss real things). Each finding below is fixed in v2
and has a regression test in `tests/test_regressions_v2.py`.

| Finding (v1) | Fix (v2) |
|---|---|
| Prompt-history rows lost their session ID and project, so a recovered prompt could not be tied to a session | Every Prompts row carries `SessionID` and `Project` when the data has them |
| Rows with role `user` included text Claude Code generates itself (title generation, suggestion mode, task notifications) | Such text is role `system`, kind `injected`, hidden by default. New `Typed` column: `yes` only for text a person typed |
| Prompts sorted by memory address, which is not time | Sorted by typing time, then message order, then address |
| Two different records with the same uuid: v1 kept whichever it found first, so a planted record could replace the real one | Different copies are never merged. The best-sourced copy is shown (process, then file cache, then physical) and every other copy as a `variant of` row, `Conflict=yes` |
| Records crossing a page boundary in physical memory could be stitched from two unrelated pages | Flagged `Integrity=spans-pages`; a clean copy is preferred when one exists |
| Fragments picked up fields from the next record in memory; JSON-schema objects counted as records; a record could be its own parent | Fragments end at the next record; schema/content-block types are rejected; self-parent is flagged |
| `--dump-dir` files held account and organization IDs in clear text | IDs are redacted in fragments and escaped JSON too |
| Redaction missed AWS, GitHub, GitLab, Slack and Google keys, private keys, 2-part JWTs, `sudo -S` and `password=` values, URL-encoded e-mail | All added; prose words like "token" or "password" are left alone |
| Commands missed a Bash call that was not inside a complete transcript record | Tool calls are read from any JSON in memory (API bodies, single content blocks) |
| The Bash wrapper regex broke on small format changes and missed UTF-16 | Only `eval '<cmd>'` plus the cwd file or the shell-snapshot path is required; UTF-16LE and Windows temp paths supported |
| What Claude wrote with Write/Edit was not reported | Shown in Prompts with the content (first 4000 characters and a SHA-256 prefix); tool results too |
| Screen glued words together on Claude Code 2.1.335 and showed strings from the binary | Cursor moves become spaces and line breaks; only non-file memory is scanned; each buffer counted once |
| Screen `--physical` was 99% noise from other terminals | Only buffers with Claude Code's UI marks are kept (`--all-buffers` to keep all). On the D3 image: 46 of 54 marker lines kept, 98% of other lines dropped |
| Nothing said that purge leaves files behind (tombstones, session-env, Bash output files) | New `Files` plugin |
| Plugins printed nothing and no reason when Claude was not running | A warning says so and names the options that still work |
| Physical hits had no owner | `--owners` names the process that maps the page, or `unowned` |
| Linux only | Windows plugins with the same columns (`windows.claudecode.*`) |

Not fixed (by design or not fixable from memory alone):

* A planted record that has no real twin is not detected. Only conflicts are.
* `phys` rows have no owner unless `--owners` finds one; even then it is the owner at imaging time.
* Times are the guest clock.
