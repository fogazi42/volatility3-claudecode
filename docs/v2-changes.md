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
| Linux only | Linux and Windows: one set of plugins (`claudecode.*`) that detects the OS, same columns on both |

Not fixed (by design or not fixable from memory alone):

* A planted record that has no real twin is not detected. Only conflicts are.
* `phys` rows have no owner unless `--owners` finds one; even then it is the owner at imaging time.
* Times are the guest clock.

## Forgery re-test (v2, 2026-12-03)

The red team's forging script was run again on a copy of the D3 image (7 planted items: a fake history
line, a fake API message, two fake transcript records, a fake Bash spawn string, a substitute for a real
prompt with the same uuid, and a foreign session in a `gnome-shell` page). v2 with `--physical --owners`:

| Plant | v1 | v2 |
|---|---|---|
| Substitute for the real prompt (same uuid) | shown instead of the real one, no warning | `Conflict=yes`, real and fake both shown |
| Fake records/messages in live pages (4) | shown as genuine | shown, owner `dbus-daemon`, `pipewire` or `gnome-shell`: not Claude |
| Foreign session in a `gnome-shell` page | mixed into the timeline | shown with owner `gnome-shell` and its own session ID |
| Fake history line in a free page | `kind=history` | `Typed=yes`, owner `unowned`: not detectable |

So v2 flags 6 of 7 plants (conflict or foreign owner). A planted history line in freed memory remains
indistinguishable from a real one.

## Red team round 2 (attacking v2) and the fixes

| Finding | Fix |
|---|---|
| A planted 20000-level nested object made Transcript and Prompts `--physical` crash (no output at all) | Parse errors and objects nested deeper than 64 levels are skipped; one bad hit never stops a scan |
| A forged complete record absorbed a real *fragment* with the same uuid as a "supporting copy" | A fragment must agree with the complete record (type, parent, session, time, text) or it is shown as a conflicting variant. Damaged copies (spanning pages, tail only) that differ are labelled `damaged-copy`, not `yes`: on the real images 0 `yes`, 2 `damaged-copy`; on the forged image the substitution is still `yes` |
| `Files --all --dump-dir` printed account and organization ids (in skill folder names and inside `~/.claude.json`, as dict keys and under other key names) | Ids are learned from `~/.claude.json` first and then redacted by value everywhere: paths, file names, dict keys, free text |
| `DB_PASSWORD=`, `PGPASSWORD=`, `mysql -p`, `--password x`, `sshpass -p`, `curl -u u:p`, `scheme://u:p@host`, `sudo -kS`, `<<<` passwords, `?code=`, `refresh_token=` form bodies, PuTTY and bare OpenSSH key bodies were not redacted | Patterns added, each with a test |
| A planted `<bash-input>` message showed `Typed=yes` | `Typed=yes` needs a prompt-history entry (or a message identical to one) |
| The physical Screen filter keeps zsh prompts, `systemctl status` and any 24-bit colour output | Each line is labelled `phys strong` (Claude-only marks) or `phys weak`. A stricter filter would have kept only 7 of 46 real marker lines on D3 |
| Records whose first half was overwritten were dropped although uuid, session and time survive | Kept as `Integrity=tail-only` (3 such records in D2 and in D3) |
| Files did not list what Claude wrote in the project folder | `project-file` rows (Linux), found from Claude Code's encoded project folder names; `/`, `/tmp` and home folders are never treated as projects |
| Mouse-report escape codes were left in Screen lines | Stripped |
| A prompt-history entry starting with "Caveat:" or similar was hidden as injected | History entries are always typed text |

Still possible, and documented: a program running as the same user can plant data inside Claude's own
memory; it then looks like Claude's (`pid`, and `Typed=yes` for a history line). JSON written with spaces
after `:` (not Claude Code's format), records over 2 MiB and an `eval "..."` wrapper are not recognised.

## One plugin set for all OSes

`plugins/claudecode.py` holds the six plugins users run (`claudecode.Sessions` and so on). Each checks the
kernel symbols of the image (`init_task` = Linux, `PsActiveProcessHead` = Windows, `_kernproc` = macOS,
reported as unsupported) and runs the Linux or Windows implementation with the same options. The OS
implementations are hidden from `vol -h`. Options were aligned so both OSes take the same flags:
`--scan-processes` (was `--scan-tasks` on Linux), `Transcript --filecache` (was `--pagecache`), and `Files`
has the same columns on both (`Detail(redacted)`, `CachedPages`). Checked: PALL D1-D4 give the same results
as before, the Windows synthetic test passes 86/86.
