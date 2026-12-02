# DRAFT - do not send (the team sends it)

**To:** contest@volatilityfoundation.org
**Subject:** 2026 Volatility Plugin Contest submission: volatility3-claudecode (Claude Code sessions from Linux memory)

Dear Volatility Foundation team,

We would like to submit **volatility3-claudecode** to the 2026 Volatility Plugin Contest as a single entry.

**Team:** Bassel Abdelkader, Mahmoud Ikhlaf, Kaloyan Andreev - University of Amsterdam
(prize contact: <to be decided by the team>)

**What it is.** Four Volatility 3 plugins that recover Claude Code (Anthropic's agentic coding CLI) activity
from Linux memory, including after `claude purge` has deleted the session from disk:

- `linux.claudecode.Sessions` - Claude Code processes, version, project, session IDs, account presence and a
  secret inventory (hashes only);
- `linux.claudecode.Commands` - the shell commands the agent ran, with the process chain and session ID, from
  live shells and from Claude's memory;
- `linux.claudecode.Transcript` - transcript records from process memory, freed physical pages and the page
  cache, ordered by the `parentUuid` chain, with a JSONL/manifest export;
- `linux.claudecode.Screen` - the conversation as rendered by Claude Code's terminal UI.

All output is redacted by default (OAuth tokens, API keys, cookies, e-mail addresses). The plugins work on
QEMU ELF dumps, AVML and LiME images and include fixes for three kernel-7.0 gaps (boot time, page index,
large-folio page cache) that we would be glad to upstream.

**Included** (repository: <REPO LINK - to be added>):
- source code (VSL 1.0 - pending team confirmation), unit tests and a validation runner;
- README with installation and usage, and `docs/writeup.md` (motivation, novelty, method, results);
- a memory sample demonstrating the plugins: <SAMPLE LINK - token-overwritten demo image, to be added
  after the demo account session has been revoked>;
- the signed Individual Contributor License Agreement(s): <attached after we receive the ICLA form>.

**Results in short** (controlled lab, byte-exact against ground truth, held-out run analysed once with the
plugin frozen): 52/57 transcript records recovered while the session runs; 28/68 after the purge with the
session still open; 22-26/68 after exit; control string 0 hits; 12/12 held-out checks passed.

We are happy to answer questions or present the work.

Kind regards,
Bassel Abdelkader, Mahmoud Ikhlaf, Kaloyan Andreev
University of Amsterdam

---
*Before sending: (1) request the ICLA form from the contest address and have each team member sign it;
(2) choose the repository host and add the link; (3) confirm licence and author lines; (4) revoke the guest's
Claude sessions; (5) add the memory sample link.*
