# Contest e-mails (drafts, not sent)

Deadline: **31 December 2026** (earlier is better: ties go to the earlier submission).
Address: contest@volatilityfoundation.org

## E-mail 1: ask for the ICLA (send now)

**Subject:** 2026 Plugin Contest: request for the Individual Contributor License Agreement

Dear Volatility Foundation team,

We plan to submit a Volatility 3 plugin set to the 2026 Volatility Plugin Contest (memory forensics of
Claude Code, Anthropic's AI coding agent, on Linux and Windows). Could you send us the Individual
Contributor License Agreement? We are a team of three, so we will each sign one.

Kind regards,
Bassel Abdelkader, Mahmoud Ikhlaf, Kaloyan Andreev
University of Amsterdam

## E-mail 2: the submission (after the ICLAs are signed)

**Subject:** 2026 Volatility Plugin Contest submission: volatility3-claudecode (Claude Code sessions from Linux and Windows memory)

Dear Volatility Foundation team,

We would like to submit **volatility3-claudecode** to the 2026 Volatility Plugin Contest as **one entry**.

**Team:** Bassel Abdelkader, Mahmoud Ikhlaf, Kaloyan Andreev, University of Amsterdam.
Prize contact: <NAME, decided by the team>.

**What it is.** Six Volatility 3 plugins that recover the activity of Claude Code (Anthropic's AI coding
agent) from a memory image, including after `claude purge --all` has deleted the session from disk. One
set of plugins works for Linux and Windows images (the plugins detect the OS, same columns on both):

- `claudecode.Sessions`: the Claude Code process, version, folder, session ids, account presence (hashed);
- `claudecode.Prompts`: what the person typed and when, Claude's answers, the files it wrote;
- `claudecode.Commands`: the shell commands the agent ran;
- `claudecode.Files`: Claude Code files the OS still knows, including the traces purge leaves behind;
- `claudecode.Transcript`: transcript records in conversation order, with forged copies flagged;
- `claudecode.Screen`: the conversation as drawn on Claude's terminal.

All output is redacted (tokens, keys, e-mail, account ids). On a real session wiped with
`claude purge --all`, the plugins recovered all typed prompts with their times, the answers, the written
file and both commands one minute after Claude exited, and still proved the session 15 minutes later.

**Included**
- Source code (Volatility Software License 1.0): attached `volatility3-claudecode-v2.zip`
  (repository: <REPO LINK, optional>).
- How to use it: `README.md` (quick start, every column explained) and `scripts/run_all.py`.
- Write-up (motivation, novelty, method, results, why it should win): `docs/writeup.md`.
- Memory samples (sanitised, with the Linux symbols): <SAMPLE LINK>
  - `ccfv-pall-D3.sanitized.elf.zst` (SHA-256 3dd6cbf74ae4bd3e2720a74c53003a7942158847054dbfe699c09678704bc060): after `claude purge --all`, Claude exited;
  - `ccfv-demo-D2.sanitized.elf.zst` (SHA-256 7ec0392ae2997fe0a7df73508d2559cc0a53b94da0db7caefda1c1e9e6960dee): after `claude purge <project>`, Claude open.
- Signed ICLAs: attached.

We are happy to answer questions or present the work.

Kind regards,
Bassel Abdelkader, Mahmoud Ikhlaf, Kaloyan Andreev
University of Amsterdam

---

## Checklist before e-mail 2

1. Revoke the test VM's Claude login (claude.ai, Settings, active sessions). The samples are sanitised,
   but this makes any missed fragment useless.
2. Each team member signs the ICLA; all three agree to the licence (VSL 1.0) and author lines.
3. Upload the two `.zst` samples plus `symbols/` somewhere the judges can download (e.g. SURFdrive,
   Google Drive) and fill in the link and hashes (`SAMPLES-SHA256.txt` in the sample folder).
4. Decide the prize contact.
5. Attach the source zip from `~/contest/` on elm (built from branch v2).
