# Claude Code memory forensics: Windows test (quick start)

Thanks for testing! This finds traces of **Claude Code** sessions in a Windows memory image: what was
typed, what Claude answered, the commands it ran and the files it left, even after `claude purge`.
It has only been tested on planted data so far. Your image is the first real one.

## 1. Make a test session (on the Windows machine)

1. Install Claude Code if needed and open a terminal in an empty folder.
2. Run `claude` and send two or three prompts. Include a word you can search for later, for example:
   `Use the Bash tool to run: echo TESTWORD123` and `Create a file notes.txt that says TESTWORD456`.
3. Optional (the real test): in a second terminal run `claude purge --all`, then exit Claude.
4. Note the Claude Code version: `claude --version`.

## 2. Capture the memory (as Administrator)

Use one of these and save the file to a USB disk if you can:

* **WinPmem**: `winpmem_mini_x64.exe E:\mem.raw`
* **Magnet RAM Capture** (free, GUI): choose a file, click Start.
* **DumpIt**: run it, answer `y`.
* **A VM**: suspend it and use the `.vmem` file (VMware), or `virsh dump --memory-only` (KVM).

Take it while Claude is still open, and (if you can) a second one after the purge.

## 3. Run the plugins (any computer: Windows, macOS or Linux)

You need Python 3.8 or newer, and internet the first time (Volatility downloads Windows symbols from
Microsoft).

```bash
pip install volatility3==2.28.2
cd volatility3-claudecode        # this folder
python scripts/run_all.py E:\mem.raw          # Windows
python3 scripts/run_all.py ~/mem.raw          # macOS / Linux
```

It takes about 5 to 30 minutes, depending on the RAM size. Add `--quick` to skip the slow full-memory
scans. The results go to a folder named `claudecode-results-<date>`.

## 4. Send back

* The whole `claudecode-results-...` folder (all output is redacted: no tokens, no e-mail, no account ids)
* Claude Code version, Windows version, how you captured memory, and whether you ran the purge
* Your test words, so we can check if they were found

Please do **not** send the memory image itself: it contains your Claude login token. Delete it when you
are done, and sign that machine out of Claude (claude.ai, Settings) if you are worried.

## Run single plugins yourself

```bash
vol -p plugins -f mem.raw windows.claudecode.Sessions                 # Claude process, version, folder
vol -p plugins -f mem.raw windows.claudecode.Prompts --physical       # typed prompts and answers
vol -p plugins -f mem.raw windows.claudecode.Commands --physical      # commands Claude ran
vol -p plugins -f mem.raw windows.claudecode.Files                    # Claude's files, incl. after purge
```

`Typed=yes` = text the person typed. `phys` = found somewhere in RAM (no owner). More detail:
`README.md` ("How to read the output") and `docs/windows.md`.
