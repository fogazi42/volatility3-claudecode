# Windows: running the plugins on a Windows memory image

Draft. The Windows plugins have been tested on a public Windows 10 image with planted test data only.
They have not yet been run on an image of a Windows machine that really ran Claude Code.

## What the plugins look at

| Plugin | Source in the image |
|---|---|
| `windows.claudecode.Sessions` | EPROCESS list, PEB (image path, command line, current directory, environment), handle table, VADs of the Claude process |
| `windows.claudecode.Commands` | process tree below Claude (PPID chain, PID reuse checked by create time), PEB command line and environment of each child, VADs of Claude, physical memory with `--physical` |
| `windows.claudecode.Prompts` | VADs of Claude, physical memory with `--physical` |
| `windows.claudecode.Transcript` | VADs of Claude, physical memory with `--physical`, cached file content with `--filecache` |
| `windows.claudecode.Screen` | non-image VADs of Claude, physical memory with `--physical` |
| `windows.claudecode.Files` | FILE_OBJECTs found by pool scanning (the same scan as `windows.filescan`) |

The columns are the same as for the Linux plugins. All text output is redacted the same way.

A process counts as Claude Code if one of these is true:

* `EPROCESS.ImageFileName` is `claude.exe` (native install, `%USERPROFILE%\.local\bin\claude.exe`);
* the PEB image path or command line contains `\claude\versions\<x.y.z>` (the version directory);
* the command line runs `...\@anthropic-ai\claude-code\cli.js` (npm install under `node.exe`);
* the first argument of the command line is `claude` or `claude.exe`.

The Bash tool on Windows runs Git Bash (`bash.exe`) with the same `eval '<command>'` wrapper as on
Linux. Commands splits the Windows command line like the C runtime does (so `\"` inside the `-c` script
becomes `"` again) before it reads the wrapper. In memory, wrapper strings and JSON are searched in UTF-8
and UTF-16LE.

## Taking the image

Any tool that writes a raw (`.raw`, `.mem`) or crash dump (`.dmp`) image of physical memory works.
Run it as Administrator, write the image to an external disk, not the disk you investigate.

* WinPmem: `winpmem_mini_x64.exe E:\mem.raw`
* Magnet RAM Capture: choose the output file, click Start.
* DumpIt: run `DumpIt.exe`, confirm; it writes `<HOST>-<date>.dmp` next to itself.
* A virtual machine: suspend it and use the `.vmem` (VMware) or `virsh dump --memory-only` (KVM).

Take the image while Claude Code is still open if you can: the process, its command lines and its heap
are only there while it runs. After it exits, only `--physical` and `Files` can still find traces.

## Symbols

Volatility 3 needs the PDB of the Windows kernel in the image. On the first run it downloads it from
Microsoft's symbol server (`msdl.microsoft.com`) and converts it; this needs internet access once per
kernel build and takes about a minute. Use `--cache-path` to keep the cache in a known place, or set
`--offline` and put the converted `.json.xz` file under `volatility3/symbols/windows/` on an offline
analysis machine.

```bash
P=volatility3-claudecode/plugins
vol --cache-path cache -f mem.raw windows.info                      # check symbols and build first
vol --cache-path cache -p $P -f mem.raw windows.claudecode.Sessions
vol --cache-path cache -p $P -f mem.raw windows.claudecode.Commands --physical --owners
vol --cache-path cache -p $P -f mem.raw windows.claudecode.Prompts --physical
vol --cache-path cache -p $P -f mem.raw windows.claudecode.Transcript --physical --filecache --dump-dir out
vol --cache-path cache -p $P -f mem.raw windows.claudecode.Screen
vol --cache-path cache -p $P -f mem.raw windows.claudecode.Files --dump-dir out/files
```

Options shared by all plugins except Files: `--pid` (list), `--scan-processes` (also find EPROCESS by
pool scanning, for unlinked processes or a smeared list). `--physical` scans all of physical memory;
`--owners` adds, for each physical hit, the process whose VADs map that page
(`phys 0x1a2b000 (pid 1234 claude.exe)`, or `(unowned)` for freed pages).

## What was tested

Image: `DESKTOP-SDN1RPT.mem` from the DFIR Madness case 001 ("The Stolen Szechuan Sauce"),
<https://dfirmadness.com/case001/DESKTOP-SDN1RPT-memory.zip> (zip sha256
`fce1bdd584cd52d7830f7f9a209e960ca151ce174ebdef3fad03205ab7e33d01`). Raw 2 GiB,
Windows 10 x64 build 19041, system time 2020-09-19 05:10:39 UTC. Image sha256
`ac6ee0e8c273103b94d776f54192d2c6acf8303aabbd6a199254030c69f667c3`. volatility3 2.28.2, kernel PDB fetched
from Microsoft's symbol server. Stock `windows.pslist` lists 95 processes.

**Clean image** (no Claude Code on it): every plugin, with and without `--physical`, `--owners`,
`--filecache`, ends with exit status 0 and 0 rows. Time on a shared 96-core server, file in the page
cache: about 1 s for the process plugins (Sessions up to 5 s), 2 to 36 s for `--physical`, +20 to 30 s
and +100 MB peak memory for `--owners`, 80 to 240 s for Files and `--filecache` (the pool scan for
FILE_OBJECTs; stock `windows.filescan` takes 80 s on the same image). Peak memory 100 to 220 MB.
`Screen --physical --all-buffers` shows 1128 lines of binary noise; without `--all-buffers` (only
buffers with Claude Code's glyphs or 24-bit colours) it shows 0.

**Synthetic session** (`tests/windows/plant_synthetic.py`, on a copy of the image): one process
(svchost.exe, pid 884) is renamed `claude.exe` in its EPROCESS and gets `CLAUDE_CODE_ENTRYPOINT=cli` in
its PEB environment; csrss.exe (pid 6384) becomes `bash.exe`, a child of pid 884, with a Bash-tool
wrapper as its PEB command line and `CLAUDECODE=1` and `CLAUDE_CODE_SESSION_ID` in its environment.
Resident private pages of pid 884 get three transcript records (one UTF-16LE), a prompt-history line,
an API request body with a Bash tool_use, an ANSI render buffer, a UTF-16LE spawn string and a fake API
key. A free page gets a forged copy of the first record. Three FILE_OBJECT names become `.claude` paths,
and the cached first page of the transcript one gets a record.
`tests/windows/check_synthetic.py` then runs ten plugin configurations: 86 of 86 checks pass. Sessions
finds the process, session, account hash and the fake key (hash only); Commands finds the live shell
(chain `884->6384`, session id from its environment), both tool calls and the UTF-16LE spawn string;
Prompts marks the history entry and the identical API prompt as typed; Transcript rebuilds the chain,
flags the forged copy as a conflict (`variant of <uuid>`, source `phys 0x10015080 (unowned)`) and
finds the record in the cached file; Screen finds both render lines; Files lists the three paths and
never reads the credentials file. The fake key appears in no output and no dump file.

Not tested: a real Claude Code process on Windows, an npm (node.exe) install, Windows 11, crash dump
(`.dmp`) images, `--scan-processes` on an image where it matters (it runs, and finds the same process).

## Limits

* Not yet tested on a Windows machine that really ran Claude Code. The process names, paths and the
  Git Bash wrapper follow Claude Code's documented Windows layout and the Linux wrapper format.
* Windows 10 and 11 compress memory (the `MemCompression` process). Volatility 3 (2.28.2) does not
  decompress it, so pages of Claude's heap that were compressed are not seen by the process scans.
  `--physical` does not see them either. Pages in the page file are not seen unless you add the page
  file to the image.
* The console window (conhost or Windows Terminal) keeps the screen as UTF-16 cells without escape
  codes; Screen only reads Claude's own UTF-8 render buffers.
* Files lists FILE_OBJECT names; a name proves that the file was opened since boot, not that it still
  exists. Cached content is only there if the cache manager still holds the pages. Credentials files
  are listed but never read.
* `EPROCESS.ImageFileName` keeps 14 characters. A renamed `claude.exe` is still found through the
  PEB image path or command line, but not if the PEB is paged out.
* volatility3 2.28.2 reads some page-table entries of huge reserved regions as 1 GiB pages (seen in
  the test image: a 4 GiB private VAD of a svchost.exe). Reading there returns unrelated physical
  memory, which would be reported as the process' own. The plugins skip user-space parts that
  translate through pages larger than 2 MiB and log a warning when they do.
* Files does not yet list files in the project folder (`project-file` rows on Linux).
* Screen `--physical` labels each line `phys strong` or `phys weak` as on Linux.
* Physical scans are pure Python: about a minute per 2 GiB on an idle machine, several minutes under
  load.
