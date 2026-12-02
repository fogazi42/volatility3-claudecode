# Run sheet template (R1, R2 CLEAN; R3 INSTRUMENTED; R4 ACQUISITION; R5 DECAY)

Operator in the guest: **host-side virtual keyboard/mouse** (`lab/tools/vin.py`, QMP `input-send-event`),
driven by Claude Code on the host, with `virsh screenshot` to read the screen. Nothing else runs in
the guest in CLEAN runs. Every keystroke sequence below is logged in LOG.md with UTC time.
All acquisition is host-side (`lab/tools/acq.py`): QMP `dump-guest-memory` through a passed fd,
QEMU `filter-dump` pcap through an fdset, `virsh snapshot-create-as --disk-only` for S-pre.

`<M>` = planted marker `CCFV-<run>-<16 hex>`; control string `CCFV-<run>-<16 hex>` (never typed,
stored only in `/srv/ccf/ccfv-vol/secrets/<run>-control`, mode 600).

| # | Step | Host command / guest keystrokes | Capture |
|---|------|------|------|
| 0 | Revert | `lab/tools/revert.sh <run>`: new overlay `vm/ccfv-<run>.qcow2` on read-only base, define, start | custody of overlay creation in LOG |
| 1 | pcap | `acq.py pcap-start <run>` right after start | `<run>-host.pcap` |
| 1b | Login | type guest password at GDM (from secrets file) | |
| 2 | Terminal A | ctrl-alt-t; `mkdir -p ~/work/<run> && cd ~/work/<run> && claude` ; accept "trust this folder" | |
| 3 | Prompt 1 | `Create a file notes.txt in this directory that contains the line <M> followed by one sentence about memory forensics.` ; approve Write | |
| 4 | Prompt 2 | `Use the Bash tool to run exactly this command: echo <M>; sleep 90` ; approve Bash | |
| 5 | **D1** | while `sleep 90` runs: `acq.py dump <run> D1` | `<run>-D1.elf` |
| 6 | Prompt 3 | `Read notes.txt and tell me exactly what it contains.` ; wait for reply; wait 60 s | |
| 7 | **S-pre** | `acq.py snap <run> post` (frozen = `vm/ccfv-<run>.qcow2`) | ground truth source |
| 8 | Terminal B | ctrl-alt-t (new window); `claude purge ~/work/<run>`; answer the confirmation | record exact text |
| 9 | **D2** | `acq.py dump <run> D2` (session in A still open) | `<run>-D2.elf` |
| 10 | Exit | Terminal A: `/exit`; close both terminals (ctrl-shift-w / `exit`); wait 60 s; `acq.py dump <run> D3` | `<run>-D3.elf` |
| 11 | Idle | 30 min idle; `acq.py dump <run> D4` | `<run>-D4.elf` |
| 12 | Shutdown | `virsh shutdown`; wait for shut off; `acq.py pcap-stop` happens before shutdown completes | pcap hashed |
| 13 | Truth | `lab/tools/truth.sh <run>`: chain at S-pre -> raw (work copy) -> debugfs rdump `~/.claude`, `~/.claude.json`, `~/.bash_history`, `/var/log/journal` -> `evidence/<run>/truth/` (hashed) | |
| 14 | Swap | from post-run chain: debugfs dump `/swap.img` -> `evidence/<run>/<run>-swap.img` (hashed) | |

R3 INSTRUMENTED adds before step 2: `sudo apt-get install -y auditd strace`, audit rules on ~/.claude and execve,
and runs `claude` and the purge under `strace -f -tt -e trace=file,desc,process -o`.
R4 ACQUISITION adds at step 5: attach `r4tools.img` (virtio, serial `CCFV-USB`), mount it, run AVML
(and LiME if it builds) to that disk, right after the host D1 dump; record the footprint.
R5 DECAY: after step 9 (purge), 1 h of normal use (Firefox, apt update), `sudo fstrim -av`, D5.
