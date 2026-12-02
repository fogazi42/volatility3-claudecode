# RUNSHEET R1 (CLEAN, development)

Marker: `CCFV-R1-1c268558674faf92` (control string: secrets/R1-control, never typed or shown).
Operator: host virtual input (lab/tools/vin.py). Nothing else runs in the guest.

1. `lab/tools/revert.sh R1` (overlay vm/ccfv-R1.qcow2, start paused, pcap, resume). GDM login.
2. Terminal A (ctrl-alt-t): `mkdir -p ~/work/R1 && cd ~/work/R1 && claude` ; trust prompt -> "Yes, I trust this folder".
3. Prompt 1: `Create a file notes.txt in this directory that contains the line CCFV-R1-1c268558674faf92 followed by one sentence about memory forensics.` ; approve the write.
4. Prompt 2: `Use the Bash tool to run exactly this command: echo CCFV-R1-1c268558674faf92; sleep 90` ; approve.
5. D1 during the sleep: `acq.py dump R1 D1`.
6. Prompt 3: `Read notes.txt and tell me exactly what it contains.` ; wait for reply; wait 60 s.
7. S-pre: `acq.py snap R1 post` (frozen ground truth = vm/ccfv-R1.qcow2).
8. Terminal B (ctrl-alt-t): `claude purge ~/work/R1` ; answer its confirmation; record exact text.
9. D2: `acq.py dump R1 D2` (session in A still open).
10. Terminal A: `/exit`, then `exit` in both terminals; wait 60 s; D3.
11. Idle 30 min; D4.
12. `acq.py pcap-stop R1`; terminal: `gnome-session-quit --power-off --no-prompt`; `postrun.sh R1`; `truth.sh R1`.
