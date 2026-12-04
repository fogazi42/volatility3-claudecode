#!/usr/bin/env bash
# demo_case.sh IMAGE [SYMBOLS_DIR]      (SYMBOLS_DIR: Linux images only; the plugins detect the OS)
# Answers the case questions for one memory image, in this order:
#   WHO ran Claude Code, what did the person TYPE, what did Claude RUN and WRITE, which FILES are left.
# All output is redacted by the plugins.
set -euo pipefail
IMG=${1:?usage: demo_case.sh IMAGE [SYMBOLS_DIR]}
HERE=$(cd "$(dirname "$0")/.." && pwd)
VOL="vol -q ${2:+-s $2} -p $HERE/plugins -f $IMG"
P=claudecode
hdr() { printf '\n=== %s ===\n' "$1"; }
hdr "WHO   - $P.Sessions"
$VOL $P.Sessions | tail -n +3 | cut -f1-9
hdr "TYPED - $P.Prompts --physical (rows the person typed)"
$VOL $P.Prompts --physical | tail -n +3 | awk -F'\t' 'NR==1 || $4=="yes"' | cut -f1,3,5,6,10
hdr "RAN   - $P.Commands --physical"
$VOL $P.Commands --physical | tail -n +3 | cut -f1,2,3,7,8,10
hdr "WROTE - $P.Prompts --physical (Write/Edit tool calls)"
$VOL $P.Prompts --physical | tail -n +3 | awk -F'\t' '$10 ~ /^\[(Write|Edit|MultiEdit|NotebookEdit)\]/' | cut -f10 | cut -c1-300
hdr "FILES - $P.Files (what survives claude purge)"
$VOL $P.Files | tail -n +3 | awk -F'\t' 'NR==1 || $1 !~ /claude-other|config-backup/' | cut -f1-4
