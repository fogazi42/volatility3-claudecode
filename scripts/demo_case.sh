#!/usr/bin/env bash
# demo_case.sh DUMP [SYMBOLS_DIR] : answer the four case questions for one memory image.
#   Who ran the agent? What was it asked? What did it do / run? When was it purged?
# Runs stock linux.bash plus the claudecode plugins; all output is redacted by the plugins.
set -euo pipefail
DUMP=${1:?usage: demo_case.sh DUMP [SYMBOLS_DIR]}
SYM=${2:-symbols}
HERE=$(cd "$(dirname "$0")/.." && pwd)
VOL="vol -q -s $SYM -p $HERE/plugins -f $DUMP"
hdr() { printf '\n=== %s ===\n' "$1"; }
hdr "WHO   - linux.claudecode.Sessions";          $VOL linux.claudecode.Sessions | tail -n +3 | cut -f1-10
hdr "ASKED - linux.claudecode.Prompts --physical"; $VOL linux.claudecode.Prompts --physical | tail -n +3
hdr "RAN   - linux.claudecode.Commands --physical"; $VOL linux.claudecode.Commands --physical | tail -n +3
hdr "DID   - linux.claudecode.Transcript (tool results)"
$VOL linux.claudecode.Transcript --physical --pagecache | tail -n +3 | awk -F'\t' 'NR==1 || $2 ~ /tool_result|tool_use/'
hdr "WHEN  - linux.bash (purge and start commands)"; $VOL linux.bash | grep -E "CommandTime|claude" || true
