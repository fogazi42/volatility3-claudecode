#!/usr/bin/env bash
# truth.sh RUN [CHAIN_TOP] : copy ground truth read-only out of the frozen S-pre image chain.
# Default chain top = vm/ccfv-RUN.qcow2 (frozen by the S-pre external snapshot).
set -euo pipefail
RUN=${1:?run}; V=/srv/ccf/ccfv-vol/vm; TOP=${2:-$V/ccfv-$RUN.qcow2}
W=/srv/ccf/ccfv-vol/work/$RUN-spre.raw; OUT=/srv/ccf/ccfv-vol/evidence/$RUN/truth
mkdir -p "$OUT"; chmod 700 "$OUT"
qemu-img convert -U -O raw "$TOP" "$W"
OFF=$(sfdisk -J "$W" | python3 -c 'import json,sys; p=json.load(sys.stdin)["partitiontable"]; s=p.get("sectorsize",512); print(max(p["partitions"],key=lambda x:x["size"])["start"]*s)')
H="/home/ccfv"
for p in "$H/.claude" "$H/.claude.json" "$H/.bash_history" "$H/work" /var/log/journal /tmp; do
  /sbin/debugfs -R "rdump $p $OUT" "$W?offset=$OFF" 2>>"$OUT/../truth-debugfs.stderr" || true
done
/sbin/debugfs -R "ls -l $H/.claude" "$W?offset=$OFF" > "$OUT/../truth-ls-claude.txt" 2>&1 || true
find "$OUT" -type f -exec chmod 600 {} +
( cd "$OUT" && find . -type f -print0 | sort -z | xargs -0 sha256sum ) > "$OUT/../truth-SHA256SUMS"
chmod 600 "$OUT/../truth-"*
python3 ~/ccf-vol/lab/tools/acq.py hash "$RUN" "$OUT/../truth-SHA256SUMS" "truth manifest (debugfs rdump from $TOP at offset $OFF)"
rm -f "$W"
echo "- $(date -u +%FT%TZ) [truth] $RUN from $TOP: $(wc -l < "$OUT/../truth-SHA256SUMS") files; raw work copy deleted" >> ~/ccf-vol/LOG.md
