#!/usr/bin/env bash
# stockvol.sh RUN DUMPLABEL... : run the stock Volatility 3 battery (Phase 3A) on dumps; raw outputs go to
# evidence/RUN/stockvol (600); results/A-memory/RUN gets copies only for plugins that cannot hold secrets,
# plus a redacted envars. Each output is hashed into results/A-memory/RUN/RECEIPTS.txt.
set -uo pipefail
RUN=$1; shift
E=/srv/ccf/ccfv-vol/evidence/$RUN/stockvol; R=~/ccf-vol/results/A-memory/$RUN; mkdir -p "$E" "$R"; chmod 700 "$E"
VOL="$HOME/ccf-vol/venv/bin/vol -q -s $HOME/ccf-vol/symbols"
for L in "$@"; do
  D=/srv/ccf/ccfv-vol/evidence/$RUN/$RUN-$L.elf
  CPID=$($VOL -f "$D" linux.pslist 2>/dev/null | awk -F'\t' '$5=="claude"{print $2}' | head -1)
  for P in linux.pslist linux.pstree linux.psaux linux.bash linux.sockstat linux.malfind linux.elfs linux.lsof linux.proc.Maps linux.envars; do
    ARGS=""; case $P in linux.elfs|linux.lsof|linux.proc.Maps|linux.envars|linux.malfind) [ -n "$CPID" ] && ARGS="--pid $CPID";; esac
    /usr/bin/time -f "%e s %M KB" $VOL -f "$D" $P $ARGS > "$E/$L.$P.txt" 2> "$E/$L.$P.err"; chmod 600 "$E/$L.$P".*
    n=$(grep -cE 'sk-ant-|Bearer ' "$E/$L.$P.txt")
    if [ "$P" != linux.envars ] && [ "$n" = 0 ]; then cp "$E/$L.$P.txt" "$R/$L.$P.txt"; fi
    echo -e "$L\t$P\tclaude_pid=$CPID\tsecret_pattern_lines=$n\t$(tail -1 "$E/$L.$P.err")" >> "$R/summary.tsv"
  done
  python3 - "$E/$L.linux.envars.txt" "$R/$L.linux.envars.redacted.txt" <<'PY'
import hashlib,re,sys
out=[]
for line in open(sys.argv[1],encoding="utf-8",errors="replace"):
    f=line.rstrip("\n").split("\t")
    if len(f)>=5 and re.search(r"(TOKEN|KEY|SECRET|PASS|COOKIE|AUTH)",f[3],re.I):
        f[4]="[REDACTED:env:"+hashlib.sha256(f[4].encode()).hexdigest()[:12]+"]"
    out.append("\t".join(f))
open(sys.argv[2],"w").write("\n".join(out)+"\n")
PY
done
(cd "$R" && sha256sum *.txt summary.tsv > RECEIPTS.txt)
