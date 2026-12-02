#!/usr/bin/env bash
# postrun.sh RUN [TOP] : after shutdown - hash the run's top overlay(s) and extract the guest swap file.
set -euo pipefail
RUN=${1:?run}; V=/srv/ccf/ccfv-vol/vm; TOP=${2:-$(virsh -c qemu:///system domblklist ccfv-ubuntu | awk '$1=="vda"{print $2}')}
E=/srv/ccf/ccfv-vol/evidence/$RUN; W=/srv/ccf/ccfv-vol/work/$RUN-post.raw
[[ "$(virsh -c qemu:///system domstate ccfv-ubuntu)" == "shut off" ]] || { echo "not shut off"; exit 1; }
for f in $(qemu-img info --backing-chain -U "$TOP" | awk '/^image:/{print $2}'); do
  [[ $f == *ccfv-ubuntu-base.qcow2 ]] && continue
  python3 ~/ccf-vol/lab/tools/acq.py hash "$RUN" "$f" "disk overlay (post-run chain member)"
done
qemu-img convert -U -O raw "$TOP" "$W"
OFF=$(sfdisk -J "$W" | python3 -c 'import json,sys; p=json.load(sys.stdin)["partitiontable"]; print(max(p["partitions"],key=lambda x:x["size"])["start"]*p.get("sectorsize",512))')
/sbin/debugfs -R "dump -p /swap.img $E/$RUN-swap.img" "$W?offset=$OFF" 2>>"$E/$RUN-debugfs.stderr"
python3 ~/ccf-vol/lab/tools/acq.py hash "$RUN" "$E/$RUN-swap.img" "swap file /swap.img extracted by debugfs from post-run chain $TOP (partition offset $OFF)"
sfdisk -d "$W" > "$E/$RUN-partitions.txt"; chmod 600 "$E/$RUN-partitions.txt" "$E/$RUN-debugfs.stderr"
rm -f "$W"
echo "- $(date -u +%FT%TZ) [postrun] $RUN: overlays hashed, swap extracted, raw work copy deleted" >> ~/ccf-vol/LOG.md
