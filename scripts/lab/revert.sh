#!/usr/bin/env bash
# revert.sh RUN : fresh overlay on the read-only clean-baseline image,
# start PAUSED, attach host-side pcap (QEMU filter-dump), resume.
set -euo pipefail
RUN=${1:?run}; V=/srv/ccf/ccfv-vol/vm; BASE=$V/ccfv-ubuntu-base.qcow2; OV=$V/ccfv-$RUN.qcow2
C="virsh -c qemu:///system"
[[ "$($C domstate ccfv-ubuntu)" == "shut off" ]] || { echo "domain not shut off"; exit 1; }
[[ -e $OV ]] && { echo "$OV exists (run already started?)"; exit 1; }
qemu-img create -q -f qcow2 -F qcow2 -b "$BASE" -u "$OV" 40G
chmod 0640 "$OV"
python3 ~/ccf-vol/lab/tools/setdisk.py "$OV"
$C dumpxml ccfv-ubuntu --inactive > ~/ccf-vol/lab/ccfv-ubuntu.$RUN.xml
$C start --paused ccfv-ubuntu
python3 ~/ccf-vol/lab/tools/acq.py pcap-start "$RUN"
$C resume ccfv-ubuntu
echo "- $(date -u +%FT%TZ) [revert] $RUN: overlay $OV (backing $BASE sha256 a893d3be...), started paused, pcap attached, resumed. XML lab/ccfv-ubuntu.$RUN.xml" >> ~/ccf-vol/LOG.md
