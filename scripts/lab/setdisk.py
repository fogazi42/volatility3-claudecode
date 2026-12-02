#!/usr/bin/env python3
"""setdisk.py OVERLAY : point vda of ccfv-ubuntu at OVERLAY and drop any stale <backingStore>
(left behind by external snapshots), so libvirt re-probes the real chain (overlay -> base)."""
import subprocess
import sys
import xml.etree.ElementTree as ET

C = ["virsh", "-c", "qemu:///system"]
ov = sys.argv[1]
xml = subprocess.run(C + ["dumpxml", "ccfv-ubuntu", "--inactive", "--security-info"], check=True,
                     capture_output=True, text=True).stdout
root = ET.fromstring(xml)
for disk in root.iter("disk"):
    tgt = disk.find("target")
    if disk.get("device") == "disk" and tgt is not None and tgt.get("dev") == "vda":
        disk.find("source").set("file", ov)
        for bs in disk.findall("backingStore"):
            disk.remove(bs)
        drv = disk.find("driver")
        drv.set("discard", "unmap")
        drv.set("cache", "none")
out = "/srv/ccf/ccfv-vol/work/ccfv-ubuntu.define.xml"
ET.ElementTree(root).write(out)
subprocess.run(C + ["define", out], check=True, capture_output=True)
print("defined with", ov)
