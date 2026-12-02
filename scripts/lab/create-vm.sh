#!/usr/bin/env bash
# Creates the ccfv-ubuntu install VM (qemu:///system, NAT network 'default', SPICE on 127.0.0.1 only, discard=unmap).
set -euo pipefail
V=/srv/ccf/ccfv-vol/vm
ISO=/srv/ccf/ccfv-vol/iso/ubuntu-26.04.1-desktop-amd64.iso
qemu-img create -f qcow2 -o cluster_size=65536,lazy_refcounts=off $V/ccfv-ubuntu-base.qcow2 40G
virt-install --connect qemu:///system \
  --name ccfv-ubuntu --osinfo ubuntu25.10 \
  --memory 4096 --vcpus 4 --cpu host-passthrough \
  --disk path=$V/ccfv-ubuntu-base.qcow2,format=qcow2,bus=virtio,discard=unmap,cache=none \
  --cdrom "$ISO" \
  --network network=default,model=virtio \
  --graphics spice,listen=127.0.0.1 --video virtio \
  --channel spicevmc --noautoconsole --memballoon none
virsh -c qemu:///system dumpxml ccfv-ubuntu > ~/ccf-vol/lab/ccfv-ubuntu.install.xml
virsh -c qemu:///system domdisplay ccfv-ubuntu
