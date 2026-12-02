# Lab automation used for the validation (not needed to use the plugins)

Host-side, no root, no agent in the guest. Paths are those of the study host (`/srv/ccf/ccfv-vol`, `~/ccf-vol`);
adapt before reuse. No evidence, secrets or credentials are in this repository.

| Script | Purpose |
|---|---|
| `create-vm.sh` | libvirt guest (4 GiB, virtio, discard=unmap, NAT network, SPICE on 127.0.0.1) |
| `revert.sh RUN` + `setdisk.py` | fresh qcow2 overlay on the frozen baseline; strips stale `<backingStore>`; starts paused, attaches pcap, resumes |
| `acq.py dump RUN LABEL` | memory dump via QMP `dump-guest-memory` through a passed fd (file owned by the analyst, 0600), sha256 + chain-of-custody row |
| `acq.py pcap-start/stop RUN` + `pcaprecv.py` | host-side pcap without root: QEMU `filter-mirror` -> TCP 127.0.0.1 -> pcap writer |
| `acq.py snap RUN post` | crash-consistent external disk snapshot (ground truth source) |
| `truth.sh`, `postrun.sh` | read-only ground-truth copy and swap extraction with debugfs (no mount) |
| `vin.py` | host virtual keyboard/mouse (QMP input-send-event) and screenshots - how all guest input was produced |
| `score.py` | byte-exact scorer (frozen copy; see VALIDATION in docs) |
| `rawscan.py`, `markerctx.py` | marker/control counts (ASCII + UTF-16LE) and hit-context classes, counts only |
| `stockvol.sh` | stock Volatility battery with env-value redaction |
| `stracesum.py` | redacted strace extracts (R3 mechanism) |
| `pcverify.py` | proves the folio-aware page-cache rebuild byte-exact against ground truth |
| `RUNSHEET-*.md` | the run sheet followed in every run |
