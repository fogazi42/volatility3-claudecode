#!/usr/bin/env python3
"""Host-side acquisition for ccfv-ubuntu, no root and no in-guest agent.

  acq.py dump RUN LABEL          QMP dump-guest-memory (ELF, paging=false) into evidence/RUN/RUN-LABEL.elf
  acq.py pcap-start RUN          QEMU filter-dump on the guest netdev -> evidence/RUN/RUN-host.pcap
  acq.py pcap-stop RUN
  acq.py hash RUN FILE ACTION    sha256 + custody row + chmod 600 for an existing evidence file
  acq.py snap RUN LABEL          external disk-only snapshot (crash-consistent) -> vm/ccfv-RUN-LABEL.qcow2 overlay
Every artefact is hashed on creation and gets a row in evidence/custody.csv.
"""

import csv, datetime as dt, hashlib, json, os, subprocess, sys, time

DOM = os.environ.get("CCFV_DOM", "ccfv-ubuntu")
ROOT = "/srv/ccf/ccfv-vol"
EVID = f"{ROOT}/evidence"
CUSTODY = f"{EVID}/custody.csv"
LOG = os.path.expanduser("~/ccf-vol/LOG.md")
OPERATOR = "claude-code(host, as bassel)"


def utc():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def qmp(obj, pass_fd=None):
    cmd = ["virsh", "-c", "qemu:///system", "qemu-monitor-command", DOM]
    kw = {}
    if pass_fd is not None:
        cmd += ["--pass-fds", str(pass_fd)]
        kw["pass_fds"] = (pass_fd,)
    cmd.append(json.dumps(obj))
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode or '"error"' in r.stdout:
        raise SystemExit(f"QMP failed: {obj['execute']}: {r.stdout.strip()} {r.stderr.strip()}")
    return json.loads(r.stdout)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 22), b""):
            h.update(b)
    return h.hexdigest()


def custody(run, action, path):
    if os.stat(path).st_uid == os.getuid():
        os.chmod(path, 0o600)
    else:  # e.g. libvirt-owned read-only backing image: record its mode instead
        action += f" [owner uid {os.stat(path).st_uid}, mode {oct(os.stat(path).st_mode & 0o777)}]"
    digest, size = sha256(path), os.path.getsize(path)
    with open(CUSTODY, "a", newline="") as f:
        csv.writer(f).writerow([utc(), run, action, path, digest, size, OPERATOR])
    log(f"custody {run} {action} {path} sha256={digest} size={size}")
    print(digest, size, path)
    return digest


def log(msg):
    with open(LOG, "a") as f:
        f.write(f"- {utc()} [acq] {msg}\n")


def rundir(run):
    d = f"{EVID}/{run}"
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def dump(run, label):
    path = f"{rundir(run)}/{run}-{label}.elf"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        qmp({"execute": "getfd", "arguments": {"fdname": "ccfvdump"}}, pass_fd=fd)
    finally:
        os.close(fd)
    t0 = utc()
    qmp(
        {
            "execute": "dump-guest-memory",
            "arguments": {"paging": False, "protocol": "fd:ccfvdump", "format": "elf"},
        }
    )
    t1 = utc()
    log(
        f"dump {run} {label}: QMP dump-guest-memory paging=false format=elf (guest paused during dump) start={t0} end={t1}"
    )
    custody(run, f"memdump {label} start={t0} end={t1}", path)


PCAP_PORT = 47011


def pcap_start(run):
    """Host-side capture without root: QEMU filter-mirror (queue=all, vnet_hdr_support) on hostnet0
    -> chardev socket client -> pcaprecv.py on 127.0.0.1 -> evidence/RUN/RUN-host.pcap."""
    out = f"{rundir(run)}/{run}-host.pcap"
    logf = open(f"{rundir(run)}/{run}-pcaprecv.log", "ab")
    subprocess.Popen(
        [
            sys.executable,
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "pcaprecv.py"),
            str(PCAP_PORT),
            out,
        ],
        stdout=logf,
        stderr=logf,
        start_new_session=True,
    )
    time.sleep(1)
    qmp(
        {
            "execute": "chardev-add",
            "arguments": {
                "id": "ccfvmir",
                "backend": {
                    "type": "socket",
                    "data": {
                        "addr": {"type": "inet", "data": {"host": "127.0.0.1", "port": str(PCAP_PORT)}},
                        "server": False,
                    },
                },
            },
        }
    )
    qmp(
        {
            "execute": "object-add",
            "arguments": {
                "qom-type": "filter-mirror",
                "id": "ccfvpcap",
                "netdev": "hostnet0",
                "queue": "all",
                "outdev": "ccfvmir",
                "vnet_hdr_support": True,
            },
        }
    )
    log(
        f"pcap-start {run} -> {out} (QEMU filter-mirror hostnet0 queue=all -> tcp 127.0.0.1:{PCAP_PORT} -> pcaprecv.py; start={utc()})"
    )


def pcap_stop(run):
    qmp({"execute": "object-del", "arguments": {"id": "ccfvpcap"}})
    qmp({"execute": "chardev-remove", "arguments": {"id": "ccfvmir"}})
    time.sleep(2)
    custody(run, f"pcap stop={utc()}", f"{rundir(run)}/{run}-host.pcap")


def snap(run, label):
    ov = f"{ROOT}/vm/ccfv-{run}-{label}.qcow2"
    t0 = utc()
    # first disk = system disk (vda on the Linux VM, sda on the Windows VM); CD-ROMs and other disks are left alone
    out = subprocess.run(
        ["virsh", "-c", "qemu:///system", "domblklist", DOM, "--details"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    rows = [line.split() for line in out[2:] if line.split()]
    disks = [r[2] for r in rows if r[1] == "disk"]
    specs = [f"{disks[0]},snapshot=external,file={ov}"] + [
        f"{r[2]},snapshot=no" for r in rows if r[2] != disks[0]
    ]
    cmd = [
        "virsh",
        "-c",
        "qemu:///system",
        "snapshot-create-as",
        DOM,
        f"ccfv-{run}-{label}",
        "--disk-only",
        "--atomic",
        "--no-metadata",
    ]
    for s in specs:
        cmd += ["--diskspec", s]
    subprocess.run(cmd, check=True)
    log(
        f"snap {run} {label}: external disk-only snapshot at {t0}; frozen image = previous top overlay; new top {ov}"
    )


if __name__ == "__main__":
    a = sys.argv[1:]
    {
        "dump": lambda: dump(a[1], a[2]),
        "pcap-start": lambda: pcap_start(a[1]),
        "pcap-stop": lambda: pcap_stop(a[1]),
        "hash": lambda: custody(a[1], a[3], a[2]),
        "snap": lambda: snap(a[1], a[2]),
    }.get(a[0] if a else "", lambda: sys.exit(__doc__))()
