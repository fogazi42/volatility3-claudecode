#!/usr/bin/env python3
"""pcaprecv.py PORT OUT.pcap : receive QEMU filter-mirror frames (vnet_hdr_support=on) on
127.0.0.1:PORT and write a classic libpcap file (LINKTYPE_ETHERNET, microsecond host timestamps).

Frame format (QEMU 8.2.2 net/filter-mirror.c, _filter_send):
  uint32 BE  size            (bytes of the buffer that follows, including any vnet header)
  uint32 BE  vnet_hdr_len    (only with vnet_hdr_support=on)
  size bytes buffer          (vnet header of vnet_hdr_len bytes, then the Ethernet frame)
The file is created O_EXCL with mode 0600 and flushed after every packet.
"""

import os
import socket
import struct
import sys
import time


def recvn(c, n):
    b = bytearray()
    while len(b) < n:
        chunk = c.recv(n - len(b))
        if not chunk:
            return None
        b += chunk
    return bytes(b)


def main():
    port, out = int(sys.argv[1]), sys.argv[2]
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    f = os.fdopen(fd, "wb", buffering=0)
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(1)
    print(f"listening 127.0.0.1:{port}", flush=True)
    c, _ = s.accept()
    s.close()
    n = 0
    while True:
        h = recvn(c, 8)
        if h is None:
            break
        size, vlen = struct.unpack(">II", h)
        buf = recvn(c, size)
        if buf is None:
            break
        t = time.time()
        pkt = buf[vlen:]
        f.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(pkt), len(pkt)) + pkt)
        n += 1
    f.close()
    print(f"closed after {n} packets", flush=True)


if __name__ == "__main__":
    main()
