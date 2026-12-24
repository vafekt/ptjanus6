#!/usr/bin/env python3
"""Destination UDP receiver: bind :80, record datagrams for <secs>, print whether the victim's
marker arrived. A reassembled victim datagram => the marker is received; a collision that makes
the kernel drop the reassembly => it is not. Reports the real count, fabricates nothing."""
import socket, sys, time
SECS = float(sys.argv[1]) if len(sys.argv) > 1 else 5.0
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 80))
s.settimeout(0.3)
end = time.time() + SECS
hits = 0
while time.time() < end:
    try:
        data, _ = s.recvfrom(4096)
        if b"VICTIM-PAYLOAD" in data:
            hits += 1
    except socket.timeout:
        pass
print(f"VICTIM_RX {hits}", flush=True)
