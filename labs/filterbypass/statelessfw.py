#!/usr/bin/env python3
"""Faithful model of a STATELESS L4 ACL router (the deployment RFC 7112 warns about).

A hardware stateless ACL matches L4 fields on the fragment that carries them and does NOT
reassemble. We reproduce that exactly: kernel forwarding is OFF; this script bridges eth1->eth2
packet by packet, with no reassembly, dropping a packet iff it can SEE "tcp dport <P>" in that
packet. A tiny first fragment (Destination-Options only) carries no L4 header, so the ACL fails
open on it and forwards the whole fragment set; the SERVER then reassembles -> the SYN arrives
(RFC 7112 bypass). An ordinary SYN carries the L4 header and is dropped.

Usage: statelessfw.py <in_iface> <out_iface> <server_ipv6> <server_mac> <dport>
It fabricates nothing: it only forwards or drops real frames it sees.
"""
import sys
from scapy.all import sniff, sendp, Ether
from scapy.layers.inet6 import IPv6
from scapy.layers.inet import TCP

IN, OUT, SRV, SMAC, DPORT = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
out_src = None
try:
    from scapy.all import get_if_hwaddr
    out_src = get_if_hwaddr(OUT)
except Exception:
    out_src = "02:00:00:00:00:02"

def handle(pkt):
    if not pkt.haslayer(IPv6):
        return
    ip6 = pkt[IPv6]
    if ip6.dst != SRV:
        return
    # stateless L4 ACL: drop ONLY if the L4 header is visible in THIS packet (no reassembly)
    if pkt.haslayer(TCP) and pkt[TCP].dport == DPORT:
        print(f"ACL DROP tcp/{DPORT} (L4 visible) from {ip6.src}", flush=True)
        return
    # otherwise fail open and forward toward the server (models a stateless device)
    try:
        sendp(Ether(src=out_src, dst=SMAC) / ip6, iface=OUT, verbose=0)
        print(f"FWD nxt={ip6.nh} src={ip6.src}", flush=True)
    except Exception as e:
        print(f"FWD-ERR {e!r}", flush=True)

print(f"stateless-fw {IN}->{OUT} drop tcp/{DPORT} to {SRV} (fail-open on fragments)", flush=True)
sniff(iface=IN, filter="ip6", prn=handle, store=0)
