#!/usr/bin/env python3
"""Faithful NAIVE stateless RA-Guard (RFC 6105), userspace transparent bridge.

A naive guard decides by reading the ICMPv6 type at the FIXED offset right after the IPv6
header: it drops a frame iff the IPv6 base Next-Header is 58 (ICMPv6) AND that ICMPv6 type is
134 (Router Advertisement). It does NOT walk an extension-header chain and does NOT reassemble
fragments - exactly the RFC 7113 weakness. Every other frame is forwarded (fail-open), so an RA
hidden behind a DestOpt/HBH/Routing header (base NH != 58) or split across fragments slips
through. A libpcap `inbound` filter means we forward only frames arriving on a port, never the
copies we inject, so the bridge does not loop.

Usage: raguard.py <if_a> <if_b>   (if_a = router/attacker side, if_b = host side)
"""
import sys, threading
from scapy.all import sniff, sendp
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

IF_A, IF_B = sys.argv[1], sys.argv[2]

def is_plain_ra(pkt):
    ip = pkt.getlayer(IPv6)
    if ip is None or int(ip.nh) != 58:   # base Next-Header must be ICMPv6 at the fixed offset
        return False
    return getattr(ip.payload, "type", None) == 134   # Router Advertisement

def forwarder(src_if, dst_if):
    def handle(pkt):
        if Ether not in pkt:
            return
        if is_plain_ra(pkt):
            print(f"DROP plain-RA in:{src_if}", flush=True)
            return
        sendp(pkt, iface=dst_if, verbose=0)
    sniff(iface=src_if, filter="inbound and ip6", prn=handle, store=0)

print(f"raguard bridging {IF_A}<->{IF_B} (naive: drop base-NH=58 type=134 only)", flush=True)
t = threading.Thread(target=forwarder, args=(IF_A, IF_B), daemon=True)
t.start()
forwarder(IF_B, IF_A)
