#!/usr/bin/env python3
"""Send one (or N) lw4o6 4in6 softwire frame(s) with a chosen outer IPv6 source, inner IPv4
source and inner TCP source port - the knob the A+P validator checks. Used by the lw4o6
driver for in-PSID (accepted) vs out-of-PSID (dropped) probes and the cross-subscriber test.
Sends raw on the wire (scapy); fabricates no result - the server-side capture decides."""
import argparse
from scapy.all import Ether, IPv6, IP, TCP, sendp

p = argparse.ArgumentParser()
p.add_argument("-i", "--iface", default="eth1")
p.add_argument("--dst-mac", required=True)
p.add_argument("--outer-src", required=True)
p.add_argument("--aftr", default="2001:db8:a::1")
p.add_argument("--inner-src", default="198.51.100.5")
p.add_argument("--inner-dst", default="203.0.113.1")
p.add_argument("--sport", type=int, required=True)
p.add_argument("--dport", type=int, default=80)
p.add_argument("--count", type=int, default=1)
a = p.parse_args()

pkt = (Ether(dst=a.dst_mac)
       / IPv6(src=a.outer_src, dst=a.aftr)
       / IP(src=a.inner_src, dst=a.inner_dst)
       / TCP(sport=a.sport, dport=a.dport, flags="S"))
sendp(pkt, iface=a.iface, count=a.count, verbose=0)
