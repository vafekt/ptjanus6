#!/usr/bin/env python3
"""Minimal faithful model of an RFC 8781 PREF64-learning CLAT (what Android/clatd do).

It listens for Router Advertisements, reads the PREF64 option, and configures the host's
active NAT64 synthesis prefix + the route for it (via the RA's source) - exactly the trust a
464XLAT client places in the unauthenticated RA PREF64 option. A rogue RA therefore repoints
the client's synthesised IPv4-as-IPv6 traffic. It fabricates nothing: it only reacts to real
RAs it receives, and records the prefix it actually adopted.
"""
import sys, subprocess
from scapy.all import sniff
from scapy.layers.inet6 import ICMPv6ND_RA, ICMPv6NDOptPREF64, IPv6

IFACE = sys.argv[1] if len(sys.argv) > 1 else "eth1"
# RFC 8781 Prefix Length Code -> prefix length
PLC = {0: 96, 1: 64, 2: 56, 3: 48, 4: 40, 5: 32}

def handle(pkt):
    if not (pkt.haslayer(ICMPv6ND_RA) and pkt.haslayer(ICMPv6NDOptPREF64)):
        return
    o = pkt[ICMPv6NDOptPREF64]
    length = PLC.get(int(getattr(o, "plc", 0)), 96)
    prefix = getattr(o, "prefix", None)
    if prefix is None:
        return
    rasrc = pkt[IPv6].src
    with open("/tmp/active_pref64", "w") as fh:
        fh.write(f"{prefix}/{length} via {rasrc}")
    subprocess.run(["ip", "-6", "route", "replace", f"{prefix}/{length}", "via", rasrc, "dev", IFACE],
                   check=False)
    print(f"CLAT adopted PREF64 {prefix}/{length} via {rasrc}", flush=True)

print(f"clatsim listening on {IFACE}", flush=True)
sniff(iface=IFACE, prn=handle, store=0)
