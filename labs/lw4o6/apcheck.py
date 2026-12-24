#!/usr/bin/env python3
"""Install the lwAFTR A+P binding validator (RFC 7596 Sec 6.2) with iptables.

Each subscriber softwire (tunnel lwaftrN, keyed on the outer IPv6 source) is bound to the
shared IPv4 198.51.100.5 and ONE Port-Set ID. On the decapsulated inner packets arriving
from that tunnel, only a source port inside the subscriber's PSID set (RFC 7597 App. B GMA,
A=6 offset, k=8) is permitted; anything else (wrong inner IPv4, or a port outside the
allocation) is DROPPED. This is exactly the per-subscriber validation DS-Lite lacks.

PSID port math (verified against ptjanus6.core.wire.map_psid_port): with A=6, k=8 the
allowed ports for PSID p are { (a<<10) | (p<<2) | m : a in 1..63, m in 0..3 } (252 ports;
the well-known range a=0 is excluded).
"""
import subprocess
BOUND_V4 = "198.51.100.5"

def psid_ports(psid):
    return [(a << 10) | (psid << 2) | m for a in range(1, 64) for m in range(4)]

def chunks(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i+n]

def sh(*args):
    subprocess.run(list(args), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def install(tun, psid):
    chain = "APCHK_" + tun
    sh("iptables", "-N", chain)
    sh("iptables", "-F", chain)
    for proto in ("tcp", "udp"):
        for ch in chunks(psid_ports(psid), 15):
            sh("iptables", "-A", chain, "-s", BOUND_V4, "-p", proto,
               "-m", "multiport", "--sports", ",".join(map(str, ch)), "-j", "RETURN")
    # bound IPv4 but a source port OUTSIDE the subscriber's PSID allocation -> drop
    sh("iptables", "-A", chain, "-s", BOUND_V4, "-j", "DROP")
    # any other inner source on this subscriber's tunnel (wrong binding) -> drop
    sh("iptables", "-A", chain, "-j", "DROP")
    # hook the per-tunnel chain into FORWARD (idempotent: delete then add)
    sh("iptables", "-D", "FORWARD", "-i", tun, "-j", chain)
    sh("iptables", "-A", "FORWARD", "-i", tun, "-j", chain)

if __name__ == "__main__":
    install("lwaftr0", 5)   # lwb4 subscriber, PSID 5
    install("lwaftr1", 6)   # victim subscriber (shares 198.51.100.5), PSID 6
    print("A+P validator installed: lwaftr0=PSID5 lwaftr1=PSID6 bound_v4=" + BOUND_V4)
