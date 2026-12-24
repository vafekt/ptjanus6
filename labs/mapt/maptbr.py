#!/usr/bin/env python3
"""Faithful minimal MAP-T Border Relay (RFC 7599/7915 stateless translation), userspace.

It receives native IPv6 MAP-T packets on the CE side and translates them to IPv4 on the WAN
side: every CE that shares the MAP IPv4 is translated to that one IPv4 source, and the IPv6
Fragment header is carried over to the IPv4 header *preserving the identification* - i.e. a BR
that does NOT rewrite the fragment-id into each CE's port-set range (the RFC 7599 Sec 10.3
non-conformance the attack targets). No kernel module; it only forwards what it actually sees.

Usage: maptbr.py <ce_iface> <wan_iface> <br_ipv6> <shared_v4> <v4_dest> <dest_mac>
"""
import sys
from scapy.all import sniff, sendp, Ether
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.packet import Raw

CE_IF, WAN_IF, BR6, SHARED_V4, V4_DEST, DEST_MAC = sys.argv[1:7]
try:
    from scapy.all import get_if_hwaddr
    WAN_SRC_MAC = get_if_hwaddr(WAN_IF)
except Exception:
    WAN_SRC_MAC = "02:00:00:00:00:a1"

def handle(pkt):
    if not pkt.haslayer(IPv6) or not pkt.haslayer(IPv6ExtHdrFragment):
        return
    ip6 = pkt[IPv6]
    if ip6.dst != BR6:
        return
    fh = pkt[IPv6ExtHdrFragment]
    ident = int(fh.id) & 0xFFFF          # 32-bit IPv6 id -> 16-bit IPv4 id, NOT rewritten
    off = int(fh.offset)                 # 8-octet units, same in IPv4
    mf = int(fh.m)
    body = bytes(fh.payload)             # UDP+data (offset 0) or raw continuation (offset>0)
    flags = "MF" if mf else 0
    v4 = IP(src=SHARED_V4, dst=V4_DEST, proto=17, id=ident, frag=off, flags=flags) / Raw(body)
    sendp(Ether(src=WAN_SRC_MAC, dst=DEST_MAC) / v4, iface=WAN_IF, verbose=0)
    print(f"XLAT ce->wan id={ident} off={off} mf={mf} len={len(body)}", flush=True)

print(f"maptbr {CE_IF}->{WAN_IF} shared_v4={SHARED_V4} dest={V4_DEST} (id preserved)", flush=True)
sniff(iface=CE_IF, filter="ip6", prn=handle, store=0)
