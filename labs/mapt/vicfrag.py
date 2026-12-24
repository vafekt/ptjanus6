#!/usr/bin/env python3
"""Victim CE: send a legitimate 2-fragment UDP datagram via its IPv6 MAP address to the BR.

Its fragment identification sits in the VICTIM's own PSID range (RFC 7599 Sec 10.3) - the same
value the attacker forges - so after the BR translates both CEs to the shared IPv4, the two
datagrams collide on (IPv4 src, id). Marker payload lets the destination tell the victim's
datagram apart. Uses ptjanus6.core.wire for the exact MAP math (no fabrication of the id).
"""
import sys
from scapy.all import sendp, Ether
from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.packet import Raw
from ptjanus6.core import wire

BR6, IFACE, DSTMAC = sys.argv[1], sys.argv[2], sys.argv[3]
PREFIX = "2001:db8:ce00::/40"; V4 = "198.51.100.5"
VICTIM, PLEN, OFF = 6, 8, 6
vid = wire.map_psid_port(VICTIM, PLEN, OFF) & 0xFFFF
src = wire.map_ce_address(PREFIX, V4, VICTIM)
sport = wire.map_psid_port(VICTIM, PLEN, OFF)

udp = bytes(UDP(sport=sport, dport=80) / Raw(b"VICTIM-PAYLOAD!!" + b"X" * 8))  # 8 + 24 = 32 bytes
f1 = IPv6(src=src, dst=BR6) / IPv6ExtHdrFragment(id=vid, offset=0, m=1, nh=17) / Raw(udp[:16])
f2 = IPv6(src=src, dst=BR6) / IPv6ExtHdrFragment(id=vid, offset=2, m=0, nh=17) / Raw(udp[16:])
sendp([Ether(dst=DSTMAC) / f1, Ether(dst=DSTMAC) / f2], iface=IFACE, verbose=0)
print(f"victim sent 2-frag UDP datagram id={vid} src={src}", flush=True)
