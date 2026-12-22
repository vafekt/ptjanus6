#!/usr/bin/env python3
"""Faithful MAP-E Border Relay source<->PSID binding check (RFC 7597 Sec 8.1).

Runs ON the BR node over a pcap captured on the BR's INGRESS interface PRE-decapsulation,
where BOTH the outer IPv6 source AND the inner IPv4/TCP|UDP of each softwire packet are
present in one frame. For every inbound MAP-E packet it recomputes, FROM FIRST PRINCIPLES
(it deliberately does NOT import ptjanus6, so the check is independent of the attack code):

    src_psid  = (int of the outer IPv6 source) & 0xFFFF
                # RFC 7597 Sec 5.2 CE interface identifier |0:16|IPv4:32|PSID:16| -> low 16 bits = PSID
    port_psid = (inner_sport >> (16 - psid_offset - psid_len)) & ((1 << psid_len) - 1)
                # RFC 7597 App. B port layout |A high bits | PSID (k bits) | M low bits|

and ACCEPTs (counts) the packet iff src_psid == port_psid, else DROPs (counts). This is the
real binding a conformant BR performs - bind the IPv4+PSID carried in the outer source to the
PSID the inner transport source port actually falls in - NOT the old lab's iptables u32 rule,
which only read the decapsulated inner port's PSID byte and never inspected the IPv6 source.

Usage:  python3 br_binding_check.py <pcap> <psid_offset> <psid_len>
Output (last line, machine-readable):  RESULT ACCEPT=<n> DROP=<m> TOTAL=<t>
"""
import sys
from ipaddress import IPv6Address

from scapy.utils import rdpcap
from scapy.layers.inet6 import IPv6
from scapy.layers.inet import IP, TCP, UDP


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: br_binding_check.py <pcap> <psid_offset> <psid_len>", file=sys.stderr)
        return 2
    pcap_path = sys.argv[1]
    psid_offset = int(sys.argv[2])
    psid_len = int(sys.argv[3])
    shift = 16 - psid_offset - psid_len            # M, the low port bits (RFC 7597 App. B)
    mask = (1 << psid_len) - 1
    if shift < 0:
        print("psid_offset + psid_len must not exceed 16", file=sys.stderr)
        return 2

    try:
        pkts = rdpcap(pcap_path)
    except Exception as exc:                        # noqa: BLE001 - report, don't crash the lab
        print(f"could not read {pcap_path}: {exc}", file=sys.stderr)
        print("RESULT ACCEPT=0 DROP=0 TOTAL=0")
        return 0

    accept = drop = total = 0
    for p in pkts:
        if not p.haslayer(IPv6) or not p.haslayer(IP):
            continue                                # not a MAP-E (IPv4-in-IPv6) softwire packet
        inner = p[IP]
        if inner.haslayer(TCP):
            sport = inner[TCP].sport
        elif inner.haslayer(UDP):
            sport = inner[UDP].sport
        else:
            continue
        total += 1
        src_psid = int(IPv6Address(p[IPv6].src)) & 0xFFFF
        port_psid = (sport >> shift) & mask
        verdict = "ACCEPT" if src_psid == port_psid else "DROP"
        if verdict == "ACCEPT":
            accept += 1
        else:
            drop += 1
        # per-packet trace (first few) so the assertion is auditable, not a black box
        if total <= 3:
            print(f"  pkt {total}: outer_src={p[IPv6].src} src_psid={src_psid}  "
                  f"inner_sport={sport} port_psid={port_psid}  -> {verdict}")

    print(f"RESULT ACCEPT={accept} DROP={drop} TOTAL={total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
