#!/usr/bin/env python3
"""LEGIT 6rd DHCPv4 provisioning server (baseline for tunnels-6rd-provision-spoof).

Independent lab code - deliberately does NOT import ptjanus6. Listens on the shared L2
segment for client DHCPv4 (UDP 67) and replies to DHCPDISCOVER/DHCPREQUEST with DHCPOFFER/
DHCPACK carrying RFC 5969 OPTION_6RD (option 212) pointing at the REAL 6rd Border Relay.

Note on DHCPv4 race model: unlike DHCPv6 (which carries an explicit Preference option),
DHCPv4 selection per RFC 2131 is first-acceptable-OFFER-wins. Passing ``--delay 0.5`` in
the attack phase models a relayed/remote ISP DHCPv4 server while keeping it live alongside
the local rogue server.

Usage:  legit_prov_6rd.py -i eth1 [--br 198.51.100.2] [--delay 0.0] [--timeout 25]
"""
from __future__ import annotations

import argparse
import struct
import time
from ipaddress import IPv4Address, IPv6Network

from scapy.config import conf
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.sendrecv import sendp, sniff

OPTION_6RD = 212
SERVER_PORT = 67
CLIENT_PORT = 68
MT_DISCOVER, MT_OFFER, MT_REQUEST, MT_ACK = 1, 2, 3, 5


def pack_sixrd(masklen: int, plen: int, prefix: str, br: str) -> bytes:
    pfx = int(IPv6Network(prefix, strict=False).network_address).to_bytes(16, "big")
    return struct.pack("!BB", masklen, plen) + pfx + IPv4Address(br).packed


def msgtype(pkt) -> int | None:
    if not pkt.haslayer(DHCP):
        return None
    for opt in pkt[DHCP].options:
        if isinstance(opt, tuple) and opt[0] == "message-type":
            return int(opt[1])
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-i", "--interface", required=True)
    ap.add_argument("--server-ip", default="198.51.100.53")
    ap.add_argument("--offer", default="198.51.100.50")
    ap.add_argument("--netmask", default="255.255.255.0")
    ap.add_argument("--router", default="198.51.100.2")
    ap.add_argument("--br", default="198.51.100.2")
    ap.add_argument("--sixrd-prefix", default="2001:6d::")
    ap.add_argument("--sixrd-prefixlen", type=int, default=32)
    ap.add_argument("--ipv4-masklen", type=int, default=0)
    ap.add_argument("--delay", type=float, default=0.0)
    ap.add_argument("--timeout", type=float, default=0.0)
    args = ap.parse_args()

    conf.verb = 0
    src_mac = conf.ifaces.dev_from_name(args.interface).mac
    opt_6rd = pack_sixrd(args.ipv4_masklen, args.sixrd_prefixlen, args.sixrd_prefix, args.br)

    print(
        f"[legit-6rd] listening on {args.interface} srv={args.server_ip} "
        f"BR={args.br} pfx={args.sixrd_prefix}/{args.sixrd_prefixlen} delay={args.delay}s",
        flush=True,
    )

    def handle(pkt):
        mt = msgtype(pkt)
        if mt == MT_DISCOVER:
            reply_mt = MT_OFFER
        elif mt == MT_REQUEST:
            reply_mt = MT_ACK
        else:
            return
        if not pkt.haslayer(BOOTP):
            return
        if args.delay > 0:
            time.sleep(args.delay)
        bootp = pkt[BOOTP]
        client_mac = pkt[Ether].src if pkt.haslayer(Ether) else "ff:ff:ff:ff:ff:ff"
        opts = [
            ("message-type", reply_mt),
            ("server_id", args.server_ip),
            ("lease_time", 3600),
            ("subnet_mask", args.netmask),
            ("router", args.router),
            (OPTION_6RD, opt_6rd),
            "end",
        ]
        reply = (
            Ether(src=src_mac, dst=client_mac)
            / IP(src=args.server_ip, dst="255.255.255.255")
            / UDP(sport=SERVER_PORT, dport=CLIENT_PORT)
            / BOOTP(
                op=2,
                xid=bootp.xid,
                yiaddr=args.offer,
                siaddr=args.server_ip,
                chaddr=bootp.chaddr,
            )
            / DHCP(options=opts)
        )
        sendp(reply, iface=args.interface, verbose=0)
        name = "OFFER" if reply_mt == MT_OFFER else "ACK"
        print(f"[legit-6rd] -> {name} offer={args.offer} BR={args.br}", flush=True)

    sniff(
        iface=args.interface,
        filter=f"udp and dst port {SERVER_PORT}",
        prn=handle,
        store=False,
        timeout=args.timeout if args.timeout and args.timeout > 0 else None,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
