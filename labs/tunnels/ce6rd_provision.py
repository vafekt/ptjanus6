#!/usr/bin/env python3
"""6rd CE DHCPv4 provisioning client + kernel ``sit`` 6rd setup.

Independent lab code (does NOT import ptjanus6). Sends DHCPDISCOVER requesting option 212
(OPTION_6RD, RFC 5969), accepts the first DHCPOFFER carrying option 212, sends DHCPREQUEST
to complete the lease, parses OPTION_6RD from first principles, assigns the leased IPv4 on
eth1, and configures the kernel ``sitce0`` 6rd tunnel + default IPv6 route via ``::BR``.

Prints:  RESULT server=<v4> ipv4=<v4> br=<v4> v6=<v6>
Usage:   ce6rd_provision.py -i eth1 [--dev sitce0] [--window 5]
"""
from __future__ import annotations

import argparse
import random
import subprocess
import sys
import time
from ipaddress import IPv4Address, IPv6Address

from scapy.config import conf
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.sendrecv import AsyncSniffer, sendp

OPTION_6RD = 212
SERVER_PORT = 67
CLIENT_PORT = 68


def dhcp_opt(pkt, key):
    aliases = {key}
    if key == OPTION_6RD:
        aliases.add("option-6rd")
    for opt in pkt[DHCP].options:
        if isinstance(opt, tuple) and opt[0] in aliases:
            return opt[1]
    return None


def parse_sixrd(body: bytes) -> dict:
    if len(body) < 22:
        raise ValueError(f"OPTION_6RD too short: {len(body)}")
    masklen = body[0]
    plen = body[1]
    pfx = str(IPv6Address(body[2:18]))
    br = str(IPv4Address(body[18:22]))
    return {"masklen": masklen, "plen": plen, "prefix": pfx, "br": br}


def derive_6rd_addr(prefix: str, plen: int, masklen: int, ipv4: str) -> str:
    pfx_int = int(IPv6Address(prefix))
    v4_int = int(IPv4Address(ipv4))
    suffix_bits = 32 - masklen
    v4_suffix = v4_int & ((1 << suffix_bits) - 1) if suffix_bits > 0 else 0
    shift = 128 - plen - suffix_bits
    ce_prefix = pfx_int | (v4_suffix << shift)
    return str(IPv6Address(ce_prefix | 1))


def run(cmd, quiet=False):
    subprocess.run(cmd, check=False, stderr=subprocess.DEVNULL if quiet else None)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-i", "--interface", required=True)
    ap.add_argument("--dev", default="sitce0")
    ap.add_argument("--window", type=float, default=4.0)
    args = ap.parse_args()

    conf.verb = 0
    mac = conf.ifaces.dev_from_name(args.interface).mac
    mac_bytes = bytes.fromhex(mac.replace(":", ""))
    xid = random.randint(0x10000000, 0x7FFFFFFF)

    offers: list[dict] = []
    acks: list[dict] = []

    def on_pkt(pkt):
        if not pkt.haslayer(DHCP) or not pkt.haslayer(BOOTP):
            return
        if pkt[BOOTP].op != 2 or pkt[BOOTP].xid != xid:
            return
        mt = dhcp_opt(pkt, "message-type")
        raw6rd = dhcp_opt(pkt, OPTION_6RD)
        if not isinstance(raw6rd, (bytes, bytearray)) or len(raw6rd) < 22:
            return
        parsed = parse_sixrd(bytes(raw6rd))
        srv = dhcp_opt(pkt, "server_id") or pkt[BOOTP].siaddr or pkt[IP].src
        if isinstance(srv, bytes):
            srv = srv.decode(errors="ignore")
        rec = {
            "mt": mt,
            "yiaddr": pkt[BOOTP].yiaddr,
            "server": str(srv),
            "sixrd": parsed,
        }
        if mt == 2:
            offers.append(rec)
            print(
                f"[ce6rd] OFFER from {rec['server']} yiaddr={rec['yiaddr']} "
                f"BR={parsed['br']} pfx={parsed['prefix']}/{parsed['plen']}",
                flush=True,
            )
        elif mt == 5:
            acks.append(rec)
            print(
                f"[ce6rd] ACK from {rec['server']} yiaddr={rec['yiaddr']} "
                f"BR={parsed['br']}",
                flush=True,
            )

    sniffer = AsyncSniffer(
        iface=args.interface,
        filter=f"udp and dst port {CLIENT_PORT}",
        prn=on_pkt,
        store=False,
    )
    sniffer.start()
    time.sleep(0.3)

    discover = (
        Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=CLIENT_PORT, dport=SERVER_PORT)
        / BOOTP(op=1, xid=xid, chaddr=mac_bytes)
        / DHCP(options=[("message-type", 1), ("param_req_list", [1, 3, OPTION_6RD]), "end"])
    )
    sendp(discover, iface=args.interface, verbose=0)

    deadline = time.time() + args.window
    while not offers and time.time() < deadline:
        time.sleep(0.1)

    if not offers:
        sniffer.stop()
        print("RESULT server=none ipv4=none br=none v6=none")
        return 1

    chosen = offers[0]
    request = (
        Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=CLIENT_PORT, dport=SERVER_PORT)
        / BOOTP(op=1, xid=xid, chaddr=mac_bytes)
        / DHCP(
            options=[
                ("message-type", 3),
                ("requested_addr", chosen["yiaddr"]),
                ("server_id", chosen["server"]),
                ("param_req_list", [1, 3, OPTION_6RD]),
                "end",
            ]
        )
    )
    sendp(request, iface=args.interface, verbose=0)

    ack_deadline = time.time() + 2.5
    while not acks and time.time() < ack_deadline:
        time.sleep(0.1)
    sniffer.stop()

    final = acks[0] if acks else chosen
    v4 = final["yiaddr"]
    s = final["sixrd"]
    v6 = derive_6rd_addr(s["prefix"], s["plen"], s["masklen"], v4)

    run(["ip", "tunnel", "del", args.dev], quiet=True)
    run(["ip", "addr", "replace", f"{v4}/24", "dev", args.interface])
    run(["ip", "tunnel", "add", args.dev, "mode", "sit", "local", v4, "ttl", "64"])
    run([
        "ip", "tunnel", "6rd", "dev", args.dev,
        "6rd-prefix", f"{s['prefix']}/{s['plen']}",
        "6rd-relay_prefix", "0.0.0.0/0",
    ])
    run(["ip", "-6", "addr", "add", f"{v6}/{s['plen']}", "dev", args.dev])
    run(["ip", "link", "set", args.dev, "up"])
    run(["ip", "-6", "route", "replace", "default", "via", f"::{s['br']}", "dev", args.dev])

    print(f"RESULT server={final['server']} ipv4={v4} br={s['br']} v6={v6}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
