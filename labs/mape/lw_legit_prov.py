#!/usr/bin/env python3
"""LEGIT lw4o6 (RFC 7596) provisioning server - the baseline the S46-rehome attacker must beat.

Independent lab code (does NOT import ptjanus6). A scripted reactive DHCPv6 server (scapy) that
answers a CE's Solicit with an Advertise (and Request/Information-Request with a Reply) carrying
an RFC 7598 OPTION_S46_CONT_LW (opt 96) holding:
    * one OPTION_S46_BR (opt 90) - the REAL lwAFTR the CE should tunnel to, and
    * one OPTION_S46_V4V6BIND (opt 92) - the subscriber's bound shared IPv4 + its B4 IPv6 prefix.
Preference 100, so the rogue server's Preference 255 is what beats it.

Usage: lw_legit_prov.py -i <iface> [--br 2001:db8:a::1] [--ce-v4 198.51.100.5]
       [--bind-prefix 2001:db8:ce00::] [--bind-prefix-len 40] [--preference 100]
"""
from __future__ import annotations

import argparse
import struct
from ipaddress import IPv4Address, IPv6Address, IPv6Network

from scapy.config import conf
from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.layers.dhcp6 import (
    DHCP6_Advertise, DHCP6_InfoRequest, DHCP6_Reply, DHCP6_Request, DHCP6_Solicit,
    DHCP6OptClientId, DHCP6OptIAAddress, DHCP6OptIA_NA, DHCP6OptPref, DHCP6OptServerId,
    DHCP6OptUnknown, DUID_LL,
)
from scapy.sendrecv import sendp, sniff

try:
    from scapy.layers.dhcp6 import DHCP6_Renew
except Exception:  # pragma: no cover
    DHCP6_Renew = None

OPTION_S46_BR = 90
OPTION_S46_V4V6BIND = 92
OPTION_S46_CONT_LW = 96
SERVER_PORT = 547
CLIENT_PORT = 546


def tlv(code: int, body: bytes) -> bytes:
    return struct.pack("!HH", code & 0xFFFF, len(body)) + body


def s46_br(addr: str) -> bytes:
    return tlv(OPTION_S46_BR, int(IPv6Address(addr)).to_bytes(16, "big"))


def s46_v4v6bind(ipv4: str, prefix: str, plen: int) -> bytes:
    nb = (plen + 7) // 8
    pfx = int(IPv6Network(f"{prefix}/{plen}", strict=False).network_address).to_bytes(16, "big")[:nb]
    body = int(IPv4Address(ipv4)).to_bytes(4, "big") + bytes([plen]) + pfx
    return tlv(OPTION_S46_V4V6BIND, body)


def iface_src(iface: str) -> str:
    import netifaces
    try:
        addrs = netifaces.ifaddresses(iface).get(netifaces.AF_INET6, [])
    except Exception:
        addrs = []
    ll = None
    for a in addrs:
        ip = a.get("addr", "").split("%")[0]
        if ip.startswith("fe80"):
            ll = ll or ip
        elif ip and ip != "::1":
            return ip
    return ll or "fe80::53"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-i", "--interface", required=True)
    ap.add_argument("--br", default="2001:db8:a::1", help="REAL lwAFTR / Border Relay IPv6")
    ap.add_argument("--ce-v4", default="198.51.100.5")
    ap.add_argument("--bind-prefix", default="2001:db8:ce00::")
    ap.add_argument("--bind-prefix-len", type=int, default=40)
    ap.add_argument("--preference", type=int, default=100)
    ap.add_argument("--offer", default="2001:db8:dead::ce")
    ap.add_argument("--timeout", type=float, default=0.0)
    args = ap.parse_args()

    conf.verb = 0
    src_ip = iface_src(args.interface)
    src_mac = conf.ifaces.dev_from_name(args.interface).mac

    def container() -> DHCP6OptUnknown:
        data = s46_br(args.br) + s46_v4v6bind(args.ce_v4, args.bind_prefix, args.bind_prefix_len)
        return DHCP6OptUnknown(optcode=OPTION_S46_CONT_LW, optlen=len(data), data=data)

    print(f"[legit-lw] lw4o6 provisioning server on {args.interface} src={src_ip} "
          f"BR={args.br} bind={args.ce_v4}@{args.bind_prefix}/{args.bind_prefix_len} "
          f"pref={args.preference}", flush=True)

    def reply_for(trigger):
        is_solicit = trigger.haslayer(DHCP6_Solicit)
        is_inforeq = trigger.haslayer(DHCP6_InfoRequest)
        is_reqlike = trigger.haslayer(DHCP6_Request) or (
            DHCP6_Renew is not None and trigger.haslayer(DHCP6_Renew))
        if not (is_solicit or is_inforeq or is_reqlike):
            return None
        msg = (trigger.getlayer(DHCP6_Solicit) or trigger.getlayer(DHCP6_Request)
               or trigger.getlayer(DHCP6_InfoRequest))
        if msg is None and DHCP6_Renew is not None:
            msg = trigger.getlayer(DHCP6_Renew)
        trid = getattr(msg, "trid", 0) if msg is not None else 0
        client_ip = trigger[IPv6].src if trigger.haslayer(IPv6) else "fe80::2"
        client_mac = trigger[Ether].src if trigger.haslayer(Ether) else "02:00:00:00:00:02"
        client_duid = (trigger[DHCP6OptClientId].duid
                       if trigger.haslayer(DHCP6OptClientId) else None)
        iaid = trigger[DHCP6OptIA_NA].iaid if trigger.haslayer(DHCP6OptIA_NA) else 0
        cls = DHCP6_Advertise if is_solicit else DHCP6_Reply
        payload = cls(trid=trid)
        payload /= DHCP6OptServerId(duid=DUID_LL(lladdr=src_mac))
        if client_duid is not None:
            payload /= DHCP6OptClientId(duid=client_duid)
        if not is_inforeq:
            payload /= DHCP6OptIA_NA(iaid=iaid, T1=200, T2=300,
                                     ianaopts=[DHCP6OptIAAddress(addr=args.offer,
                                                                 preflft=375, validlft=600)])
        payload /= DHCP6OptPref(prefval=args.preference)
        payload /= container()
        return (Ether(src=src_mac, dst=client_mac)
                / IPv6(src=src_ip, dst=client_ip)
                / UDP(sport=SERVER_PORT, dport=CLIENT_PORT) / payload)

    def handle(pkt):
        r = reply_for(pkt)
        if r is not None:
            sendp(r, iface=args.interface, verbose=0)
            mt = "Advertise" if r.haslayer(DHCP6_Advertise) else "Reply"
            print(f"[legit-lw] -> {mt} to {r[IPv6].dst} (BR={args.br}, pref={args.preference})",
                  flush=True)

    sniff(iface=args.interface, filter=f"udp and dst port {SERVER_PORT}",
          prn=handle, store=False,
          timeout=args.timeout if args.timeout and args.timeout > 0 else None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
