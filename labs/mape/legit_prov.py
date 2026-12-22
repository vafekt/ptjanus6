#!/usr/bin/env python3
"""LEGIT MAP-E provisioning server (the baseline the S46-spoof attacker has to beat).

Independent lab code - deliberately does NOT import ptjanus6. A small reactive DHCPv6 server
(scapy) that answers a CE's Solicit with an Advertise (and Request/Information-Request with a
Reply) carrying an RFC 7598 OPTION_S46_CONT_MAPE (opt 94) that holds:
    * one OPTION_S46_RULE (opt 89) - the real Basic Mapping Rule (IPv4 prefix, IPv6 prefix,
      EA-length) with an embedded OPTION_S46_PORTPARAMS (opt 93: offset/PSID-len/PSID), and
    * one OPTION_S46_BR (opt 90) - the REAL Border Relay the CE should tunnel to.
kea-dhcp6 can carry these via custom `option-def`s, but nesting the S46 container and encoding
the packed prefixes by hand through kea's config is brittle; a scripted responder gives exact
control of the wire format and of the Preference value (the lever the attack flips to 255), so
we use the scripted route here and say so in the lab notes.

Usage:  legit_prov.py -i <iface> [--br 2001:db8:a::1] [--preference 100]
"""
from __future__ import annotations

import argparse
import struct
from ipaddress import IPv4Network, IPv6Address, IPv6Network

from scapy.config import conf
from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.layers.dhcp6 import (
    DHCP6_Advertise,
    DHCP6_InfoRequest,
    DHCP6_Reply,
    DHCP6_Request,
    DHCP6_Solicit,
    DHCP6OptClientId,
    DHCP6OptIAAddress,
    DHCP6OptIA_NA,
    DHCP6OptPref,
    DHCP6OptServerId,
    DHCP6OptUnknown,
    DUID_LL,
)
from scapy.sendrecv import sendp, sniff

try:
    from scapy.layers.dhcp6 import DHCP6_Renew
except Exception:  # pragma: no cover
    DHCP6_Renew = None

OPTION_S46_RULE = 89
OPTION_S46_BR = 90
OPTION_S46_PORTPARAMS = 93
OPTION_S46_CONT_MAPE = 94
SERVER_PORT = 547
CLIENT_PORT = 546


def tlv(code: int, body: bytes) -> bytes:
    return struct.pack("!HH", code & 0xFFFF, len(body)) + body


def prefix_bytes(prefix: str, plen: int) -> bytes:
    net = IPv6Network(prefix, strict=False)
    return int(net.network_address).to_bytes(16, "big")[: (plen + 7) // 8]


def portparams(psid: int, psid_len: int, offset: int) -> bytes:
    field = (psid << (16 - psid_len)) & 0xFFFF if psid_len else 0
    return tlv(OPTION_S46_PORTPARAMS, struct.pack("!BBH", offset, psid_len, field))


def s46_rule(ipv4_prefix: str, v4len: int, ipv6_prefix: str, v6len: int, ea_len: int,
             pp: bytes) -> bytes:
    v4 = int(IPv4Network(f"{ipv4_prefix}/{v4len}", strict=False).network_address)
    body = (struct.pack("!BBB", 0, ea_len, v4len) + v4.to_bytes(4, "big")
            + bytes([v6len]) + prefix_bytes(ipv6_prefix, v6len) + pp)
    return tlv(OPTION_S46_RULE, body)


def s46_br(addr: str) -> bytes:
    return tlv(OPTION_S46_BR, int(IPv6Address(addr)).to_bytes(16, "big"))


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
    ap.add_argument("--br", default="2001:db8:a::1", help="REAL Border Relay IPv6")
    ap.add_argument("--rule-ipv6", default="2001:db8:ce00::")
    ap.add_argument("--rule-ipv6-len", type=int, default=40)
    ap.add_argument("--rule-ipv4", default="198.51.100.0")
    ap.add_argument("--rule-ipv4-len", type=int, default=24)
    ap.add_argument("--ea-len", type=int, default=16)
    ap.add_argument("--psid", type=int, default=5)
    ap.add_argument("--psid-len", type=int, default=8)
    ap.add_argument("--psid-offset", type=int, default=6)
    ap.add_argument("--preference", type=int, default=100)
    ap.add_argument("--offer", default="2001:db8:dead::ce")
    ap.add_argument("--timeout", type=float, default=0.0)
    args = ap.parse_args()

    conf.verb = 0
    src_ip = iface_src(args.interface)
    src_mac = conf.ifaces.dev_from_name(args.interface).mac

    def container() -> DHCP6OptUnknown:
        pp = portparams(args.psid, args.psid_len, args.psid_offset)
        rule = s46_rule(args.rule_ipv4, args.rule_ipv4_len, args.rule_ipv6,
                        args.rule_ipv6_len, args.ea_len, pp)
        data = rule + s46_br(args.br)
        return DHCP6OptUnknown(optcode=OPTION_S46_CONT_MAPE, optlen=len(data), data=data)

    print(f"[legit] MAP-E provisioning server on {args.interface} src={src_ip} "
          f"BR={args.br} rule={args.rule_ipv6}/{args.rule_ipv6_len} pref={args.preference}",
          flush=True)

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
            print(f"[legit] -> {mt} to {r[IPv6].dst} (BR={args.br}, pref={args.preference})",
                  flush=True)

    sniff(iface=args.interface, filter=f"udp and dst port {SERVER_PORT}",
          prn=handle, store=False,
          timeout=args.timeout if args.timeout and args.timeout > 0 else None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
