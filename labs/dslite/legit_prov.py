#!/usr/bin/env python3
"""LEGIT DS-Lite provisioning server (the baseline the attacker has to beat).

Independent lab code - deliberately does NOT import ptjanus6, so the "legit" side of the
provisioning plane is implemented from first principles. It is a small reactive DHCPv6
server (scapy) that answers a B4's Solicit with an Advertise and its Request /
Information-Request with a Reply, carrying an RFC 6334 OPTION_AFTR_NAME (opt 64) that names
the REAL AFTR. kea-dhcp6 can emit opt 64 via a custom `option-def`, but encoding an RFC 1035
FQDN through kea's config is fiddly and version-sensitive; a scripted responder gives exact
control over the wire format and over the Preference value (the lever the attack flips to
255), so we use the scripted route here and say so in the lab notes.

Usage:  legit_prov.py -i <iface> [--aftr-name aftr.real.example] [--preference 100]
                       [--offer 2001:db8:dead::b4]
"""
from __future__ import annotations

import argparse
import struct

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

OPTION_AFTR_NAME = 64          # RFC 6334
SERVER_PORT = 547
CLIENT_PORT = 546


def fqdn_labels(name: str) -> bytes:
    """RFC 1035 length-prefixed labels: aftr.real.example -> \\x04aftr\\x04real\\x07example\\x00."""
    out = bytearray()
    for label in name.rstrip(".").split("."):
        b = label.encode("ascii")
        if len(b) > 63:
            raise ValueError(f"label too long: {label!r}")
        out += bytes([len(b)]) + b
    out += b"\x00"
    return bytes(out)


def aftr_name_option(name: str) -> DHCP6OptUnknown:
    """RFC 6334 OPTION_AFTR_NAME (64), FQDN body, carried in the generic option container."""
    return DHCP6OptUnknown(optcode=OPTION_AFTR_NAME, optlen=len(fqdn_labels(name)),
                           data=fqdn_labels(name))


def iface_src(iface: str) -> str:
    """Prefer a global/ULA address on the iface; fall back to its link-local."""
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
    ap.add_argument("--aftr-name", default="aftr.real.example")
    ap.add_argument("--preference", type=int, default=100)
    ap.add_argument("--offer", default="2001:db8:dead::b4")
    ap.add_argument("--timeout", type=float, default=0.0)
    args = ap.parse_args()

    conf.verb = 0
    src_ip = iface_src(args.interface)
    src_mac = Ether().src if False else conf.ifaces.dev_from_name(args.interface).mac
    print(f"[legit] DS-Lite provisioning server on {args.interface} "
          f"src={src_ip} aftr-name={args.aftr_name!r} pref={args.preference}", flush=True)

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
        payload /= aftr_name_option(args.aftr_name)
        return (Ether(src=src_mac, dst=client_mac)
                / IPv6(src=src_ip, dst=client_ip)
                / UDP(sport=SERVER_PORT, dport=CLIENT_PORT) / payload)

    def handle(pkt):
        r = reply_for(pkt)
        if r is not None:
            sendp(r, iface=args.interface, verbose=0)
            mt = ("Advertise" if r.haslayer(DHCP6_Advertise) else "Reply")
            print(f"[legit] -> {mt} to {r[IPv6].dst} (aftr-name={args.aftr_name}, "
                  f"pref={args.preference})", flush=True)

    sniff(iface=args.interface, filter=f"udp and dst port {SERVER_PORT}",
          prn=handle, store=False,
          timeout=args.timeout if args.timeout and args.timeout > 0 else None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
