#!/usr/bin/env python3
"""DS-Lite B4: provision via DHCPv6, learn the AFTR name (RFC 6334 opt 64), resolve it, and
build the ipip6 softwire to it. Independent lab code (does NOT import ptjanus6).

Flow (RFC 6334 Sec 5 + RFC 8415 Sec 18.2.1/18.2.9):
  1. Multicast a Solicit (ClientId + IA_NA + an ORO asking for OPTION_AFTR_NAME).
  2. Collect Advertises for a short window. Each advertising server carries a Preference and
     its AFTR name. Select the server with the highest Preference - a Preference of 255 is
     selected immediately (RFC 8415 Sec 18.2.9). THIS is the lever the rogue server flips.
  3. Resolve the selected AFTR FQDN (via the system resolver / /etc/hosts) to an IPv6 address.
  4. Build the B4's ipip6 softwire with `remote` = that address.

Prints a machine-readable last line:  RESULT aftr_name=<fqdn> aftr_addr=<v6> tunnel=<dev>
On failure prints:                    RESULT aftr_name=<none> aftr_addr=<none> tunnel=<none>

Usage:  b4_provision.py -i <iface> --local <b4 v6> [--dev dslite0] [--window 4]
"""
from __future__ import annotations

import argparse
import socket
import subprocess
import sys

from scapy.config import conf
from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.layers.dhcp6 import (
    DHCP6_Advertise,
    DHCP6_Solicit,
    DHCP6OptClientId,
    DHCP6OptIA_NA,
    DHCP6OptOptReq,
    DHCP6OptPref,
    DHCP6OptServerId,
    DHCP6OptUnknown,
    DUID_LL,
)
from scapy.sendrecv import AsyncSniffer, sendp

OPTION_AFTR_NAME = 64
ALL_DHCP = "ff02::1:2"
SERVER_PORT = 547
CLIENT_PORT = 546


def decode_fqdn(data: bytes) -> str:
    labels, i = [], 0
    while i < len(data):
        n = data[i]
        i += 1
        if n == 0:
            break
        labels.append(data[i:i + n].decode("ascii", "replace"))
        i += n
    return ".".join(labels)


def link_local(iface: str) -> str:
    import netifaces
    for a in netifaces.ifaddresses(iface).get(netifaces.AF_INET6, []):
        ip = a.get("addr", "").split("%")[0]
        if ip.startswith("fe80"):
            return ip
    return "fe80::2"


def run(cmd: list[str], quiet: bool = False) -> None:
    subprocess.run(cmd, check=False,
                   stderr=subprocess.DEVNULL if quiet else None)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-i", "--interface", required=True)
    ap.add_argument("--local", required=True, help="B4's own IPv6 (softwire local / outer src)")
    ap.add_argument("--dev", default="dslite0")
    ap.add_argument("--window", type=float, default=4.0, help="seconds to collect Advertises")
    args = ap.parse_args()

    conf.verb = 0
    mac = conf.ifaces.dev_from_name(args.interface).mac
    src = link_local(args.interface)
    duid = DUID_LL(lladdr=mac)

    solicit = (Ether(src=mac, dst="33:33:00:01:00:02")
               / IPv6(src=src, dst=ALL_DHCP, hlim=1)
               / UDP(sport=CLIENT_PORT, dport=SERVER_PORT)
               / DHCP6_Solicit(trid=0xb4b4b4)
               / DHCP6OptClientId(duid=duid)
               / DHCP6OptIA_NA(iaid=0x0b040b04)
               / DHCP6OptOptReq(reqopts=[OPTION_AFTR_NAME]))

    # servers keyed by ServerId duid -> (preference, aftr_name)
    seen: dict[bytes, tuple[int, str]] = {}

    def collect(pkt):
        if not pkt.haslayer(DHCP6_Advertise):
            return
        pref = pkt[DHCP6OptPref].prefval if pkt.haslayer(DHCP6OptPref) else 0
        sid = bytes(pkt[DHCP6OptServerId].duid) if pkt.haslayer(DHCP6OptServerId) else b""
        name = None
        opt = pkt.getlayer(DHCP6OptUnknown)
        while opt is not None:
            if getattr(opt, "optcode", None) == OPTION_AFTR_NAME:
                name = decode_fqdn(bytes(opt.data))
                break
            opt = opt.payload.getlayer(DHCP6OptUnknown)
        if name is not None:
            seen[sid] = (pref, name)
            print(f"[b4] Advertise: pref={pref} aftr-name={name!r} "
                  f"serverid={sid.hex()}", flush=True)

    print(f"[b4] soliciting on {args.interface} (src={src}) ...", flush=True)
    # Start the sniffer BEFORE sending so the (fast) Advertise is not missed in a send/recv race.
    sniffer = AsyncSniffer(iface=args.interface, filter=f"udp and dst port {CLIENT_PORT}",
                           prn=collect, store=False)
    sniffer.start()
    import time as _t
    _t.sleep(0.3)
    sendp(solicit, iface=args.interface, verbose=0)
    _t.sleep(args.window)
    sniffer.stop()

    if not seen:
        print("[b4] no usable Advertise with an AFTR name received", flush=True)
        print("RESULT aftr_name=none aftr_addr=none tunnel=none")
        return 1

    # RFC 8415 18.2.9: highest preference wins (255 is an immediate pick).
    best_pref, best_name = max(seen.values(), key=lambda v: v[0])
    print(f"[b4] selected AFTR name={best_name!r} (preference {best_pref})", flush=True)

    try:
        info = socket.getaddrinfo(best_name, None, socket.AF_INET6)
        aftr_addr = info[0][4][0]
    except Exception as exc:  # noqa: BLE001
        print(f"[b4] could not resolve {best_name!r}: {exc}", flush=True)
        print(f"RESULT aftr_name={best_name} aftr_addr=none tunnel=none")
        return 1
    print(f"[b4] resolved {best_name} -> {aftr_addr}", flush=True)

    # (Re)build the ipip6 softwire with remote = the learned AFTR address.
    run(["ip", "-6", "tunnel", "del", args.dev], quiet=True)
    run(["ip", "-6", "tunnel", "add", args.dev, "mode", "ipip6",
         "remote", aftr_addr, "local", args.local, "dev", args.interface, "encaplimit", "none"])
    run(["ip", "addr", "add", "192.0.0.2/29", "dev", args.dev])
    run(["ip", "addr", "add", "192.168.1.100/32", "dev", args.dev])
    run(["ip", "link", "set", args.dev, "up"])
    run(["ip", "route", "replace", "203.0.113.0/24", "dev", args.dev])
    print(f"[b4] built softwire {args.dev} remote {aftr_addr} local {args.local}", flush=True)

    print(f"RESULT aftr_name={best_name} aftr_addr={aftr_addr} tunnel={args.dev}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
