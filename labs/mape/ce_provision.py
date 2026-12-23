#!/usr/bin/env python3
"""MAP-E CE: provision via DHCPv6, parse the RFC 7598 S46 container, derive its MAP config,
and build the ip6tnl softwire to the Border Relay it was told to use. Independent lab code
(does NOT import ptjanus6 - the RFC 7597 Sec 5.2 CE-address algorithm is reimplemented here;
the reference in ptjanus6/core/wire.py:map_ce_address was read, not imported).

Flow (RFC 7598 + RFC 7597 Sec 5 + RFC 8415 Sec 18.2.9):
  1. Multicast a Solicit (ClientId + IA_NA + an ORO asking for OPTION_S46_CONT_MAPE).
  2. Collect Advertises; each carries a Preference and an S46 container (rule + BR). Select the
     highest-Preference server - 255 is an immediate pick (the lever the rogue server flips).
  3. From the selected rule + an assigned EA value, derive: this CE's shared IPv4, its PSID,
     and its MAP CE IPv6 address (|rule-prefix | 0:16 | IPv4:32 | PSID:16|).
  4. Build the ip6tnl softwire with local = the CE MAP address, remote = the BR from the
     container - so a forged BR steers every encapsulated IPv4 packet to the attacker.

Prints:  RESULT br=<v6> ce_map=<v6> ipv4=<v4> psid=<n> tunnel=<dev>
Usage:   ce_provision.py -i <iface> [--ea 0x0505] [--dev mapce0] [--window 5]
"""
from __future__ import annotations

import argparse
import struct
import subprocess
import sys
import time
from ipaddress import IPv4Address, IPv6Address, IPv6Network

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

OPTION_S46_RULE = 89
OPTION_S46_BR = 90
OPTION_S46_PORTPARAMS = 93
OPTION_S46_CONT_MAPE = 94
ALL_DHCP = "ff02::1:2"
SERVER_PORT = 547
CLIENT_PORT = 546


def parse_tlvs(data: bytes):
    """Yield (code, body) for a concatenation of RFC 7598 option TLVs (code2|len2|body)."""
    i = 0
    while i + 4 <= len(data):
        code, ln = struct.unpack("!HH", data[i:i + 4])
        i += 4
        yield code, data[i:i + ln]
        i += ln


def parse_container(data: bytes) -> dict:
    """Parse an OPTION_S46_CONT_MAPE body into {br, rule:{...}}."""
    out: dict = {"br": None, "rule": None}
    for code, body in parse_tlvs(data):
        if code == OPTION_S46_BR and len(body) >= 16:
            out["br"] = str(IPv6Address(int.from_bytes(body[:16], "big")))
        elif code == OPTION_S46_RULE:
            _flags, ea_len, v4len = body[0], body[1], body[2]
            v4 = IPv4Address(int.from_bytes(body[3:7], "big"))
            v6len = body[7]
            nb = (v6len + 7) // 8
            v6 = body[8:8 + nb]
            v6_full = int.from_bytes(v6 + b"\x00" * (16 - len(v6)), "big")
            rule = {"ea_len": ea_len, "v4len": v4len, "v4": str(v4),
                    "v6len": v6len, "v6prefix": str(IPv6Address(v6_full)),
                    "offset": 6, "psid_len": 0, "psid": 0}
            # embedded portparams (opt 93) trails the prefix
            rest = body[8 + nb:]
            for c2, b2 in parse_tlvs(rest):
                if c2 == OPTION_S46_PORTPARAMS and len(b2) >= 4:
                    rule["offset"], rule["psid_len"] = b2[0], b2[1]
                    field = int.from_bytes(b2[2:4], "big")
                    rule["psid"] = (field >> (16 - rule["psid_len"])) & ((1 << rule["psid_len"]) - 1) \
                        if rule["psid_len"] else 0
            out["rule"] = rule
    return out


def ce_map_address(rule_prefix: str, ipv4: str, psid: int) -> str:
    """RFC 7597 Sec 5.2 CE IPv6: rule-prefix high 64 bits | IID |0:16|IPv4:32|PSID:16|.
    Reimplemented here (not imported) so the CE is independent of the attack code."""
    net = IPv6Network(f"{rule_prefix}/64", strict=False)
    iid = (int(IPv4Address(ipv4)) << 16) | (psid & 0xFFFF)
    high = int(net.network_address) & (((1 << 64) - 1) << 64)
    return str(IPv6Address(high | iid))


def link_local(iface: str) -> str:
    import netifaces
    for a in netifaces.ifaddresses(iface).get(netifaces.AF_INET6, []):
        ip = a.get("addr", "").split("%")[0]
        if ip.startswith("fe80"):
            return ip
    return "fe80::2"


def run(cmd, quiet=False):
    subprocess.run(cmd, check=False, stderr=subprocess.DEVNULL if quiet else None)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-i", "--interface", required=True)
    ap.add_argument("--ea", default="0x0505",
                    help="assigned EA-bits value (emulates the delegated-prefix EA field)")
    ap.add_argument("--dev", default="mapce0")
    ap.add_argument("--window", type=float, default=5.0)
    args = ap.parse_args()

    conf.verb = 0
    mac = conf.ifaces.dev_from_name(args.interface).mac
    src = link_local(args.interface)
    duid = DUID_LL(lladdr=mac)
    ea = int(args.ea, 0)

    solicit = (Ether(src=mac, dst="33:33:00:01:00:02")
               / IPv6(src=src, dst=ALL_DHCP, hlim=1)
               / UDP(sport=CLIENT_PORT, dport=SERVER_PORT)
               / DHCP6_Solicit(trid=0xcecece)
               / DHCP6OptClientId(duid=duid)
               / DHCP6OptIA_NA(iaid=0x0C0E0C0E)
               / DHCP6OptOptReq(reqopts=[OPTION_S46_CONT_MAPE]))

    seen: dict[bytes, tuple[int, dict]] = {}

    def collect(pkt):
        if not pkt.haslayer(DHCP6_Advertise):
            return
        pref = pkt[DHCP6OptPref].prefval if pkt.haslayer(DHCP6OptPref) else 0
        sid = bytes(pkt[DHCP6OptServerId].duid) if pkt.haslayer(DHCP6OptServerId) else b""
        opt = pkt.getlayer(DHCP6OptUnknown)
        while opt is not None:
            if getattr(opt, "optcode", None) == OPTION_S46_CONT_MAPE:
                c = parse_container(bytes(opt.data))
                if c["br"] and c["rule"]:
                    seen[sid] = (pref, c)
                    print(f"[ce] Advertise: pref={pref} BR={c['br']} "
                          f"rule={c['rule']['v6prefix']}/{c['rule']['v6len']} "
                          f"v4={c['rule']['v4']}/{c['rule']['v4len']} "
                          f"psid_len={c['rule']['psid_len']} serverid={sid.hex()}", flush=True)
                break
            opt = opt.payload.getlayer(DHCP6OptUnknown)

    print(f"[ce] soliciting on {args.interface} (src={src}) ...", flush=True)
    sniffer = AsyncSniffer(iface=args.interface, filter=f"udp and dst port {CLIENT_PORT}",
                           prn=collect, store=False)
    sniffer.start()
    time.sleep(0.3)
    sendp(solicit, iface=args.interface, verbose=0)
    time.sleep(args.window)
    sniffer.stop()

    if not seen:
        print("[ce] no usable Advertise with an S46 container received", flush=True)
        print("RESULT br=none ce_map=none ipv4=none psid=none tunnel=none")
        return 1

    best_pref, c = max(seen.values(), key=lambda v: v[0])
    rule = c["rule"]
    br = c["br"]
    print(f"[ce] selected BR={br} (preference {best_pref})", flush=True)

    # Derive IPv4 + PSID from the assigned EA-bits per the rule (RFC 7597 Sec 5):
    #   EA = [IPv4 suffix bits (32 - v4len) | PSID (psid_len bits)]
    psid_len = rule["psid_len"]
    v4_suffix_bits = 32 - rule["v4len"]
    psid = ea & ((1 << psid_len) - 1) if psid_len else 0
    ipv4_suffix = (ea >> psid_len) & ((1 << v4_suffix_bits) - 1) if v4_suffix_bits else 0
    ce_ipv4 = str(IPv4Address(int(IPv4Address(rule["v4"])) + ipv4_suffix))
    ce_map = ce_map_address(rule["v6prefix"], ce_ipv4, psid)
    print(f"[ce] derived MAP address {ce_map} (ipv4={ce_ipv4} psid={psid})", flush=True)

    # Build the ip6tnl softwire: local = CE MAP address, remote = the BR from the container.
    run(["ip", "-6", "tunnel", "del", args.dev], quiet=True)
    run(["ip", "-6", "addr", "del", f"{ce_map}/128", "dev", args.interface], quiet=True)
    run(["ip", "-6", "addr", "add", f"{ce_map}/128", "dev", args.interface])
    run(["ip", "-6", "tunnel", "add", args.dev, "mode", "ipip6",
         "remote", br, "local", ce_map, "dev", args.interface, "encaplimit", "none"])
    run(["ip", "addr", "add", f"{ce_ipv4}/32", "dev", args.dev])
    run(["ip", "link", "set", args.dev, "up"])
    run(["ip", "route", "replace", "203.0.113.0/24", "dev", args.dev])
    run(["ip", "route", "replace", "198.18.0.0/24", "dev", args.dev])
    print(f"[ce] built softwire {args.dev} remote {br} local {ce_map}", flush=True)

    print(f"RESULT br={br} ce_map={ce_map} ipv4={ce_ipv4} psid={psid} tunnel={args.dev}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
