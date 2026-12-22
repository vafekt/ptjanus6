"""Discover the live IPv6 segment: routers, prefixes, DNS and hosts (recon).

This is the reconnaissance a pentester runs first on a real network - the THC-IPv6
``alive6`` / ``dump_router6`` and SI6 ``scan6`` role. In *active* mode it sends two
link-scope probes and sniffs the replies:

* an **ICMPv6 Echo Request to ff02::1** (all-nodes) - every on-link host that answers a
  multicast echo reveals its global/link-local address and MAC (RFC 4443);
* a **Router Solicitation to ff02::2** (all-routers) - each router answers with a Router
  Advertisement, from which we read the on-link **prefixes** (PIO), **RDNSS** servers and
  the router's lifetime/preference (RFC 4861 / RFC 8106).

In *passive* mode it sends nothing and just listens (RAs, NAs, DAD) - stealthy discovery.
The findings print as a table and go into the JSON, with the exact strings you then paste
into an attack's ``--prefix`` / ``--dns`` / address options.
"""
from __future__ import annotations

from scapy.layers.inet6 import (
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6ND_NA,
    ICMPv6ND_RA,
    ICMPv6ND_RS,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
)
from scapy.layers.l2 import Ether

from ptjanus6.core import audit, wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, PluginOption

ALL_NODES = "ff02::1"
ALL_ROUTERS = "ff02::2"


class ReconDiscover(AttackPlugin):
    id = "recon-discover"
    name = "IPv6 segment discovery (routers, prefixes, DNS, hosts)"
    category = "recon"
    aliases = ("discover", "alive", "scan")
    description = (
        "Probe the link (Echo to ff02::1 + Router Solicitation to ff02::2) and report live "
        "routers, on-link prefixes, RDNSS and hosts - the recon you run before attacking. "
        "Use --mode passive to only listen."
    )
    survey_ref = "2.1"
    rfc_refs = ("RFC 4443", "RFC 4861", "RFC 8106", "RFC 4291", "RFC 8781", "RFC 9463")
    efficacy = (
        "Sees only what the local link exposes to Echo/RS; passive mode sees only what is "
        "broadcast. Hosts that ignore multicast Echo or filter RS stay hidden."
    )
    severity = "info"
    active = True
    dangerous = True         # low-impact, but sending probes on a real network needs consent
    requires_root = True

    def options(self) -> list[PluginOption]:
        return [
            PluginOption("mode", "active (probe + listen) or passive (listen only)",
                         default="active", choices=["active", "passive"]),
            PluginOption("read-pcap", "analyze an existing pcap file offline in dry-run "
                         "(sends nothing)", default=None),
        ]

    # ------------------------------------------------------------------ probes
    def build(self, ctx: AttackContext) -> list:
        if ctx.opt("mode", "active") == "passive":
            return []
        src = ctx.src_ip or "fe80::1"
        echo = (wire.ether_for(ALL_NODES, ctx.src_mac)
                / IPv6(src=src, dst=ALL_NODES, hlim=255)
                / ICMPv6EchoRequest(id=0x6a36, seq=1))
        rs = (wire.ether_for(ALL_ROUTERS, ctx.src_mac)
              / IPv6(src=src, dst=ALL_ROUTERS, hlim=255)
              / ICMPv6ND_RS()
              / ICMPv6NDOptSrcLLAddr(lladdr=ctx.src_mac))
        return [echo, rs]

    def sniff_filter(self, ctx: AttackContext) -> str:
        return "icmp6"

    # ------------------------------------------------------------------ analysis
    def analyze(self, ctx: AttackContext, packets: list) -> list[dict]:
        routers: dict[str, dict] = {}
        hosts: dict[str, dict] = {}
        my_ip = (ctx.src_ip or "").lower()

        for pkt in packets:
            if not pkt.haslayer(IPv6):
                continue
            src = pkt[IPv6].src
            mac = pkt[Ether].src if pkt.haslayer(Ether) else None
            if src.lower() == my_ip:
                continue                                   # ignore our own probes

            if pkt.haslayer(ICMPv6ND_RA):
                r = routers.setdefault(src, {"type": "router", "address": src, "mac": mac,
                                             "prefixes": [], "dns": [], "pref64": []})
                audit.enrich_ra_router(r, pkt[ICMPv6ND_RA])
            elif pkt.haslayer(ICMPv6EchoReply) or pkt.haslayer(ICMPv6ND_NA):
                how = "echo-reply" if pkt.haslayer(ICMPv6EchoReply) else "neighbor-adv"
                h = hosts.setdefault(src, {"type": "host", "address": src, "mac": mac,
                                           "via": how})
                if h.get("mac") is None and mac:
                    h["mac"] = mac
                audit.enrich_host_finding(h)

        # Routers first (richest, most useful for attacks), then hosts that are not already
        # listed as a router, address-sorted.
        host_only = [h for a, h in hosts.items() if a not in routers]
        return (sorted(routers.values(), key=lambda f: f["address"])
                + sorted(host_only, key=lambda f: f["address"]))

    def remediation(self) -> str:
        return (
            "Discovery itself is reconnaissance, not an exploit; limiting it needs RA-Guard "
            "(RFC 6105) plus switch controls on multicast and ND. The findings show the real "
            "attack surface - treat any unexpected router/prefix here as a live rogue-RA risk."
        )
