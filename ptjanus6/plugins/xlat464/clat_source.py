"""CLAT-side source outside the delegated prefix (survey 4, indicator).

Root cause: a CLAT translates the host's IPv4 into IPv6 using the subscriber's delegated
prefix as the source, so every legitimate translated packet has a source inside that
prefix. The survey lists "CLAT-side IPv6 source outside the delegated prefix" as an
anomaly indicator. A packet toward the PLAT whose source is NOT in the delegated prefix is
therefore either spoofing or a filter-evasion attempt; whether the network accepts it
tests the presence of source-address validation / ingress filtering (BCP 38) on the
access segment. This module emits such a packet so you can confirm it is dropped.
"""
from __future__ import annotations

from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Raw

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, PluginOption
from ptjanus6.core import wire


class CLATSourceOutside(AttackPlugin):
    id = "xlat464-clat-source-outside"
    name = "464XLAT source outside delegated prefix"
    category = "xlat464"
    aliases = ("clat-source-outside", "clat-spoof")
    description = (
        "Send a translated IPv6 packet toward the PLAT with a source OUTSIDE the delegated "
        "prefix (the survey's CLAT anomaly) to test access-network ingress filtering."
    )
    survey_ref = "4"
    rfc_refs = ("RFC 6877", "RFC 2827", "RFC 7039")
    efficacy = (
        "An ingress-filtering test: only bites where the access network forwards a source "
        "outside the delegated prefix (RFC 2827/7039 should drop); compliant filtering drops "
        "it."
    )
    severity = "medium"
    dangerous = True
    requires_root = True

    def options(self) -> list[PluginOption]:
        return [
            PluginOption("prefix", "PLAT NAT64 prefix (Pref64::/96)", default="64:ff9b::/96"),
            PluginOption("v4-dst", "IPv4 destination embedded in the NAT64 prefix",
                         default="8.8.8.8"),
            PluginOption("bogus-src", "the out-of-prefix IPv6 source to forge",
                         default="2001:db8:bad::1"),
            PluginOption("gateway", "on-link next-hop (PLAT/router) IPv6 to send via",
                         default=None),
            PluginOption("router-mac", "explicit next-hop MAC (skips ND resolution)", default=None),
        ]

    def build(self, ctx: AttackContext) -> list:
        src_mac = ctx.src_mac
        prefix = ctx.opt("prefix", "64:ff9b::/96")
        dst6 = wire.embed_ipv4(prefix, ctx.opt("v4-dst", "8.8.8.8"))
        bogus = ctx.opt("bogus-src", "2001:db8:bad::1")

        nexthop = ctx.opt("gateway") or dst6
        nmac = wire.peer_mac(nexthop, ctx.interface,
                             sending=ctx.mode.sends_packets, explicit=ctx.opt("router-mac"))
        return [wire.ether_for(dst6, src_mac, nmac)
                / IPv6(src=bogus, dst=dst6, hlim=64) / UDP(sport=40000, dport=53) / Raw(b"\x00" * 8)]

    def remediation(self) -> str:
        return (
            "Enforce BCP 38 / RFC 2827 ingress filtering and SAVI (RFC 7039) on the access "
            "network; alert on CLAT-side sources outside the subscriber's delegated prefix."
        )
