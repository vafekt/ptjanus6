"""Protocol-41 IPv6-in-IPv4 injection (survey 7.1).

Root cause: 6in4 / 6to4 / 6rd carry IPv6 directly inside IPv4 as protocol 41, and a
device that does not decapsulate protocol 41 sees only "some IPv4" (RFC 6169 Sec 2.1,
RFC 7123). Inspection, ingress filtering and source-routing controls that apply to IPv4
never see the inner IPv6 packet, so an attacker can tunnel IPv6 - to a dual-stack host
behind an IPv4-only firewall, or past an IDS - simply by wrapping it in protocol 41. This
module emits such a packet so you can confirm whether a middlebox looks inside protocol
41 (RFC 7123 says protocol 41 itself is the alert indicator).
"""
from __future__ import annotations

from scapy.layers.inet import IP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import Ether

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, PluginOption
from ptjanus6.core import wire


class Proto41Inject(AttackPlugin):
    id = "tunnels-proto41-inject"
    name = "Protocol-41 IPv6-in-IPv4 injection"
    category = "tunnels"
    aliases = ("proto41-inject", "6in4-inject")
    description = (
        "Wrap an IPv6 packet in IPv4 protocol 41 to smuggle it past devices that do not "
        "decapsulate the tunnel (IPv4-only inspection / ingress filtering bypass)."
    )
    survey_ref = "7.1"
    rfc_refs = ("RFC 6169 Sec 2.1", "RFC 7123")
    efficacy = (
        "Bypass works only where a middlebox forwards IP protocol 41 without decapsulating or "
        "inspecting it (RFC 6169); devices that inspect or block proto-41 stop it."
    )
    severity = "high"
    dangerous = True
    requires_root = True

    def options(self) -> list[PluginOption]:
        return [
            PluginOption("outer-src", "outer IPv4 source", default="203.0.113.9"),
            PluginOption("outer-dst", "outer IPv4 destination (tunnel endpoint / target)",
                         default="192.0.2.2"),
            PluginOption("inner-src", "inner IPv6 source", default="2001:db8::1"),
            PluginOption("inner-dst", "inner IPv6 destination (the smuggled target)",
                         default="2001:db8::2"),
            PluginOption("dst-mac", "explicit next-hop MAC (skips ARP resolution)", default=None),
        ]

    def build(self, ctx: AttackContext) -> list:
        src_mac = ctx.src_mac
        osrc = ctx.opt("outer-src", "203.0.113.9")
        odst = ctx.opt("outer-dst", "192.0.2.2")
        isrc = ctx.opt("inner-src", "2001:db8::1")
        idst = ctx.opt("inner-dst", "2001:db8::2")

        nmac = wire.peer_mac_v4(odst, ctx.interface,
                                sending=ctx.mode.sends_packets, explicit=ctx.opt("dst-mac"))
        # IP / IPv6 => outer IPv4 protocol 41 (IPv6 encapsulation).
        return [Ether(src=src_mac, dst=nmac) / IP(src=osrc, dst=odst)
                / IPv6(src=isrc, dst=idst, hlim=64) / ICMPv6EchoRequest()]

    def remediation(self) -> str:
        return (
            "Decapsulate and inspect protocol 41 at security boundaries, or block it where "
            "tunnels are not sanctioned (RFC 7123); apply the inner packet's policy too."
        )
