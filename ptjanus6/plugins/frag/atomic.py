"""Atomic fragment abuse (survey 2.7).

Root cause: an "atomic fragment" is a packet that carries a Fragment header with offset 0
and M=0 - i.e. a complete datagram that nonetheless looks fragmented. RFC 6946 requires
such a packet to be processed as a whole, but off-path attackers can forge atomic
fragments (e.g. via a spoofed ICMPv6 Packet Too Big) to push a victim into fragmenting
its traffic, enabling fragmentation-based attacks against a flow they cannot see. RFC
8021 therefore deprecates *generating* atomic fragments. This module emits one so you can
check how a target treats it.
"""
from __future__ import annotations

import random

from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6, IPv6ExtHdrFragment

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, PluginOption
from ptjanus6.core import wire


class AtomicFragment(AttackPlugin):
    id = "frag-atomic"
    name = "Atomic fragment"
    category = "frag"
    aliases = ("atomic",)
    description = (
        "Send an atomic fragment (Fragment header, offset 0, M=0) - a whole datagram that "
        "looks fragmented (RFC 6946 / deprecated by RFC 8021) - to test target handling."
    )
    survey_ref = "2.7"
    rfc_refs = ("RFC 6946", "RFC 8021")
    efficacy = (
        "A handling test: the effect depends on the target still honouring atomic fragments "
        "(RFC 6946, deprecated by RFC 8021); stacks that ignore them show no effect."
    )
    severity = "medium"
    dangerous = True
    requires_root = True

    def options(self) -> list[PluginOption]:
        return [
            PluginOption("id", "fragment identification", default=None,
                         type=lambda s: int(str(s), 0)),
            PluginOption("dst-mac", "explicit dst MAC (skips ND resolution)", default=None),
        ]

    def build(self, ctx: AttackContext) -> list:
        src_mac = ctx.src_mac
        src_ip = ctx.src_ip
        dst = ctx.target_host("2001:db8::1")
        fid = ctx.opt("id")
        fid = int(fid) if fid is not None else random.getrandbits(32)

        dst_mac = wire.peer_mac(dst, ctx.interface,
                                sending=ctx.mode.sends_packets, explicit=ctx.opt("dst-mac"))
        eth = wire.ether_for(dst, src_mac, dst_mac)
        return [eth / IPv6(src=src_ip, dst=dst)
                / IPv6ExtHdrFragment(id=fid, offset=0, m=0) / ICMPv6EchoRequest()]

    def remediation(self) -> str:
        return (
            "Do not generate atomic fragments (RFC 8021); ignore spoofed ICMPv6 Packet Too "
            "Big below 1280. Validate PTB messages against known path state."
        )
