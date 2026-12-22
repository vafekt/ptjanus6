"""ICMPv6 Node Information Query recon (survey 2.1).

Root cause: the Node Information Query (ICMPv6 type 139, RFC 4620) lets one node ask
another directly for its name or its configured IPv6/IPv4 addresses. Where it is
supported and unfiltered it is a clean recon primitive: an attacker enumerates a host's
full address set (including privacy/temporary addresses and other-interface addresses)
and its node name with a single query, no port scan. This module sends the query so you
can see what a target discloses; the reply (type 140) is observed on the wire.
"""
from __future__ import annotations

from scapy.layers.inet6 import ICMPv6NIQueryIPv6, ICMPv6NIQueryName, IPv6

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, PluginOption
from ptjanus6.core import wire

_QTYPE = {"noop": 0, "name": 2, "ipv6": 3, "ipv4": 4}


class NodeInfoQuery(AttackPlugin):
    id = "icmpv6-node-info"
    name = "ICMPv6 Node Information Query (recon)"
    category = "icmpv6"
    aliases = ("node-info", "ni-query")
    description = (
        "Send an ICMPv6 Node Information Query (RFC 4620) asking a target for its node "
        "name or its full set of IPv6/IPv4 addresses - single-packet host recon."
    )
    survey_ref = "2.1"
    rfc_refs = ("RFC 4620",)
    efficacy = (
        "Recon only, and only against the few hosts that implement and answer a Node "
        "Information Query (RFC 4620); most modern stacks do not, so it usually returns "
        "nothing."
    )
    severity = "low"
    dangerous = True
    requires_root = True

    def options(self) -> list[PluginOption]:
        return [
            PluginOption("subject", "subject type carried in the query", default="ipv6",
                         choices=["ipv6", "name"]),
            PluginOption("qtype", "information requested back", default="ipv6",
                         choices=["noop", "name", "ipv6", "ipv4"]),
            PluginOption("name", "subject node name (for subject=name)", default="example"),
            PluginOption("dst-mac", "explicit target MAC (skips ND resolution)", default=None),
        ]

    def build(self, ctx: AttackContext) -> list:
        src_mac = ctx.src_mac
        src_ip = ctx.src_ip
        target = ctx.target_host("2001:db8:aaaa::1")
        qtype = _QTYPE.get(ctx.opt("qtype", "ipv6"), 3)
        subject = ctx.opt("subject", "ipv6")

        if subject == "name":
            ni = ICMPv6NIQueryName(qtype=qtype, data=ctx.opt("name", "example"))
        else:
            # IPv6-subject query: the subject is the target's own address (recon:
            # "node at this address, report your name / full address set").
            ni = ICMPv6NIQueryIPv6(qtype=qtype, data=target)

        dst_mac = wire.peer_mac(target, ctx.interface,
                                sending=ctx.mode.sends_packets, explicit=ctx.opt("dst-mac"))
        return [wire.ether_for(target, src_mac, dst_mac) / IPv6(src=src_ip, dst=target) / ni]

    def remediation(self) -> str:
        return (
            "Disable Node Information responses or restrict them to trusted sources "
            "(RFC 4620 Sec 7); filter ICMPv6 types 139/140 at the host and perimeter."
        )
