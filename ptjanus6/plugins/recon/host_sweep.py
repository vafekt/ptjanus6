"""Active host enumeration across a target prefix (scan6-style sweep).

IPv6 subnets are too large to brute-force, so - like SI6 ``scan6`` - this sweeps the
*likely* addresses: low interface identifiers (::1, ::2, ...), plus any you name. For each
candidate it sends a Neighbor Solicitation to that address's **solicited-node multicast**
(no prior ND needed, no unicast MAC to resolve); the host that owns the address answers with
a Neighbor Advertisement, which we report as a live host (address + MAC). This turns a bare
prefix - e.g. one discovered by ``recon-discover`` - into a concrete target list."""
from __future__ import annotations

from ipaddress import IPv6Address, IPv6Network

from scapy.layers.inet6 import (
    ICMPv6EchoReply,
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6EchoRequest,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
)
from scapy.layers.l2 import Ether

from ptjanus6.core import audit, wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, PluginOption


class ReconHostSweep(AttackPlugin):
    id = "recon-host-sweep"
    name = "Active host sweep across a prefix (scan6-style)"
    category = "recon"
    aliases = ("host-sweep", "sweep", "scan6")
    description = (
        "Sweep likely addresses in a /64 (low IIDs + any you name) with Neighbor "
        "Solicitations to each solicited-node multicast; report the hosts that answer. "
        "Turns a discovered prefix into a concrete target list."
    )
    survey_ref = "2.1"
    rfc_refs = ("RFC 4861 Sec 7.2", "RFC 4291 Sec 2.7.1", "RFC 7707", "RFC 7721")
    efficacy = (
        "Finds only hosts in the swept /64 that answer NS at their solicited-node multicast; "
        "sparse random IIDs (RFC 7707/7721) and NS rate-limits bound coverage."
    )
    severity = "info"
    active = True
    dangerous = True
    requires_root = True

    def options(self) -> list[PluginOption]:
        return [
            PluginOption("prefix", "target prefix to sweep", default="2001:db8::/64"),
            PluginOption("num", "sweep interface IDs ::start .. ::start+num-1",
                         default=64, type=int),
            PluginOption("start", "starting sequential interface ID", default=1, type=int),
            PluginOption("iids", "extra IIDs to try (comma-separated, e.g. 1,53,fffe,dead)",
                         default=None),
            PluginOption("method", "probe type", default="ns", choices=["ns", "echo"]),
            PluginOption("src", "override source IPv6 address for probes", default=None),
            PluginOption("read-pcap", "analyze an existing pcap file offline in dry-run "
                         "(sends nothing)", default=None),
        ]

    # ------------------------------------------------------------------ candidates
    def _candidates(self, ctx: AttackContext) -> list[str]:
        net = IPv6Network(ctx.opt("prefix", "2001:db8::/64"), strict=False)
        base = int(net.network_address)
        num = int(ctx.opt("num", 64))
        start = int(ctx.opt("start", 1))
        if num < 0 or start < 0:
            raise ValueError("num and start must be >= 0")
        iids: list[int] = list(range(start, start + num))
        extra = ctx.opt("iids")
        if extra:
            for tok in str(extra).split(","):
                tok = tok.strip().lstrip(":")
                if not tok:
                    continue
                try:
                    low = tok.lower()
                    if low.startswith("0x") or any(c in low for c in "abcdef"):
                        iids.append(int(tok, 16))
                    else:
                        iids.append(int(tok, 10))
                except ValueError:
                    continue
        seen: set[int] = set()
        out: list[str] = []
        for iid in iids:
            if not 0 <= iid < net.num_addresses or iid in seen:
                continue
            seen.add(iid)
            out.append(str(IPv6Address(base + iid)))
        return out

    def build(self, ctx: AttackContext) -> list:
        src = ctx.opt("src") or ctx.src_ip or "fe80::1"
        method = ctx.opt("method", "ns")
        frames = []
        for addr in self._candidates(ctx):
            if method == "echo":
                mac = wire.peer_mac(addr, ctx.interface, sending=ctx.mode.sends_packets,
                                    explicit=None)
                frames.append(wire.ether_for(addr, ctx.src_mac, dst_mac=mac)
                              / IPv6(src=src, dst=addr, hlim=255)
                              / ICMPv6EchoRequest(id=0x5366))
            else:
                snma = wire.unspecified_solicited_node(addr)
                frames.append(Ether(src=ctx.src_mac, dst=wire.ipv6_multicast_mac(snma))
                              / IPv6(src=src, dst=snma, hlim=255)
                              / ICMPv6ND_NS(tgt=addr)
                              / ICMPv6NDOptSrcLLAddr(lladdr=ctx.src_mac))
        return frames

    def sniff_filter(self, ctx: AttackContext) -> str:
        return "icmp6"

    def analyze(self, ctx: AttackContext, packets: list) -> list[dict]:
        hosts: dict[str, dict] = {}
        my_ip = (ctx.src_ip or "").lower()
        for pkt in packets:
            if not pkt.haslayer(IPv6):
                continue
            src = pkt[IPv6].src
            if pkt.haslayer(ICMPv6ND_NA):
                addr = getattr(pkt[ICMPv6ND_NA], "tgt", None) or src
                how = "neighbor-adv"
            elif pkt.haslayer(ICMPv6EchoReply):
                addr = src
                how = "echo-reply"
            else:
                continue
            if not addr or addr == "::" or addr.lower() == my_ip:
                continue
            mac = pkt[Ether].src if pkt.haslayer(Ether) else None
            h = hosts.setdefault(addr, {"type": "host", "address": addr,
                                        "mac": mac, "via": how})
            if h.get("mac") is None and mac:
                h["mac"] = mac
            audit.enrich_host_finding(h)
        return sorted(hosts.values(), key=lambda f: f["address"])

    def remediation(self) -> str:
        return (
            "Host sweeping is reconnaissance; it is bounded by ND rate-limiting and by not "
            "using guessable (low/sequential) interface identifiers. The responders here are "
            "your real on-link attack surface."
        )
