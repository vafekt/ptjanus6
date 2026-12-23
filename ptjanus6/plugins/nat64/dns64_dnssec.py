"""DNS64 presence + DNSSEC-downgrade probe (survey 3.x) - active recon.

Root cause: DNS64 (RFC 6147) synthesizes AAAA records from A records so IPv6-only clients
reach IPv4-only servers through NAT64. A synthesized AAAA cannot carry a valid signature,
so DNS64 and DNSSEC collide (RFC 6147 Sec 3, Sec 5.5): a DNS64 resolver either withholds
synthesis for a signed zone (breaking IPv6-only reachability) or hands a validating-but-
non-strict client a synthetic AAAA with no RRSIG - a silent downgrade that erases the
integrity guarantee the client asked for by setting the DNSSEC-OK (DO) bit. This module is
a *detector*, not an attack: it sends the RFC 7050 ``ipv4only.arpa`` AAAA query (to learn
whether DNS64 is present and what NAT64 prefix, Pref64, it uses) with the DO bit set, then
reports (a) the discovered Pref64 and (b) any synthesized AAAA returned WITHOUT an RRSIG -
evidence of the downgrade an on-path attacker can rely on.
"""
from __future__ import annotations

from ipaddress import IPv6Address

from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.dns import DNS, DNSQR, DNSRROPT

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, PluginOption
from ptjanus6.core import wire

WKN_IPV4ONLY = "ipv4only.arpa"       # RFC 7050 well-known name
# RFC 7050: the well-known IPv4 addresses embedded by DNS64 in the ipv4only.arpa AAAA.
WKA = (0xC00000AA, 0xC00000AB)       # 192.0.0.170, 192.0.0.171
TYPE_AAAA = 28
TYPE_RRSIG = 46
DO_BIT = 0x8000                      # DNSSEC-OK, top bit of the EDNS0 OPT TTL/z field


class DNS64DNSSECProbe(AttackPlugin):
    id = "nat64-dns64-dnssec"
    name = "DNS64 presence + DNSSEC-downgrade probe"
    category = "nat64"
    aliases = ("dns64-dnssec", "dns64")
    description = (
        "Query ipv4only.arpa AAAA with the DNSSEC-OK bit set (RFC 7050) to detect DNS64, "
        "learn the NAT64 prefix (Pref64), and flag synthesized AAAA records returned without "
        "an RRSIG - the DNS64/DNSSEC downgrade (RFC 6147 Sec 3)."
    )
    survey_ref = "3.3"
    rfc_refs = ("RFC 6147 Sec 3", "RFC 6147 Sec 5.5", "RFC 7050", "RFC 6052 Sec 2.2")
    severity = "medium"
    active = True
    dangerous = True
    requires_root = True
    efficacy = (
        "Detects DNS64 via the ipv4only.arpa probe (RFC 7050) and decodes the common /96 "
        "NAT64 prefix (RFC 6052 Sec 2.2); a DNS64 using another prefix length is not decoded "
        "and may be missed. The downgrade signal is a *synthesized* AAAA - one embedding the "
        "well-known IPv4 or falling inside the discovered Pref64 - returned with no covering "
        "RRSIG (RFC 6147 Sec 5.5); a genuinely unsigned, non-synthesized zone is not flagged."
    )

    def options(self) -> list[PluginOption]:
        return [
            PluginOption("server", "DNS64 resolver IPv6 address to query",
                         default="2001:db8:64::53"),
            PluginOption("name", "additional name to resolve AAAA for (besides ipv4only.arpa)",
                         default=None),
            PluginOption("no-do", "do NOT set the DNSSEC-OK (DO) bit on the query",
                         default=False, is_flag=True),
            PluginOption("src", "override source IPv6 address", default=None),
            PluginOption("dst-mac", "explicit next-hop MAC (skips ND resolution)", default=None),
            PluginOption("read-pcap", "analyze an existing pcap offline in dry-run (sends nothing)",
                         default=None),
        ]

    # ------------------------------------------------------------------ probes
    def build(self, ctx: AttackContext) -> list:
        server = ctx.opt("server", "2001:db8:64::53")
        src = ctx.opt("src") or ctx.src_ip
        do = not bool(ctx.opt("no-do", False))

        names = [WKN_IPV4ONLY]
        extra = ctx.opt("name")
        if extra and str(extra) != WKN_IPV4ONLY:
            names.append(str(extra))

        mac = wire.peer_mac(server, ctx.interface,
                            sending=ctx.mode.sends_packets, explicit=ctx.opt("dst-mac"))
        frames = []
        for i, name in enumerate(names):
            dns = DNS(id=0x7A00 + i, rd=1, qd=DNSQR(qname=name, qtype="AAAA"))
            if do:
                dns.ar = DNSRROPT(rclass=4096, extrcode=0, version=0, z=DO_BIT)
                dns.arcount = 1
            frames.append(wire.ether_for(server, ctx.src_mac, mac)
                          / IPv6(src=src, dst=server)
                          / UDP(sport=40000 + i, dport=53) / dns)
        return frames

    def sniff_filter(self, ctx: AttackContext) -> str:
        return "ip6 and udp and port 53"

    # ------------------------------------------------------------------ analysis
    @staticmethod
    def _iter_rr(dns):
        # scapy 2.8 stores answer/authority/additional sections as list objects.
        for sect in ("an", "ns", "ar"):
            rrs = getattr(dns, sect, None)
            if not rrs:
                continue
            for rr in (rrs if isinstance(rrs, (list, tuple)) else [rrs]):
                if rr is not None and hasattr(rr, "type"):
                    yield rr

    def analyze(self, ctx: AttackContext, packets: list) -> list[dict]:
        pref64: set[str] = set()         # decoded /96 Pref64 strings, for the report
        pref64_nets: set[int] = set()    # their network integers, for the synthesis test
        # per response: (qname, [AAAA as ints], has_covering_rrsig)
        responses: list[tuple[str, list[int], bool]] = []

        for pkt in packets:
            if not pkt.haslayer(DNS):
                continue
            dns = pkt[DNS]
            if getattr(dns, "qr", 0) != 1:               # responses only
                continue
            qd = getattr(dns, "qd", None)
            q0 = qd[0] if isinstance(qd, (list, tuple)) and qd else qd
            qname = ""
            if q0 is not None and hasattr(q0, "qname"):
                qname = q0.qname.decode() if isinstance(q0.qname, bytes) else str(q0.qname)
            aaaa: list[int] = []
            has_rrsig = False
            for rr in self._iter_rr(dns):
                t = int(getattr(rr, "type", 0))
                if t == TYPE_AAAA:
                    try:
                        aaaa.append(int(IPv6Address(str(rr.rdata))))
                    except ValueError:
                        continue
                elif t == TYPE_RRSIG:
                    has_rrsig = True
            for v in aaaa:
                if (v & 0xFFFFFFFF) in WKA:               # well-known IPv4 in low 32 bits => /96
                    net = v & ~0xFFFFFFFF
                    pref64_nets.add(net)
                    pref64.add(str(IPv6Address(net)) + "/96")
            responses.append((qname, aaaa, has_rrsig))

        # Flag a downgrade only for a SYNTHESIZED AAAA (embeds the well-known IPv4, or sits
        # inside a Pref64 we learned from the ipv4only.arpa probe) returned without a covering
        # RRSIG. Restricting to synthesized records avoids a false positive on a legitimately
        # unsigned, non-synthesized zone reached via --name (its AAAA is real, not NAT64'd).
        downgrade_names: set[str] = set()
        for qname, aaaa, has_rrsig in responses:
            if has_rrsig:
                continue
            synthesized = any(
                (v & 0xFFFFFFFF) in WKA or (v & ~0xFFFFFFFF) in pref64_nets
                for v in aaaa
            )
            if synthesized:
                downgrade_names.add(qname.rstrip("."))

        findings: list[dict] = []
        if pref64:
            findings.append({
                "type": "dns64-present",
                "title": "DNS64 detected",
                "severity": "info", "vantage": "observable",
                "rfc": "RFC 6147; RFC 7050",
                "detail": ("DNS64 is synthesizing AAAA records; NAT64 prefix(es) (Pref64): "
                           + ", ".join(sorted(pref64))),
                "evidence": f"ipv4only.arpa AAAA synthesized ({', '.join(sorted(pref64))})",
            })
        if downgrade_names:
            findings.append({
                "type": "dns64-dnssec-downgrade",
                "title": "DNS64 returned synthesized AAAA without RRSIG (DNSSEC downgrade)",
                "severity": "medium", "vantage": "observable",
                "rfc": "RFC 6147 Sec 3; RFC 6147 Sec 5.5",
                "detail": (
                    "A DO-bit query was answered with a synthesized AAAA carrying no RRSIG for "
                    f"{', '.join(sorted(downgrade_names))}: a validating-but-non-strict client "
                    "accepts an unsigned, attacker-forgeable address (downgrade)."
                ),
                "evidence": f"{len(downgrade_names)} name(s) with unsigned synthesized AAAA",
                "remediation": self.remediation(),
            })
        return findings

    def remediation(self) -> str:
        return (
            "Run DNSSEC validation on the IPv6-only client itself (RFC 6147 Sec 5.5): a "
            "validating stub must treat a synthesized AAAA as unsigned/bogus rather than "
            "trusting it. Prefer 464XLAT (RFC 6877) so the host keeps an IPv4 path and need "
            "not rely on DNS64 for signed zones, and deploy NAT64/DNS64 with awareness that "
            "synthesized records cannot be DNSSEC-signed."
        )
