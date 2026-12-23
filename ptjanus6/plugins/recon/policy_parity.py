"""IPv4/IPv6 filtering-parity audit (survey 2.x) - active recon.

Root cause: a dual-stack host is reachable over both IPv4 and IPv6, but operators very
often write their firewall/ACL policy for IPv4 and forget the IPv6 path (or vice versa),
so the same service is filtered on one family and wide open on the other. Czyz et al.
("Don't Forget to Lock the Back Door", NDSS 2016) measured this at scale and found IPv6
routinely more permissive than IPv4 for the same host. This module audits a single
dual-stack target for that gap: it sends a TCP SYN to the SAME ports over IPv4 and over
IPv6 and classifies each (SYN-ACK = open, RST = closed, silence = filtered), then reports
every port whose reachability DIFFERS between the two families - the "back door" an IPv4-
only policy review never sees. It is an assessment tool, not an exploit.
"""
from __future__ import annotations

from ipaddress import ip_address

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, PluginOption
from ptjanus6.core import wire

SPORT_BASE = 0x5300   # our ephemeral source-port base; responses come back to these


class PolicyParityAudit(AttackPlugin):
    id = "recon-policy-parity"
    name = "IPv4/IPv6 filtering-parity audit (Czyz-style back-door check)"
    category = "recon"
    aliases = ("policy-parity", "parity", "backdoor")
    description = (
        "Probe the SAME TCP ports over IPv4 and IPv6 on a dual-stack target and report ports "
        "whose reachability differs between the families (open on one, filtered/closed on the "
        "other) - the IPv6 'back door' an IPv4-only firewall review misses (Czyz, NDSS 2016)."
    )
    survey_ref = "2.1"
    rfc_refs = ("RFC 7123", "RFC 9099 Sec 2.2")
    severity = "medium"
    active = True
    dangerous = True
    requires_root = True
    efficacy = (
        "Finds parity gaps only for the ports probed, and classifies 'filtered' by silence, so "
        "rate-limiting or a slow path can look filtered; run it from a vantage that reaches both "
        "families of the target. Reflects reachability from THIS source, as any audit does."
    )

    def options(self) -> list[PluginOption]:
        return [
            PluginOption("target4", "dual-stack target's IPv4 address", default="192.0.2.80"),
            PluginOption("target6", "dual-stack target's IPv6 address", default="2001:db8::80"),
            PluginOption("v4-src", "attacker IPv4 source address", default="192.0.2.9"),
            PluginOption("ports", "TCP ports to audit on BOTH families, comma-separated",
                         default="22,80,443"),
            PluginOption("src", "override source IPv6 address", default=None),
            PluginOption("dst-mac", "explicit next-hop MAC (skips ND/ARP resolution)",
                         default=None),
        ]

    @staticmethod
    def _ports(ctx: AttackContext) -> list[int]:
        out: list[int] = []
        for tok in str(ctx.opt("ports", "22,80,443")).split(","):
            tok = tok.strip()
            if not tok:
                continue
            try:
                p = int(tok)
            except ValueError:
                raise ValueError(f"invalid port: {tok!r}")
            if 0 < p < 65536:
                out.append(p)
        return out

    # ------------------------------------------------------------------ probes
    def build(self, ctx: AttackContext) -> list:
        t4 = ctx.opt("target4", "192.0.2.80")
        t6 = ctx.opt("target6", "2001:db8::80")
        v4src = ctx.opt("v4-src", "192.0.2.9")
        v6src = ctx.opt("src") or ctx.src_ip
        ports = self._ports(ctx)

        mac4 = wire.peer_mac_v4(t4, ctx.interface,
                                sending=ctx.mode.sends_packets, explicit=ctx.opt("dst-mac"))
        mac6 = wire.peer_mac(t6, ctx.interface,
                             sending=ctx.mode.sends_packets, explicit=ctx.opt("dst-mac"))

        frames = []
        for i, port in enumerate(ports):
            sport = SPORT_BASE + i
            frames.append(Ether(src=ctx.src_mac, dst=mac4) / IP(src=v4src, dst=t4)
                          / TCP(sport=sport, dport=port, flags="S", seq=0x1000 + i))
            frames.append(wire.ether_for(t6, ctx.src_mac, mac6) / IPv6(src=v6src, dst=t6)
                          / TCP(sport=sport, dport=port, flags="S", seq=0x2000 + i))
        return frames

    def sniff_filter(self, ctx: AttackContext) -> str:
        # Only our probe's return traffic: TCP from either audited target, addressed
        # to the ephemeral source-port window we probe from. Keeps unrelated TCP on
        # the common service ports (22/80/443) out of the correlation entirely.
        t4 = ctx.opt("target4", "192.0.2.80")
        t6 = ctx.opt("target6", "2001:db8::80")
        hi = SPORT_BASE + max(len(self._ports(ctx)) - 1, 0)
        return (f"tcp and (src host {t4} or src host {t6}) "
                f"and dst portrange {SPORT_BASE}-{hi}")

    # ------------------------------------------------------------------ analysis
    @staticmethod
    def _classify(tcp) -> str | None:
        flags = tcp.flags
        if "S" in flags and "A" in flags:
            return "open"           # SYN-ACK
        if "R" in flags:
            return "closed"         # RST / RST-ACK
        return None

    @staticmethod
    def _as_ip(value):
        try:
            return ip_address(str(value))
        except ValueError:
            return None

    def analyze(self, ctx: AttackContext, packets: list) -> list[dict]:
        from ptjanus6.core.safety import address_in_scope

        ports = self._ports(ctx)
        t4 = ctx.opt("target4", "192.0.2.80")
        t6 = ctx.opt("target6", "2001:db8::80")
        t4n = self._as_ip(t4)
        t6n = self._as_ip(t6)
        # Under a sending run the engine's --target scope lock silently drops a probe whose
        # destination is outside scope (safety.packet_in_scope). This module probes two
        # destinations (target4/target6) independent of --target, so if --target covers only
        # one family the other family's SYNs are never sent - and must NOT be read as
        # 'filtered' (which would fabricate a false, often high-severity, parity gap). Mark a
        # family as un-probed when its target is out of scope; offline/read-pcap analysis
        # (no sending) is unaffected, both families are analyzed as captured.
        probeable = {"v4": True, "v6": True}
        if ctx.mode.sends_packets:
            probeable["v4"] = address_in_scope(ctx, t4)
            probeable["v6"] = address_in_scope(ctx, t6)
        # the ephemeral source port we used for each service port (build() uses the
        # same enumerate order); a reply must be addressed back to exactly this port
        eph = {port: SPORT_BASE + i for i, port in enumerate(ports)}
        # default every probed port to "filtered" (silence) until a response reclassifies it
        state = {p: {"v4": "filtered", "v6": "filtered"} for p in ports}

        for pkt in packets:
            if not pkt.haslayer(TCP):
                continue
            if pkt.haslayer(IPv6):
                fam, tgt, src = "v6", t6n, pkt[IPv6].src
            elif pkt.haslayer(IP):
                fam, tgt, src = "v4", t4n, pkt[IP].src
            else:
                continue
            tcp = pkt[TCP]
            # the responder answers FROM the probed service port...
            port = int(tcp.sport)
            if port not in state:
                continue
            # ...TO our probe's ephemeral source port, and FROM the audited target.
            # Both guards keep unrelated TCP that merely shares a service port out.
            if int(tcp.dport) != eph[port]:
                continue
            if tgt is not None and self._as_ip(src) != tgt:
                continue
            verdict = self._classify(tcp)
            if verdict and state[port][fam] == "filtered":
                state[port][fam] = verdict

        findings: list[dict] = []
        # If a family could not be probed (its target was outside --target scope), we cannot
        # compare parity; report that instead of inventing gaps against an unmeasured family.
        if not (probeable["v4"] and probeable["v6"]):
            names = {"v4": "IPv4", "v6": "IPv6"}
            tgt = {"v4": t4, "v6": t6}
            missing = ", ".join(f"{names[f]} ({tgt[f]})" for f in ("v4", "v6")
                                if not probeable[f])
            probed = [names[f] for f in ("v4", "v6") if probeable[f]]
            probed_txt = f"only {probed[0]} was probed" if probed else "neither family was probed"
            return [{
                "type": "policy-parity-incomplete",
                "title": "Parity not assessed: target(s) outside --target scope",
                "severity": "info",
                "vantage": "observable",
                "rfc": "RFC 7123; RFC 9099 Sec 2.2",
                "detail": (
                    f"Outside the declared --target scope: {missing}. Those SYNs were never sent "
                    f"(the safety lock blocked them), so {probed_txt}. A filtering-parity gap needs "
                    "BOTH families measured from the same vantage; widen --target to cover both "
                    "targets and re-run."
                ),
                "evidence": f"out of scope: {missing}",
            }]
        for port in ports:
            v4, v6 = state[port]["v4"], state[port]["v6"]
            if v4 == v6:
                continue
            # a gap: flag it, and raise severity when IPv6 is the more-open family (back door)
            back_door = (v6 == "open" and v4 != "open")
            findings.append({
                "type": "ipv4-ipv6-policy-parity-gap",
                "title": f"TCP/{port}: IPv4={v4} but IPv6={v6}"
                         + (" (IPv6 back door)" if back_door else ""),
                "severity": "high" if back_door else "medium",
                "vantage": "observable",
                "rfc": "RFC 7123; RFC 9099 Sec 2.2",
                "detail": (
                    f"Port {port} is '{v6}' over IPv6 but '{v4}' over IPv4 on the same host - a "
                    "filtering-parity gap (Czyz et al., NDSS 2016). "
                    + ("The IPv6 path is open while IPv4 is not: an IPv4-only firewall review "
                       "misses this reachable service." if back_door else
                       "The two families disagree; confirm the intended policy on both.")
                ),
                "evidence": f"TCP/{port}: v4={v4}, v6={v6}",
                "remediation": self.remediation(),
            })
        return findings

    def remediation(self) -> str:
        return (
            "Apply the same security policy to IPv4 and IPv6 (RFC 7123, RFC 9099 Sec 2.2): "
            "audit firewall/ACLs for both families together, and treat an IPv6-reachable "
            "service that IPv4 blocks as a misconfiguration until proven intended. Default-deny "
            "on both stacks."
        )
