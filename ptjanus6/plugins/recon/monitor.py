"""Passive segment monitor: listen for RAs, ND and DHCPv6 and map the link silently.

Sends nothing - it only listens on the interface for a window and reports what it hears:
routers (from RAs, with prefixes/RDNSS), hosts (from NS/NA), and DHCPv6 servers/clients
(from Advertise/Reply vs Solicit/Request). Zero footprint, so it is the stealthy complement
to the active ``recon-discover`` / ``recon-host-sweep`` - useful when probing would tip off
an IDS or when you just want to watch what the network advertises on its own."""
from __future__ import annotations

import json
from pathlib import Path

from scapy.layers.inet6 import (
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6ND_RS,
    IPv6,
)
from scapy.layers.l2 import Ether

try:
    from scapy.layers.dhcp6 import (
        DHCP6_Advertise,
        DHCP6_InfoRequest,
        DHCP6_Reply,
        DHCP6_Request,
        DHCP6_Solicit,
        DHCP6OptIA_PD,
        DHCP6OptUnknown,
    )
except Exception:  # pragma: no cover
    DHCP6_Advertise = DHCP6_Reply = DHCP6_Solicit = None
    DHCP6_Request = DHCP6_InfoRequest = DHCP6OptIA_PD = DHCP6OptUnknown = None

from ptjanus6.core import audit, wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, PluginOption


class ReconMonitor(AttackPlugin):
    id = "recon-monitor"
    name = "Passive segment monitor (RA / ND / DHCPv6)"
    category = "recon"
    aliases = ("monitor", "listen", "passive")
    description = (
        "Listen only (send nothing) and report routers, hosts and DHCPv6 servers/clients "
        "seen on the link - a zero-footprint map of the segment."
    )
    survey_ref = "2.1"
    rfc_refs = (
        "RFC 4861", "RFC 8106", "RFC 8415", "RFC 9915",
        "RFC 8781", "RFC 9463", "RFC 9663", "RFC 4890",
    )
    efficacy = (
        "Zero-footprint but passive: sees only traffic reaching the listening port during the "
        "window; quiet hosts and switched segments limit visibility."
    )
    severity = "info"
    active = True
    dangerous = True         # sends nothing, but operating a monitor on a live network
                             # is still an engagement action -> keep the consent gate
    requires_root = True

    def options(self) -> list[PluginOption]:
        return [
            PluginOption("read-pcap", "analyze an existing pcap file offline in dry-run "
                         "(sends nothing)", default=None),
            PluginOption("yang-config", "path to JSON/YANG softwire/NAT config file to audit "
                         "(RFC 8512/8513/8676)", default=None),
            PluginOption("blocked-icmp6", "comma-separated blocked ICMPv6 type numbers to "
                         "audit against RFC 4890", default=None),
            PluginOption("srv6-domain", "trusted SRv6 source prefix(es), comma-separated "
                         "(flags external SRH)", default=None),
            PluginOption("expected-pref64", "expected NAT64 PREF64 CIDR to verify DNS64 "
                         "ipv4only.arpa answers", default=None),
        ]

    def build(self, ctx: AttackContext) -> list:
        return []            # passive: no probes

    def sniff_filter(self, ctx: AttackContext) -> str:
        return (
            "icmp6 or ip6 or (ip and proto 41) or "
            "(udp and (port 546 or port 547 or port 67 or port 68 "
            "or port 53 or port 3544 or port 3653 or port 5072 or port 5351))"
        )

    def analyze(self, ctx: AttackContext, packets: list) -> list[dict]:
        routers: dict[str, dict] = {}
        hosts: dict[str, dict] = {}
        dhcp: dict[tuple[str, str], dict] = {}

        for pkt in packets:
            if not pkt.haslayer(IPv6):
                continue
            src = pkt[IPv6].src
            if not src or src == "::":
                continue
            mac = pkt[Ether].src if pkt.haslayer(Ether) else None

            if pkt.haslayer(ICMPv6ND_RA):
                r = routers.setdefault(src, {"type": "router", "address": src, "mac": mac,
                                             "prefixes": [], "dns": [], "pref64": []})
                audit.enrich_ra_router(r, pkt[ICMPv6ND_RA])
            elif (pkt.haslayer(ICMPv6ND_NA)
                  or pkt.haslayer(ICMPv6ND_NS)
                  or pkt.haslayer(ICMPv6ND_RS)):
                h = hosts.setdefault(src, {"type": "host", "address": src, "mac": mac,
                                           "via": "nd"})
                audit.enrich_host_finding(h)
            elif self._is_dhcp_server(pkt):
                entry = dhcp.setdefault(("dhcp6-server", src),
                                        {"type": "dhcp6-server", "address": src, "mac": mac})
                tags = entry.setdefault("transition", [])
                if DHCP6OptIA_PD is not None and pkt.haslayer(DHCP6OptIA_PD):
                    if "ia-pd" not in tags:
                        tags.append("ia-pd")
                opt = pkt.getlayer(DHCP6OptUnknown) if DHCP6OptUnknown is not None else None
                while opt:
                    code = int(getattr(opt, "optcode", 0))
                    if code == wire.OPTION_AFTR_NAME and "aftr-name" not in tags:
                        tags.append("aftr-name")
                    elif code in (
                        wire.OPTION_S46_CONT_MAPE,
                        wire.OPTION_S46_CONT_MAPT,
                        wire.OPTION_S46_CONT_LW,
                    ):
                        tag = f"s46-{code}"
                        if tag not in tags:
                            tags.append(tag)
                    elif code == 144:
                        if "dnr-144" not in tags:
                            tags.append("dnr-144")
                        decoded = audit.decode_dnr_option(
                            bytes(getattr(opt, "data", b"")), is_ra=False
                        )
                        if decoded is not None:
                            dnr_list = entry.setdefault("dnr", [])
                            if decoded not in dnr_list:
                                dnr_list.append(decoded)
                    opt = opt.payload.getlayer(DHCP6OptUnknown) if opt.payload else None
                if not tags:
                    entry.pop("transition", None)
            elif self._is_dhcp_client(pkt):
                dhcp.setdefault(("dhcp6-client", src),
                                {"type": "dhcp6-client", "address": src, "mac": mac})

        for r_addr in routers:
            hosts.pop(r_addr, None)

        observed_pref64 = {p for r in routers.values() for p in r.get("pref64", [])}
        raw_srv6 = ctx.opt("srv6-domain")
        srv6_prefixes = (
            [s.strip() for s in str(raw_srv6).split(",") if s.strip()]
            if raw_srv6 else None
        )
        indicators = audit.inspect_transition_indicators(
            packets,
            srv6_prefixes=srv6_prefixes,
            expected_pref64=ctx.opt("expected-pref64"),
            observed_ra_pref64=observed_pref64,
        )

        config_issues: list[dict] = []
        yang_path = ctx.opt("yang-config")
        if yang_path:
            cfg_data = json.loads(Path(str(yang_path)).read_text(encoding="utf-8"))
            config_issues = audit.audit_yang_config(cfg_data)

        policy_issues: list[dict] = []
        raw_blocked = ctx.opt("blocked-icmp6")
        if raw_blocked:
            blocked = [int(t.strip()) for t in str(raw_blocked).split(",") if t.strip()]
            policy_issues = audit.audit_icmpv6_policy(blocked)

        return (sorted(routers.values(), key=lambda f: f["address"])
                + sorted(dhcp.values(), key=lambda f: (f["address"], f["type"]))
                + sorted(hosts.values(), key=lambda f: f["address"])
                + indicators
                + config_issues
                + policy_issues)

    @staticmethod
    def _is_dhcp_server(pkt) -> bool:
        return bool(DHCP6_Advertise) and (
            pkt.haslayer(DHCP6_Advertise) or pkt.haslayer(DHCP6_Reply)
        )

    @staticmethod
    def _is_dhcp_client(pkt) -> bool:
        return bool(DHCP6_Solicit) and (pkt.haslayer(DHCP6_Solicit)
                                        or pkt.haslayer(DHCP6_Request)
                                        or pkt.haslayer(DHCP6_InfoRequest))

    def remediation(self) -> str:
        return (
            "Passive monitoring cannot be detected on the wire; defenders should assume the "
            "segment's RAs/DHCPv6 are observable and rely on RA-Guard (RFC 6105) + DHCPv6-"
            "Shield (RFC 7610) to control what is legitimately advertised."
        )
