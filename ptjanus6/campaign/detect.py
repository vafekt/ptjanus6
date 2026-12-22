"""Map recon findings to the transition mechanisms present on the segment.

The recon phase (``recon-discover`` / ``recon-monitor`` / ``recon-host-sweep``)
returns asset rows (routers with prefixes/RDNSS/PREF64, hosts, DHCPv6 servers with
their transition options) and ``transition-indicator`` findings. This module turns
that evidence into a list of :class:`Detection`s - the mechanisms a campaign should
target - keeping the *why* with each one.

The indicator -> mechanism mapping is a declarative table, so the rules are data, not
control flow; detection itself is a single pure pass over the findings and is
independent of their order.
"""
from __future__ import annotations

from ptjanus6.campaign.model import Detection

# Confidence ranking (weakest to strongest). A later, stronger signal upgrades an
# earlier, weaker one for the same mechanism.
_CONF_RANK = {"applicable": 0, "possible": 1, "likely": 2, "confirmed": 3}

# Ambient IPv6 link surface: always in play once the segment is known to be live,
# independent of any transition mechanism. These are attack *surface*, not detected
# transition mechanisms, so they carry the honest "applicable" confidence.
BASELINE_MECHANISMS = ("nd", "mld", "icmpv6", "exthdr", "frag")

MECHANISM_NAMES = {
    "nd": "Neighbor Discovery / Router Advertisement",
    "mld": "Multicast Listener Discovery",
    "icmpv6": "ICMPv6",
    "exthdr": "IPv6 extension headers",
    "frag": "IPv6 fragmentation",
    "dhcpv6": "DHCPv6",
    "dhcpv4": "DHCPv4 IPv6 signaling (options 108 / 212)",
    "dslite": "DS-Lite (IPv4-in-IPv6 softwire)",
    "mape": "MAP-E / MAP-T / lw4o6",
    "nat64": "NAT64 / DNS64",
    "xlat464": "464XLAT (CLAT / PLAT)",
    "pcp": "Port Control Protocol",
    "tunnels": "IPv6 transition tunnels",
    "snmp": "SNMP management plane",
}

# A ``transition-indicator`` finding's ``indicator`` value -> the mechanism(s) it
# implies, each with the confidence that single signal warrants.
INDICATOR_MECHANISMS: dict[str, list[tuple[str, str]]] = {
    "proto41-tunnel": [("tunnels", "confirmed")],
    "deprecated-6to4": [("tunnels", "confirmed")],
    "teredo-tunnel": [("tunnels", "confirmed")],
    "tsp-tunnel": [("tunnels", "confirmed")],
    "ayiya-tunnel": [("tunnels", "confirmed")],
    "dhcpv4-opt212-6rd": [("tunnels", "confirmed")],
    "dhcpv4-opt108-v6only": [("dhcpv4", "confirmed")],
    "softwire-ip4in6": [("dslite", "likely")],
    "b4-address-churn": [("dslite", "likely")],
    "dns64-synthesis": [("nat64", "likely"), ("xlat464", "likely")],
    "dns64-pref64-mismatch": [("nat64", "likely"), ("xlat464", "likely")],
    "pcp-third-party": [("pcp", "confirmed")],
    "pcp-no-resources": [("pcp", "confirmed")],
    "srv6-srh": [("exthdr", "confirmed")],
    "srv6-domain-breach": [("exthdr", "confirmed")],
    "deprecated-rh0": [("exthdr", "confirmed")],
    "oversized-eh-chain": [("exthdr", "confirmed")],
    "nonzero-padn": [("exthdr", "confirmed")],
    "multicast-unknown-opt-amplification": [("exthdr", "confirmed")],
    "fragmented-nd": [("frag", "confirmed")],
    "atomic-fragment": [("frag", "confirmed")],
    "ptb-below-min-mtu": [("icmpv6", "confirmed")],
}


def detect_mechanisms(findings: list[dict]) -> list[Detection]:
    """Infer the mechanisms present from recon findings.

    Pure and order-independent. Returns the detections most confident first, so a
    report leads with what was actually confirmed and ends with ambient link surface.
    """
    acc: dict[str, Detection] = {}

    def add(mechanism: str, confidence: str, reason: str) -> None:
        det = acc.get(mechanism)
        if det is None:
            acc[mechanism] = Detection(
                mechanism=mechanism,
                name=MECHANISM_NAMES.get(mechanism, mechanism),
                confidence=confidence,
                reasons=[reason],
            )
            return
        if _CONF_RANK[confidence] > _CONF_RANK[det.confidence]:
            det.confidence = confidence
        if reason not in det.reasons:
            det.reasons.append(reason)

    live = False
    for finding in findings:
        ftype = finding.get("type")
        addr = finding.get("address", "?")

        if ftype == "router":
            live = True
            pref64 = finding.get("pref64") or []
            if pref64:
                joined = ", ".join(pref64)
                add("nat64", "confirmed",
                    f"RA PREF64 option advertises NAT64 prefix {joined}")
                add("xlat464", "likely",
                    f"PREF64 {joined} present (464XLAT CLAT depends on it)")
                add("pcp", "possible",
                    "NAT64 present; PCP commonly fronts the CGN / NAT64")
        elif ftype in ("dhcp6-server", "dhcp6-client"):
            live = True
            role = ftype.split("-", 1)[1]
            add("dhcpv6", "confirmed", f"DHCPv6 {role} at {addr}")
            for tag in finding.get("transition") or []:
                if tag == "aftr-name":
                    add("dslite", "confirmed",
                        f"DHCPv6 AFTR-Name option from {addr}")
                elif tag.startswith("s46-"):
                    add("mape", "confirmed",
                        f"DHCPv6 S46 MAP container ({tag}) from {addr}")
        elif ftype == "host":
            live = True
        elif ftype == "transition-indicator":
            live = True
            reason = finding.get("detail") or finding.get("indicator", "indicator")
            for mechanism, confidence in INDICATOR_MECHANISMS.get(
                finding.get("indicator", ""), ()
            ):
                add(mechanism, confidence, reason)

    if live:
        for mechanism in BASELINE_MECHANISMS:
            add(mechanism, "applicable",
                "IPv6 segment is live (ambient link-layer attack surface)")

    return sorted(acc.values(), key=lambda d: (-_CONF_RANK[d.confidence], d.mechanism))
