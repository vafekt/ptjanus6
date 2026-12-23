"""Choose which attack modules a detected mechanism unlocks.

A declarative table maps each mechanism to the modules that target it, ordered the way
a tester would reach for them (most direct / highest leverage first). Selection is the
de-duplicated union over the detected mechanisms, optionally filtered to the modules a
registry actually holds - so a stale id can never be selected into a run.

The table partitions every non-recon attack module exactly once (enforced by tests), so
a campaign can in principle exercise the whole arsenal and no module is ever orphaned.
"""
from __future__ import annotations

from collections.abc import Iterable

from ptjanus6.campaign.model import Detection

MECHANISM_MODULES: dict[str, tuple[str, ...]] = {
    "nd": (
        "nd-ra-rogue", "nd-ra-dnr-spoof", "nd-ra-flood", "nd-na-spoof",
        "nd-redirect", "nd-dad-dos", "nd-cache-exhaust",
    ),
    "mld": ("mld-query-rogue", "mld-report-inject", "mld-done-leave"),
    "icmpv6": ("icmpv6-ptb-blackhole", "icmpv6-echo-flood", "icmpv6-node-info"),
    "exthdr": (
        "exthdr-rh0", "exthdr-srh-inject", "exthdr-hbh-abuse", "exthdr-padn-covert",
        "exthdr-flowlabel-covert", "exthdr-unknown-option", "exthdr-raguard-evasion",
    ),
    "frag": ("frag-atomic", "frag-overlap", "frag-tiny", "frag-flood"),
    "dhcpv6": ("dhcpv6-rogue-server", "dhcpv6-dnr-spoof", "dhcpv6-starvation"),
    "dhcpv4": ("dhcpv4-opt108-suppress",),
    "dslite": (
        "dslite-aftr-name-spoof", "dslite-b4-spoof",
        "dslite-aftr-exhaust", "dslite-softwire-frag-dos",
    ),
    "mape": ("mape-s46-spoof", "mape-port-inject", "mape-ce-exhaust", "mape-br-frag"),
    "mapt": ("mapt-fragid-collision",),
    "lw4o6": ("lw4o6-port-exhaust",),
    "nat64": ("nat64-pref64-rogue", "nat64-pool-exhaust", "nat64-hairpin", "nat64-dns64-dnssec"),
    "xlat464": (
        "xlat464-clat-source-outside", "xlat464-clat-dad-dos", "xlat464-plat-exhaust",
    ),
    "pcp": ("pcp-third-party-probe",),
    "tunnels": (
        "tunnels-proto41-inject", "tunnels-6rd-spoof",
        "tunnels-6rd-provision-spoof", "tunnels-isatap-spoof", "tunnels-loop",
    ),
    "snmp": ("snmp-recon", "snmp-transition-enum", "snmp-set-abuse"),
}


def modules_for(mechanism: str) -> tuple[str, ...]:
    """The attack modules a single mechanism unlocks (empty tuple if unknown)."""
    return MECHANISM_MODULES.get(mechanism, ())


def select_modules(
    detections: Iterable[Detection],
    *,
    available: Iterable[str] | None = None,
) -> list[str]:
    """De-duplicated, ordered union of the modules the detections unlock.

    ``available`` (e.g. the ids a live registry holds) filters the result so only
    modules that actually exist are selected. Order follows the mechanism order of
    ``detections`` first, then the table's within-mechanism order.
    """
    known = set(available) if available is not None else None
    out: list[str] = []
    seen: set[str] = set()
    for det in detections:
        for module_id in MECHANISM_MODULES.get(det.mechanism, ()):
            if known is not None and module_id not in known:
                continue
            if module_id not in seen:
                seen.add(module_id)
                out.append(module_id)
    return out
