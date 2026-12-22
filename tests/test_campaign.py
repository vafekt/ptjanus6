"""Campaign C1: mechanism detection, module selection and the result model.

Pure logic only - no engine run, no wire. The decisive test is the registry-partition
invariant (:func:`test_table_partitions_every_non_recon_module`): it ties the
``MECHANISM_MODULES`` table to the live registry so a typo or a new module that nobody
wired into a mechanism fails the suite instead of silently going unreachable.
"""
from __future__ import annotations

from ptjanus6.campaign import (
    MECHANISM_MODULES,
    CampaignResult,
    Detection,
    ModuleOutcome,
    detect_mechanisms,
    modules_for,
    select_modules,
    severity_rollup,
)
from ptjanus6.campaign.detect import BASELINE_MECHANISMS, INDICATOR_MECHANISMS
from ptjanus6.core.plugin import RunMode
from ptjanus6.core.registry import load_registry


# --------------------------------------------------------------------- helpers
def _mechs(detections: list[Detection]) -> dict[str, Detection]:
    return {d.mechanism: d for d in detections}


def _router(pref64=None, address="fe80::1"):
    return {"type": "router", "address": address, "mac": "02:00:00:00:00:01",
            "prefixes": ["2001:db8::/64"], "dns": [], "pref64": list(pref64 or [])}


def _dhcp6_server(transition=None, address="2001:db8::53"):
    f = {"type": "dhcp6-server", "address": address, "mac": "02:00:00:00:00:02"}
    if transition is not None:
        f["transition"] = list(transition)
    return f


def _indicator(indicator, address="2001:db8::9", detail=None, severity="medium"):
    return {"type": "transition-indicator", "indicator": indicator,
            "severity": severity, "address": address,
            "detail": detail or f"{indicator} detail", "rfc": "RFC 0000"}


# --------------------------------------------------------------------- detect
def test_empty_findings_detect_nothing():
    assert detect_mechanisms([]) == []


def test_host_only_segment_lights_baseline_surface():
    dets = _mechs(detect_mechanisms([{"type": "host", "address": "2001:db8::5"}]))
    # A live link with no transition evidence is still ambient link-layer surface.
    assert set(dets) == set(BASELINE_MECHANISMS)
    assert all(dets[m].confidence == "applicable" for m in BASELINE_MECHANISMS)


def test_pref64_router_confirms_nat64_and_pulls_siblings():
    dets = _mechs(detect_mechanisms([_router(pref64=["64:ff9b::/96"])]))
    assert dets["nat64"].confidence == "confirmed"
    assert "64:ff9b::/96" in dets["nat64"].reasons[0]
    assert dets["xlat464"].confidence == "likely"
    assert dets["pcp"].confidence == "possible"
    # ...and the baseline link surface still comes along.
    assert set(BASELINE_MECHANISMS).issubset(set(dets))


def test_dhcp6_aftr_name_confirms_dslite():
    dets = _mechs(detect_mechanisms([_dhcp6_server(transition=["ia-pd", "aftr-name"])]))
    assert dets["dhcpv6"].confidence == "confirmed"
    assert dets["dslite"].confidence == "confirmed"
    assert "mape" not in dets          # ia-pd alone must not imply MAP


def test_dhcp6_s46_container_confirms_mape():
    dets = _mechs(detect_mechanisms([_dhcp6_server(transition=["s46-94"])]))
    assert dets["mape"].confidence == "confirmed"
    assert "s46-94" in dets["mape"].reasons[0]


def test_proto41_indicator_confirms_tunnels():
    dets = _mechs(detect_mechanisms([_indicator("proto41-tunnel")]))
    assert dets["tunnels"].confidence == "confirmed"


def test_dns64_synthesis_is_likely_nat64_and_xlat464():
    dets = _mechs(detect_mechanisms([_indicator("dns64-synthesis", severity="info")]))
    assert dets["nat64"].confidence == "likely"
    assert dets["xlat464"].confidence == "likely"


def test_indicator_upgrades_baseline_confidence():
    # frag is baseline-applicable, but an atomic-fragment indicator makes it confirmed.
    dets = _mechs(detect_mechanisms([_indicator("atomic-fragment"),
                                     {"type": "host", "address": "2001:db8::5"}]))
    assert dets["frag"].confidence == "confirmed"
    assert dets["mld"].confidence == "applicable"


def test_reasons_accumulate_and_dedupe():
    dup = _indicator("proto41-tunnel", detail="same detail")
    dets = _mechs(detect_mechanisms([dup, dict(dup)]))
    assert dets["tunnels"].reasons == ["same detail"]   # identical reason not repeated


def test_detections_sorted_confirmed_first_applicable_last():
    dets = detect_mechanisms([_router(pref64=["64:ff9b::/96"]),
                              {"type": "host", "address": "2001:db8::5"}])
    ranks = {"confirmed": 3, "likely": 2, "possible": 1, "applicable": 0}
    seq = [ranks[d.confidence] for d in dets]
    assert seq == sorted(seq, reverse=True)
    assert dets[0].confidence == "confirmed"
    assert dets[-1].confidence == "applicable"


def test_detection_is_order_independent():
    findings = [_indicator("proto41-tunnel"), _dhcp6_server(transition=["aftr-name"]),
                _router(pref64=["64:ff9b::/96"])]
    a = {d.mechanism: d.confidence for d in detect_mechanisms(findings)}
    b = {d.mechanism: d.confidence for d in detect_mechanisms(list(reversed(findings)))}
    assert a == b


# --------------------------------------------------------------------- select
def test_modules_for_unknown_mechanism_is_empty():
    assert modules_for("does-not-exist") == ()


def test_select_returns_mechanism_modules_in_table_order():
    dets = [Detection("nat64", "NAT64", "confirmed")]
    assert select_modules(dets) == list(MECHANISM_MODULES["nat64"])


def test_select_dedupes_union_across_mechanisms():
    dets = [Detection("nat64", "NAT64", "confirmed"),
            Detection("xlat464", "464XLAT", "likely"),
            Detection("nat64", "NAT64", "confirmed")]   # repeated mechanism
    selected = select_modules(dets)
    assert len(selected) == len(set(selected))          # no duplicates
    assert selected[: len(MECHANISM_MODULES["nat64"])] == list(MECHANISM_MODULES["nat64"])


def test_select_available_filter_drops_unknown_ids():
    dets = [Detection("nat64", "NAT64", "confirmed")]
    only = {"nat64-hairpin"}
    assert select_modules(dets, available=only) == ["nat64-hairpin"]


# --------------------------------------------------------------------- model
def test_severity_rollup_orders_and_skips_unrated():
    findings = [
        {"severity": "low"}, {"severity": "high"}, {"severity": "high"},
        {"severity": "info"}, {"type": "router"},          # unrated asset -> skipped
    ]
    assert severity_rollup(findings) == {"high": 2, "low": 1, "info": 1}


def test_campaign_result_aggregates_recon_and_module_findings():
    class _R:
        findings = [{"severity": "critical", "title": "boom"}]

    result = CampaignResult(
        interface="eth0",
        mode=RunMode.DRYRUN,
        targets=["2001:db8::/64"],
        recon_findings=[_router(pref64=["64:ff9b::/96"]),
                        _indicator("proto41-tunnel", severity="info")],
        outcomes=[ModuleOutcome("nat64-pref64-rogue", "nat64", ran=True, result=_R())],
    )
    assert len(result.assets) == 1                         # the router, not the indicator
    assert {"critical", "info"}.issubset(set(result.rollup()))
    assert result.rollup()["critical"] == 1


# --------------------------------------------------------------------- invariants
def test_table_partitions_every_non_recon_module():
    """Every non-recon-category module is reachable via exactly one mechanism, and no
    mechanism names an id the registry does not hold."""
    reg = load_registry()
    real_ids = {p.id for p in reg.all()}
    recon_ids = {p.id for p in reg.in_category("recon")}
    attack_ids = real_ids - recon_ids

    table_ids: list[str] = []
    for ids in MECHANISM_MODULES.values():
        table_ids.extend(ids)

    assert len(table_ids) == len(set(table_ids)), "a module is listed under two mechanisms"
    assert set(table_ids) <= real_ids, (
        f"table names unknown id(s): {sorted(set(table_ids) - real_ids)}"
    )
    assert set(table_ids) == attack_ids, (
        f"not partitioned: missing {sorted(attack_ids - set(table_ids))}, "
        f"extra {sorted(set(table_ids) - attack_ids)}"
    )


def test_every_indicator_maps_to_known_mechanisms():
    known = set(MECHANISM_MODULES)
    for indicator, pairs in INDICATOR_MECHANISMS.items():
        for mechanism, _conf in pairs:
            assert mechanism in known, f"{indicator} -> unknown mechanism {mechanism}"
