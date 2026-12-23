"""The transport-agnostic service surface (:mod:`ptjanus6.mcp.service`).

These tests prove the gate-free behaviour: ``attack`` is the default and, given an
interface, it actually SENDS (there is no authorization refusal); ``dry-run`` sends
nothing; the only refusals are usability guards. They must pass with NO ``mcp`` SDK
installed - the service never imports it. ``spy_send`` asserts exactly how many frames
reached the (monkeypatched) wire.
"""
from __future__ import annotations

from ptjanus6.mcp import service

# The seven "gap" modules the registry must expose.
GAP_IDS = [
    "exthdr-srh-inject",
    "exthdr-flowlabel-covert",
    "dhcpv6-dnr-spoof",
    "nd-ra-dnr-spoof",
    "tunnels-isatap-spoof",
    "nat64-dns64-dnssec",
    "recon-policy-parity",
]

# A DHCPv6 server advertising the DS-Lite AFTR-Name option (RFC 6334).
AFTR_FINDING = {
    "type": "dhcp6-server",
    "address": "fe80::dead",
    "transition": ["aftr-name"],
    "severity": "high",
}


# --------------------------------------------------------------------- list_capabilities


def test_list_capabilities_has_56_modules_including_gap_ids():
    caps = service.list_capabilities()
    assert len(caps) == 56
    ids = {c["id"] for c in caps}
    for gap in GAP_IDS:
        assert gap in ids


def test_list_capabilities_entry_shape():
    caps = service.list_capabilities()
    entry = next(c for c in caps if c["id"] == "nd-ra-rogue")
    for key in (
        "id", "name", "category", "shape", "aliases", "description",
        "survey_ref", "rfc_refs", "severity", "efficacy",
        "active", "reactive", "dangerous", "requires_root",
    ):
        assert key in entry
    assert entry["shape"] in ("proactive", "reactive", "active-recon")
    assert isinstance(entry["aliases"], list)
    assert isinstance(entry["rfc_refs"], list)
    for flag in ("active", "reactive", "dangerous", "requires_root"):
        assert isinstance(entry[flag], bool)


# --------------------------------------------------------------------- describe_module


def test_describe_module_option_schema_isatap_public_is_flag():
    desc = service.describe_module("tunnels-isatap-spoof")
    assert desc["id"] == "tunnels-isatap-spoof"
    assert isinstance(desc["remediation"], str)
    opts = {o["name"]: o for o in desc["options"]}
    public = opts["public"]
    assert public["is_flag"] is True
    assert public["type"] == "flag"
    # a non-flag option reports its python type name
    assert all(
        set(o) == {"name", "help", "default", "type", "choices", "is_flag"}
        for o in desc["options"]
    )


def test_describe_module_unknown():
    assert service.describe_module("no-such-module") == {
        "error": "unknown_module",
        "module_id": "no-such-module",
    }


# --------------------------------------------------------------------------- run_module


def test_run_module_attack_is_default_and_sends(spy_send):
    out = service.run_module(
        "nd-ra-rogue", target="2001:db8::/64", interface="lo"
    )
    assert "error" not in out                 # no authorization refusal: the gate is gone
    assert out["mode"] == "attack"            # attack is the default mode
    assert out["packets_sent"] >= 1
    assert spy_send.total > 0


def test_run_module_dry_run_sends_nothing(spy_send):
    out = service.run_module(
        "exthdr-srh-inject", mode="dry-run", target="2001:db8::1"
    )
    assert "error" not in out
    assert out["mode"] == "dry-run"
    assert out["packets_built"] >= 1
    assert out["packets_sent"] == 0
    assert spy_send.total == 0


def test_run_module_interface_required_in_attack_mode(spy_send):
    out = service.run_module("nd-ra-rogue", target="2001:db8::/64")
    assert out == {"error": "interface_required"}
    assert spy_send.total == 0


def test_run_module_invalid_count():
    out = service.run_module("nd-ra-rogue", mode="dry-run", count=0)
    assert out["error"] == "invalid_count"


def test_run_module_invalid_mode():
    out = service.run_module("nd-ra-rogue", mode="sideways")
    assert out["error"] == "invalid_mode"


def test_run_module_unknown():
    assert service.run_module("no-such-module") == {
        "error": "unknown_module",
        "module_id": "no-such-module",
    }


def test_run_module_merges_options_over_defaults():
    # An agent-supplied option is honoured; an unknown key is ignored (not an error).
    out = service.run_module(
        "exthdr-srh-inject",
        options={"segments": "2001:db8:a::1,2001:db8:b::1,2001:db8:c::1", "bogus": 1},
        mode="dry-run",
        target="2001:db8::1",
    )
    assert "error" not in out
    assert out["packets_built"] >= 1


# ------------------------------------------------------------------------------- detect


def test_detect_aftr_name_finding():
    dets = service.detect([AFTR_FINDING])
    assert dets, "an AFTR-Name finding must detect at least DS-Lite + DHCPv6"
    for d in dets:
        assert set(d) == {"mechanism", "name", "confidence", "reasons"}
        assert isinstance(d["reasons"], list)
    mechanisms = {d["mechanism"] for d in dets}
    assert "dslite" in mechanisms


# ------------------------------------------------------------------------- run_campaign


def test_run_campaign_dry_run_serializes(spy_send):
    out = service.run_campaign(
        mode="dry-run", target="2001:db8::1", recon_findings=[AFTR_FINDING]
    )
    for key in ("detections", "selected_modules", "outcomes", "rollup", "all_findings"):
        assert key in out
    assert out["mode"] == "dry-run"
    assert out["detections"], "the supplied AFTR finding should yield detections"
    assert spy_send.total == 0


def test_run_campaign_interface_required_in_attack_mode(spy_send):
    out = service.run_campaign(mode="attack", target="2001:db8::1")
    assert out == {"error": "interface_required"}
    assert spy_send.total == 0


def test_run_campaign_invalid_mode():
    assert service.run_campaign(mode="sideways")["error"] == "invalid_mode"
