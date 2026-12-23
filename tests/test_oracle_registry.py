"""The external oracle registry (labs/oracles/oracles.json) is complete and consistent, and
every module's emitted stimulus is STRUCTURALLY capable of its expected reaction.

This is a cloud-runnable, anti-false-positive guard - but a narrow one. It proves only:
  (1) every registered attack module has an external oracle entry (no silent drift),
  (2) evidence_ceiling is from the honest fixed set and is assigned by the registry, not by
      the module's own verify()/severity (modules may not grade themselves up), and
  (3) the frame a module actually builds carries the layers its reaction needs - so a
      regression that drops, say, the Rapid-Commit option from dhcpv6-starvation or the
      PREF64 option from nat64-pref64-rogue (making the attack inert) fails here.

It does NOT show any target reacts or suffers a consequence. That requires the live
baseline->stimulus->capture->oracle->consequence run on the reference testbed (needs a
root/NIC/Docker host); see labs/MEASUREMENT-DESIGN.md.
"""
from __future__ import annotations

import json
import os

import pytest

from ptjanus6.core.context import AttackContext, RunMode
from ptjanus6.core.registry import load_registry

_HERE = os.path.dirname(__file__)
_REGISTRY_PATH = os.path.join(_HERE, "..", "labs", "oracles", "oracles.json")
_CEILINGS = {"attacker-observable", "lab-instrumented", "reaction-only", "not-provable-here"}


def _load_oracles() -> dict:
    with open(_REGISTRY_PATH) as fh:
        return json.load(fh)


def _live_modules() -> dict:
    reg = load_registry()
    return {p.id: p for p in (c if isinstance(c, type) else type(c) for c in reg.all())}


def test_registry_covers_every_module_and_nothing_stale():
    oracles = _load_oracles()["modules"]
    live = set(_live_modules())
    registered = set(oracles)
    missing = live - registered
    stale = registered - live
    assert not missing, f"modules with no oracle entry: {sorted(missing)}"
    assert not stale, f"oracle entries for modules that no longer exist: {sorted(stale)}"


def test_every_entry_has_an_honest_ceiling_and_required_fields():
    oracles = _load_oracles()["modules"]
    for mid, entry in oracles.items():
        assert entry["evidence_ceiling"] in _CEILINGS, f"{mid}: bad ceiling {entry['evidence_ceiling']}"
        for field in ("mechanism", "vantage", "consequence", "caveat", "required_layers"):
            assert field in entry and entry[field] != "", f"{mid}: missing {field}"


def test_optional_honesty_ratchet_fields_are_well_formed():
    """structural_conformance / status (added for coverage-expansion modules) are orthogonal
    to evidence_ceiling: proving the stimulus structure offline never raises the efficacy
    ceiling. When present, they must use the declared vocabularies, and a module that is only
    structurally verified offline must still sit at not-provable-here for efficacy (no live
    measurement has happened in cloud)."""
    reg = _load_oracles()
    oracles = reg["modules"]
    conformance_vocab = set(reg.get("conformance_values", []))
    status_vocab = set(reg.get("status_values", []))
    for mid, entry in oracles.items():
        if "structural_conformance" in entry:
            tag = entry["structural_conformance"].split(":", 1)[0].strip()
            assert tag in conformance_vocab, f"{mid}: bad structural_conformance tag {tag!r}"
            # an offline structural proof must NOT be dressed up as an efficacy result
            if tag == "verified-offline":
                assert entry["evidence_ceiling"] == "not-provable-here", (
                    f"{mid}: offline structural proof must keep efficacy at not-provable-here "
                    f"until a real Kali measurement promotes it (one-way ratchet)"
                )
        if "status" in entry:
            assert entry["status"] in status_vocab, f"{mid}: bad status {entry['status']!r}"
            if entry["status"] != "measured":
                assert entry["evidence_ceiling"] == "not-provable-here", (
                    f"{mid}: unmeasured module must stay at not-provable-here"
                )


@pytest.mark.parametrize("mid", sorted(_load_oracles()["modules"]))
def test_emitted_stimulus_is_structurally_capable_of_its_reaction(mid):
    """Build the module's frame (no send) and assert it carries the layers the reaction needs.

    Catches the exact false-positive class Jensen named: a module whose packet cannot
    possibly produce the claimed reaction. Modules that emit nothing proactively (pure
    reactive / passive monitor) declare no required_layers and are skipped here - their
    reaction is proven on the live testbed, not by introspection.
    """
    entry = _load_oracles()["modules"][mid]
    required = entry["required_layers"]
    if not required:
        pytest.skip(f"{mid}: no proactive frame to introspect (reactive/passive)")
    cls = _live_modules()[mid]
    plugin = cls()
    ctx = AttackContext(
        interface="lo", src_mac="02:00:00:00:00:01", src_ip="fe80::dead",
        mode=RunMode.DRYRUN, targets=["2001:db8::/64"],
        opts={o.name: o.default for o in plugin.options()},
    )
    pkts = plugin.build(ctx)
    assert pkts, f"{mid}: build() produced no packet"
    present = {layer.__name__ for layer in pkts[0].layers()}
    missing = [layer for layer in required if layer not in present]
    assert not missing, (
        f"{mid}: emitted frame is missing layer(s) {missing} that its reaction needs "
        f"(present: {sorted(present)}); the stimulus could not produce the claimed reaction"
    )
