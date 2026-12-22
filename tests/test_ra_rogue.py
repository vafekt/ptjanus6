"""The rogue-RA reference plugin builds correct packets and respects the safety model.

These are byte/structure-level tests - no packets touch the wire - so they run in CI
without root or a network.
"""
import pytest
from scapy.layers.inet6 import ICMPv6ND_RA, ICMPv6NDOptPrefixInfo, ICMPv6NDOptRDNSS

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
from ptjanus6.core.safety import AuthorizationError, enforce_authorization
from ptjanus6.plugins.nd.ra_rogue import RogueRA


def _ctx(**kw):
    kw.setdefault("interface", "lo")
    kw.setdefault("src_mac", "02:00:00:00:00:01")
    kw.setdefault("src_ip", "fe80::dead")
    return AttackContext(**kw)


def test_build_produces_router_advertisement():
    ctx = _ctx(opts={"prefix": "2001:db8:dead:beef::/64", "lifetime": 1800,
                     "preference": "high", "rdnss": None, "src": None})
    pkts = RogueRA().build(ctx)
    assert len(pkts) == 1
    ra = pkts[0]
    assert ra.haslayer(ICMPv6ND_RA)
    assert ra[ICMPv6ND_RA].routerlifetime == 1800
    assert ra[ICMPv6ND_RA].prf == 1  # high
    assert ra.haslayer(ICMPv6NDOptPrefixInfo)
    assert ra[ICMPv6NDOptPrefixInfo].prefix == "2001:db8:dead:beef::"
    assert ra[ICMPv6NDOptPrefixInfo].prefixlen == 64
    # Hop limit 255 is required for ND messages (RFC 4861).
    assert ra.hlim == 255


def test_rdnss_option_added_when_requested():
    ctx = _ctx(opts={"prefix": "2001:db8::/64", "lifetime": 600, "preference": "medium",
                     "rdnss": "2001:db8::53", "src": None})
    ra = RogueRA().build(ctx)[0]
    assert ra.haslayer(ICMPv6NDOptRDNSS)
    assert "2001:db8::53" in ra[ICMPv6NDOptRDNSS].dns


def test_dryrun_sends_nothing():
    plugin = RogueRA()
    ctx = _ctx(mode=RunMode.DRYRUN,
               opts={o.name: o.default for o in plugin.options()})
    result = plugin.run(ctx)
    assert result.packets_sent == 0
    assert result.packets_built == 1


def test_attack_mode_requires_authorization():
    plugin = RogueRA()
    ctx = _ctx(mode=RunMode.ATTACK, authorized=False, targets=["2001:db8::/64"],
               opts={o.name: o.default for o in plugin.options()})
    with pytest.raises(AuthorizationError):
        enforce_authorization(plugin, ctx)


def test_attack_mode_requires_target_scope():
    plugin = RogueRA()
    ctx = _ctx(mode=RunMode.ATTACK, authorized=True, targets=[],
               opts={o.name: o.default for o in plugin.options()})
    with pytest.raises(AuthorizationError):
        enforce_authorization(plugin, ctx)


def test_dryrun_never_needs_authorization():
    plugin = RogueRA()
    ctx = _ctx(mode=RunMode.DRYRUN, authorized=False, targets=[])
    # must not raise
    enforce_authorization(plugin, ctx)


def test_has_remediation_and_undo():
    plugin = RogueRA()
    assert plugin.remediation()  # pentest-report remediation text present
    ctx = _ctx(opts={o.name: o.default for o in plugin.options()})
    assert plugin.undo(ctx) is not None  # rogue RA is undoable (withdraw with lifetime 0)
