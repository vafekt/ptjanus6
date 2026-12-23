"""The rogue-RA reference plugin builds correct packets, previews in dry-run, and is
undoable (its kill-switch withdraws the advertised route).

These are byte/structure-level tests - no packets touch the wire (``spy_send`` counts
every send primitive) - so they run in CI without root or a network.
"""
from scapy.layers.inet6 import ICMPv6ND_RA, ICMPv6NDOptPrefixInfo, ICMPv6NDOptRDNSS

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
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


def test_attack_mode_sends_and_arms_undo(spy_send):
    """Attack is the default behaviour: run() sends the RA via the one send primitive and
    arms the kill-switch with the withdraw (undoable), with no authorization gate."""
    from ptjanus6.core.safety import KillSwitch

    plugin = RogueRA()
    ks = KillSwitch()
    ctx = _ctx(mode=RunMode.ATTACK, killswitch=ks, count=1,
               opts={o.name: o.default for o in plugin.options()})
    result = plugin.run(ctx)
    assert result.packets_built == 1
    assert result.packets_sent == 1
    assert result.packets_blocked == 0
    assert spy_send["sendp_l2"] == 1
    assert len(ks._undos) == 1 and ks._armed is True


def test_has_remediation_and_undo():
    plugin = RogueRA()
    assert plugin.remediation()  # pentest-report remediation text present
    ctx = _ctx(opts={o.name: o.default for o in plugin.options()})
    assert plugin.undo(ctx) is not None  # rogue RA is undoable (withdraw with lifetime 0)
