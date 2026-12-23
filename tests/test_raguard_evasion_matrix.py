"""Offline oracle for the RA-Guard evasion technique matrix (exthdr-raguard-evasion).

This decides the attack-DEFINING structural property with NO live target, per the
3-reviewer decision rule (build-now requires an offline-decidable oracle for the attack
property, not merely a valid packet):

  * header-chain methods (dstopt/double-dstopt/hbh/many-dstopt/rh-hide): the IPv6 base
    Next-Header is an extension header (not 58/ICMPv6), so a stateless RA-Guard that keys
    on the ICMPv6 type at the fixed post-IPv6 offset cannot find type 134 where it looks;
    AND the RA still round-trips intact so a non-conformant forwarder has a real RA to act
    on (an evasion that corrupts the RA would be a false positive).
  * fragment methods (frag/hbh-frag): the first fragment carries no parseable RA while the
    chain is a multi-fragment set (the RA lands in a later fragment, RFC 7113).

What this does NOT prove: that any real switch is fooled. That is a live consequence;
the module's efficacy stays evidence_ceiling=not-provable-here until measured on the
testbed. Every run here is dry-run and serialized, so nothing touches the wire.
"""
from __future__ import annotations

from scapy.layers.inet6 import (
    ICMPv6ND_RA,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
)
from scapy.layers.l2 import Ether
import pytest

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
from ptjanus6.plugins.exthdr.raguard_evasion import RAGuardEvasion

ICMPV6 = 58                      # IPv6 Next-Header value for ICMPv6
CHAIN_METHODS = ["dstopt", "double-dstopt", "hbh", "many-dstopt", "rh-hide"]
FRAG_METHODS = ["frag", "hbh-frag"]


def _opts(plugin, **over):
    o = {x.name: x.default for x in plugin.options()}
    o.update(over)
    return o


def _ctx(plugin, **over):
    return AttackContext(mode=RunMode.DRYRUN, opts=_opts(plugin, **over),
                         interface="lo", src_mac="02:aa:bb:cc:dd:ee", src_ip="2001:db8::66")


def _wire(pkt):
    return Ether(bytes(pkt))


@pytest.fixture
def plugin():
    return RAGuardEvasion()


@pytest.mark.parametrize("method", CHAIN_METHODS)
def test_chain_method_hides_ra_behind_extension_header(plugin, method):
    frames = plugin.build(_ctx(plugin, method=method))
    assert len(frames) == 1
    fr = _wire(frames[0])
    ip = fr[IPv6]
    # attack-defining property 1: base Next-Header is an EH, not ICMPv6 -> a fixed-offset
    # guard looking for type 134 right after the IPv6 header does not find it.
    assert ip.nh != ICMPV6, f"{method}: base nh is ICMPv6; no evasion"
    assert ip.nh in (0, 43, 60), f"{method}: unexpected base nh {ip.nh}"
    # attack-defining property 2: the RA still round-trips intact (no corruption).
    assert fr.haslayer(ICMPv6ND_RA), f"{method}: RA lost on reparse - delivers nothing"


def test_many_dstopt_exceeds_chain_depth(plugin):
    # the long-chain method must actually stack the requested number of DestOpt headers
    n = 10
    fr = _wire(plugin.build(_ctx(plugin, method="many-dstopt", eh_count=n))[0])
    depth = 0
    layer = fr[IPv6].payload
    while isinstance(layer, IPv6ExtHdrDestOpt):
        depth += 1
        layer = layer.payload
    assert depth == n, f"expected {n} stacked DestOpt headers, got {depth}"
    assert isinstance(layer, ICMPv6ND_RA)


def test_many_dstopt_clamps_to_minimum_chain(plugin):
    # eh_count below 2 is clamped so the method stays a meaningful chain
    fr = _wire(plugin.build(_ctx(plugin, method="many-dstopt", eh_count=1))[0])
    layer = fr[IPv6].payload
    depth = 0
    while isinstance(layer, IPv6ExtHdrDestOpt):
        depth += 1
        layer = layer.payload
    assert depth >= 2


def test_rh_hide_uses_unrecognized_routing_type(plugin):
    fr = _wire(plugin.build(_ctx(plugin, method="rh-hide"))[0])
    assert fr.haslayer(IPv6ExtHdrRouting)
    rt = fr[IPv6ExtHdrRouting]
    assert rt.type == 253, "rh-hide should use an experimental/unrecognized routing type"
    assert rt.segleft == 0, "segleft must be 0 so the packet is inert on-path"
    assert fr.haslayer(ICMPv6ND_RA)


@pytest.mark.parametrize("method", FRAG_METHODS)
def test_fragment_method_keeps_ra_out_of_first_fragment(plugin, method):
    frames = plugin.build(_ctx(plugin, method=method))
    assert len(frames) >= 2, f"{method}: expected a multi-fragment set"
    first = _wire(frames[0])
    # attack-defining property: the first fragment carries no parseable RA (RFC 7113);
    # a guard that inspects only the first fragment sees no RA.
    assert not first.haslayer(ICMPv6ND_RA), f"{method}: RA present in first fragment"
    # and the first filler EH family matches the method
    if method == "hbh-frag":
        assert first.haslayer(IPv6ExtHdrHopByHop)


def test_dry_run_sends_nothing(plugin, spy_send):
    for method in CHAIN_METHODS + FRAG_METHODS:
        for f in plugin.build(_ctx(plugin, method=method)):
            bytes(f)  # serialize; a serialize-time send would be caught by spy_send
    assert spy_send.total == 0
