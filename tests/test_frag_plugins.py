"""Correctness + safety tests for the whole ``frag`` (fragmentation) category.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - the ``spy_send`` fixture proves it (``.total == 0``). The suite runs
as a non-root user with no network and must never send a packet.

What this locks in, per module (cross-checked against survey 2.6 and the cited RFCs):

* frag-overlap (RFC 5722)      : two fragments, SAME id, offset 0 (M=1) and offset 1
                                 (M=0), carrying conflicting fill so bytes 8..15 are
                                 claimed twice; the ``nexthdr`` option drives Fragment nh.
* frag-tiny    (RFC 7112)      : IPv6/DestOpt/EchoRequest fragmented so small (fragsize
                                 clamped >=56) that the FIRST fragment carries only the
                                 Destination Options header, not the ICMPv6 echo header
                                 (type 128 = 0x80), which is pushed into a later fragment.
* frag-atomic  (RFC 6946/8021) : a single packet with a Fragment header, offset 0, M=0.
* frag-flood   (reassembly DoS): ``num`` first fragments (offset 0, M=1, nh=59), each a
                                 distinct datagram (unique id); payload a multiple of 8.

Dry-run safety: every destination is unicast and no explicit dst MAC is given, so each
module must resolve the L2 destination through ``wire.peer_mac(..., sending=...)`` and
land on the obviously-synthetic placeholder (no serialize-time Neighbor Solicitation).
"""
from __future__ import annotations

import random

import pytest
from scapy.layers.l2 import Ether
from scapy.layers.inet6 import (
    ICMPv6EchoRequest,
    IPv6,
    IPv6ExtHdrFragment,
)

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, RunMode

from ptjanus6.plugins.frag.atomic import AtomicFragment
from ptjanus6.plugins.frag.flood import FragmentFlood
from ptjanus6.plugins.frag.overlap import OverlapFragments
from ptjanus6.plugins.frag.tiny import TinyFragment

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"
TARGET = "2001:db8::1"            # the module's default unicast destination

# ICMPv6 Echo Request is type 128 = 0x80; this byte is the upper-layer header marker
# that a tiny first fragment must NOT carry (RFC 7112).
ICMPV6_ECHO_REQUEST = 0x80

# A full L2 frame is Ether(14) / IPv6(40) / Fragment(8) / fragmentable-data; slicing
# from the IPv6 layer drops the Ethernet header, so [48:] is exactly the fragmentable
# bytes carried after the 40-byte IPv6 header + 8-byte Fragment header.
IPV6_PLUS_FRAG_HDR = 48


def _opts(plugin, **over):
    o = {x.name: x.default for x in plugin.options()}
    o.update(over)
    return o


def _ctx(plugin=None, *, mode=RunMode.DRYRUN, opts=None, **kw):
    kw.setdefault("interface", "lo")
    kw.setdefault("src_mac", SRC_MAC)
    kw.setdefault("src_ip", SRC_IP)
    if opts is None:
        opts = _opts(plugin) if plugin is not None else {}
    return AttackContext(mode=mode, opts=opts, **kw)


def _frag_body(pkt):
    """The fragmentable bytes a fragment carries (payload of its Fragment header)."""
    return bytes(pkt[IPv6ExtHdrFragment].payload)


# --------------------------------------------------------------------------- frag-overlap

def test_overlap_builds_two_conflicting_fragments():
    plugin = OverlapFragments()
    frags = plugin.build(_ctx(plugin))
    assert len(frags) == 2
    a, b = frags
    fa, fb = a[IPv6ExtHdrFragment], b[IPv6ExtHdrFragment]
    # Same datagram: identical Identification (RFC 5722 overlap is within ONE datagram).
    assert fa.id == fb.id
    # offset 0 (first, more-fragments) and offset 1 == byte 8 (second, last fragment).
    assert (fa.offset, fa.m) == (0, 1)
    assert (fb.offset, fb.m) == (1, 0)
    body_a, body_b = _frag_body(a), _frag_body(b)
    # Conflicting fill, and the ranges overlap: B starts at byte 8, inside A's 0..15 span,
    # so bytes 8..15 are claimed twice with different data - the RFC 5722 trigger.
    assert body_a != body_b
    assert set(body_a) == {0x11} and set(body_b) == {0x22}
    assert fb.offset * 8 < len(body_a)                 # overlap: 8 < 16
    assert pkt_dst_ip(a) == TARGET and pkt_dst_ip(b) == TARGET


def test_overlap_nexthdr_option_sets_fragment_nh():
    plugin = OverlapFragments()
    frags = plugin.build(_ctx(plugin, opts=_opts(plugin, nexthdr=58)))   # 58 = ICMPv6
    assert all(f[IPv6ExtHdrFragment].nh == 58 for f in frags)
    # default is 59 ("no next header")
    frags = plugin.build(_ctx(plugin))
    assert all(f[IPv6ExtHdrFragment].nh == 59 for f in frags)


def test_overlap_explicit_id_is_shared_by_both_fragments():
    plugin = OverlapFragments()
    frags = plugin.build(_ctx(plugin, opts=_opts(plugin, id=0xC0FFEE)))
    assert frags[0][IPv6ExtHdrFragment].id == 0xC0FFEE
    assert frags[1][IPv6ExtHdrFragment].id == 0xC0FFEE


def test_overlap_dryrun_dst_is_placeholder_mac():
    plugin = OverlapFragments()
    frags = plugin.build(_ctx(plugin))
    # unicast target, no explicit dst MAC -> dry-run-safe placeholder, never an NS
    assert all(f[Ether].dst == wire.PLACEHOLDER_PEER_MAC for f in frags)


# --------------------------------------------------------------------------- frag-tiny

def test_tiny_first_fragment_omits_upper_layer_header():
    plugin = TinyFragment()
    frags = plugin.build(_ctx(plugin))
    assert len(frags) >= 2                                       # it really fragmented
    first_body = bytes(frags[0][IPv6].payload)                   # Fragment hdr + data
    # The first fragment carries the Fragment header (8 bytes) then only the start of the
    # Destination Options header - the ICMPv6 echo header (0x80) is not present (RFC 7112).
    assert ICMPV6_ECHO_REQUEST not in bytes(frags[0][IPv6])[IPV6_PLUS_FRAG_HDR:]
    assert len(first_body) >= 8
    # ...and the upper-layer header was genuinely displaced into a later fragment.
    later = b"".join(_frag_body(f) for f in frags[1:])
    assert ICMPV6_ECHO_REQUEST in later


def test_tiny_fragsize_is_clamped_to_at_least_56():
    plugin = TinyFragment()
    # A hostile tiny fragsize (8) must be clamped up to >=56 so the chain is still built
    # with a header-only first fragment rather than degenerating.
    frags = plugin.build(_ctx(plugin, opts=_opts(plugin, fragsize=8)))
    assert len(frags) >= 2
    assert ICMPV6_ECHO_REQUEST not in bytes(frags[0][IPv6])[IPV6_PLUS_FRAG_HDR:]


def test_tiny_dryrun_dst_is_placeholder_mac():
    plugin = TinyFragment()
    frags = plugin.build(_ctx(plugin))
    assert all(f[Ether].dst == wire.PLACEHOLDER_PEER_MAC for f in frags)


# --------------------------------------------------------------------------- frag-atomic

def test_atomic_builds_single_offset0_m0_fragment():
    plugin = AtomicFragment()
    pkts = plugin.build(_ctx(plugin))
    assert len(pkts) == 1
    pkt = pkts[0]
    fh = pkt[IPv6ExtHdrFragment]
    # An atomic fragment: a whole datagram that nonetheless carries a Fragment header
    # with offset 0 and M=0 (RFC 6946; generating these is deprecated by RFC 8021).
    assert fh.offset == 0
    assert fh.m == 0
    assert pkt.haslayer(ICMPv6EchoRequest)             # a complete upper-layer payload
    assert pkt_dst_ip(pkt) == TARGET
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC  # dry-run-safe


# --------------------------------------------------------------------------- frag-flood

def test_flood_opens_num_distinct_incomplete_first_fragments():
    random.seed(20240301)
    plugin = FragmentFlood()
    num = 50
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=num, size=1280)))
    assert len(pkts) == num                                      # --num honored
    ids = [p[IPv6ExtHdrFragment].id for p in pkts]
    assert len(set(ids)) >= num - 1                              # (almost all) unique
    for p in pkts:
        fh = p[IPv6ExtHdrFragment]
        assert fh.offset == 0                                    # it is a FIRST fragment
        assert fh.m == 1                                         # more-fragments: never completed
        assert fh.nh == 59                                       # 59 = no next header
        assert len(_frag_body(p)) % 8 == 0                       # 8-octet granularity
        assert pkt_dst_ip(p) == TARGET
        assert p[Ether].dst == wire.PLACEHOLDER_PEER_MAC         # dry-run-safe


def test_flood_size_is_rounded_down_to_multiple_of_8():
    plugin = FragmentFlood()
    p = plugin.build(_ctx(plugin, opts=_opts(plugin, num=1, size=1283)))[0]
    assert len(_frag_body(p)) == 1280                            # 1283 -> 1280
    # and a too-small size floors at 8, never 0.
    p = plugin.build(_ctx(plugin, opts=_opts(plugin, num=1, size=4)))[0]
    assert len(_frag_body(p)) == 8


# --------------------------------------------------- shared helpers / contract compliance

def pkt_dst_ip(pkt):
    return pkt[IPv6].dst


FRAG_PLUGINS = [OverlapFragments, TinyFragment, AtomicFragment, FragmentFlood]


@pytest.mark.parametrize("cls", FRAG_PLUGINS, ids=lambda c: c.id)
def test_frag_plugins_validate_and_avoid_reserved_option_names(cls):
    cls.validate()                                              # declared shape is satisfied
    names = {o.name for o in cls().options()}
    assert names.isdisjoint(AttackPlugin.RESERVED_OPTION_NAMES)


def test_explicit_dst_mac_plumbs_through_without_resolution():
    # A supplied dst MAC must be used verbatim for every module (and skip ND entirely).
    for cls, over in [(OverlapFragments, {}), (TinyFragment, {}),
                      (AtomicFragment, {}), (FragmentFlood, {"num": 3})]:
        plugin = cls()
        opts = _opts(plugin, **{"dst-mac": "02:de:ad:be:ef:07", **over})
        pkts = plugin.build(_ctx(plugin, opts=opts))
        assert {p[Ether].dst for p in pkts} == {"02:de:ad:be:ef:07"}


def test_targets_scope_plumbs_into_ipv6_destination():
    plugin = AtomicFragment()
    pkt = plugin.build(_ctx(plugin, targets=["2001:db8:beef::99"]))[0]
    assert pkt[IPv6].dst == "2001:db8:beef::99"


# ------------------------------------------------------------------ dry-run sends nothing

PROACTIVE = [
    (OverlapFragments, {}),
    (TinyFragment, {}),
    (AtomicFragment, {}),
    (FragmentFlood, {"num": 8}),
]


@pytest.mark.parametrize("cls,over", PROACTIVE, ids=lambda v: getattr(v, "id", ""))
def test_frag_dryrun_sends_nothing(cls, over, spy_send):
    plugin = cls()
    result = plugin.run(_ctx(plugin, opts=_opts(plugin, **over)))
    assert result.packets_sent == 0
    assert result.packets_built >= 1
    for pkt in result.packets:
        bytes(pkt)                      # serializing must not emit a stray NS either
    assert spy_send.total == 0
