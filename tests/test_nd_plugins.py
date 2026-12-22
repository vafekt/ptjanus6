"""Correctness + safety tests for the whole ``nd`` (Neighbor Discovery) category.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - the ``spy_send`` fixture proves it (``.total == 0``). The suite runs
as a non-root user with no network and must never send a packet.

What this locks in, per module (cross-checked against survey 2.2.x and RFC 4861/4862):

* ra-rogue    : ICMPv6 134, hlim 255, prf high/med/low mapping (RFC 4191), PrefixInfo,
                RDNSS, *Source* Link-Layer Address (opt type 1), lifetime-0 undo.
* ra-flood    : ``num`` distinct RAs, random global-unicast /64 prefixes, random src.
* na-spoof    : ICMPv6 136, Override set / S=0 / optional R, tgt = impersonated addr,
                the *Target* Link-Layer Address option (opt type 2 = ICMPv6NDOptDstLLAddr,
                NOT SrcLLAddr), hlim 255, all-nodes default is dry-run-safe.
* dad-dos     : reactive; BPF selects NS(135); respond fires only on a ``::``-sourced
                DAD probe and ignores a normal NS; one all-nodes Override NA per probe.
* redirect    : ICMPv6 137, hlim 255, src = spoofed router LL, tgt = new first hop,
                dst = redirected destination, DstLLAddr + RedirectedHdr, unicast-safe.
* cache-exhaust: ``num`` distinct dsts inside the target /64, L2 to the router's MAC.
"""
from __future__ import annotations

import ipaddress
import random

import pytest
from scapy.layers.l2 import Ether
from scapy.layers.inet6 import (
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6ND_Redirect,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptPrefixInfo,
    ICMPv6NDOptRDNSS,
    ICMPv6NDOptRedirectedHdr,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
)

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode

from ptjanus6.plugins.nd.cache_exhaust import CacheExhaust
from ptjanus6.plugins.nd.dad_dos import DADDenial
from ptjanus6.plugins.nd.na_spoof import NASpoof
from ptjanus6.plugins.nd.ra_flood import RAFlood
from ptjanus6.plugins.nd.ra_rogue import RogueRA
from ptjanus6.plugins.nd.redirect import Redirect

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"
ALL_NODES_MAC = wire.ipv6_multicast_mac(wire.ALL_NODES)  # 33:33:00:00:00:01

# Source-/Target-Link-Layer-Address option type codes (RFC 4861 Sec 4.6.1).
OPT_SRC_LLADDR = 1  # used in RS/RA/NS
OPT_TGT_LLADDR = 2  # used in NA/Redirect  (scapy spells this ICMPv6NDOptDstLLAddr)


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


# --------------------------------------------------------------------------- ra-rogue

def test_ra_rogue_builds_router_advertisement():
    plugin = RogueRA()
    pkt = plugin.build(_ctx(plugin))[0]
    assert pkt[ICMPv6ND_RA].type == 134
    assert pkt[IPv6].hlim == 255                       # ND messages require hlim 255
    assert pkt[Ether].dst == ALL_NODES_MAC             # ff02::1 -> 33:33:00:00:00:01
    assert pkt[IPv6].dst == wire.ALL_NODES
    # An RA advertises the router's own L2 address via the SOURCE LL option (type 1).
    assert pkt.haslayer(ICMPv6NDOptSrcLLAddr)
    assert pkt[ICMPv6NDOptSrcLLAddr].type == OPT_SRC_LLADDR
    assert pkt[ICMPv6NDOptSrcLLAddr].lladdr == SRC_MAC
    pi = pkt[ICMPv6NDOptPrefixInfo]
    assert (pi.prefix, pi.prefixlen, pi.L, pi.A) == ("2001:db8:dead:beef::", 64, 1, 1)


@pytest.mark.parametrize("pref,expected", [("high", 1), ("medium", 0), ("low", 3)])
def test_ra_rogue_preference_maps_to_rfc4191(pref, expected):
    plugin = RogueRA()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, preference=pref)))[0]
    assert pkt[ICMPv6ND_RA].prf == expected


def test_ra_rogue_prefix_and_rdnss_options_plumb_through():
    plugin = RogueRA()
    ctx = _ctx(plugin, opts=_opts(plugin, prefix="2a00:1450:4001:81f::/48",
                                  rdnss="2001:4860:4860::8888"))
    pkt = plugin.build(ctx)[0]
    assert pkt[ICMPv6NDOptPrefixInfo].prefix == "2a00:1450:4001:81f::"
    assert pkt[ICMPv6NDOptPrefixInfo].prefixlen == 48
    assert pkt.haslayer(ICMPv6NDOptRDNSS)
    assert "2001:4860:4860::8888" in pkt[ICMPv6NDOptRDNSS].dns


def test_ra_rogue_src_override_plumbs_through():
    plugin = RogueRA()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, src="fe80::c0ff:ee")))[0]
    assert pkt[IPv6].src == "fe80::c0ff:ee"


def test_ra_rogue_undo_withdraws_with_lifetime_zero(monkeypatch):
    captured = []
    monkeypatch.setattr(wire, "sendp_l2", lambda pkt, iface, **k: captured.append(pkt))
    plugin = RogueRA()
    revert = plugin.undo(_ctx(plugin))
    assert revert is not None
    revert()
    assert len(captured) == 1
    w = captured[0]
    assert w[ICMPv6ND_RA].type == 134
    assert w[ICMPv6ND_RA].routerlifetime == 0           # the withdrawal
    assert w[IPv6].hlim == 255
    assert w[ICMPv6NDOptSrcLLAddr].lladdr == SRC_MAC
    # improved best-effort revert: ALSO deprecate the injected prefix (preferred/valid 0)
    assert w.haslayer(ICMPv6NDOptPrefixInfo)
    assert w[ICMPv6NDOptPrefixInfo].preferredlifetime == 0
    assert w[ICMPv6NDOptPrefixInfo].validlifetime == 0


# --------------------------------------------------------------------------- ra-flood

def test_ra_flood_num_honored_and_distinct():
    random.seed(20240101)
    plugin = RAFlood()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=16)))
    assert len(pkts) == 16                               # --num honored
    assert all(p[ICMPv6ND_RA].type == 134 and p[IPv6].hlim == 255 for p in pkts)
    # Randomised source MAC + link-local by default; prefixes distinct and global.
    assert len({p[Ether].src for p in pkts}) == 16
    assert len({p[IPv6].src for p in pkts}) == 16
    prefixes = {p[ICMPv6NDOptPrefixInfo].prefix for p in pkts}
    assert len(prefixes) == 16
    gua = ipaddress.IPv6Network("2000::/3")
    for p in pkts:
        pi = p[ICMPv6NDOptPrefixInfo]
        assert pi.prefixlen == 64
        assert ipaddress.IPv6Address(pi.prefix) in gua   # global-unicast 2000::/3
        # the advertised source LL option must match this frame's spoofed MAC
        assert p[ICMPv6NDOptSrcLLAddr].lladdr == p[Ether].src


def test_ra_flood_fixed_source_reuses_our_identity():
    plugin = RAFlood()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=4, **{"fixed-source": True})))
    assert {p[Ether].src for p in pkts} == {SRC_MAC}
    assert {p[IPv6].src for p in pkts} == {SRC_IP}


# --------------------------------------------------------------------------- na-spoof

def test_na_spoof_builds_override_na_with_target_lladdr():
    plugin = NASpoof()
    pkt = plugin.build(_ctx(plugin))[0]
    na = pkt[ICMPv6ND_NA]
    assert na.type == 136
    assert na.O == 1          # Override set by default -> replaces victim's cache entry
    assert na.S == 0          # unsolicited
    assert na.R == 0          # Router flag optional, off by default
    assert na.tgt == "fe80::1"                   # impersonated (default gateway) address
    assert pkt[IPv6].src == "fe80::1"
    assert pkt[IPv6].dst == wire.ALL_NODES
    assert pkt[IPv6].hlim == 255
    assert pkt[Ether].dst == ALL_NODES_MAC       # all-nodes default is dry-run-safe
    # The correct option for an NA is the TARGET Link-Layer Address (opt type 2),
    # which scapy (confusingly) names ICMPv6NDOptDstLLAddr - NOT SrcLLAddr.
    assert pkt.haslayer(ICMPv6NDOptDstLLAddr)
    assert pkt[ICMPv6NDOptDstLLAddr].type == OPT_TGT_LLADDR
    assert pkt[ICMPv6NDOptDstLLAddr].lladdr == SRC_MAC
    assert not pkt.haslayer(ICMPv6NDOptSrcLLAddr)


def test_na_spoof_impersonate_plumbs_and_flags_toggle():
    plugin = NASpoof()
    ctx = _ctx(plugin, opts=_opts(plugin, impersonate="2001:db8::1",
                                  router=True, **{"no-override": True}))
    pkt = plugin.build(ctx)[0]
    assert pkt[ICMPv6ND_NA].tgt == "2001:db8::1"
    assert pkt[IPv6].src == "2001:db8::1"
    assert pkt[ICMPv6ND_NA].R == 1           # --router sets R
    assert pkt[ICMPv6ND_NA].O == 0           # --no-override clears O


def test_na_spoof_unicast_victim_mac_is_used_verbatim():
    plugin = NASpoof()
    ctx = _ctx(plugin, opts=_opts(plugin, victim="2001:db8::99",
                                  **{"victim-mac": "02:11:22:33:44:55"}))
    pkt = plugin.build(ctx)[0]
    assert pkt[Ether].dst == "02:11:22:33:44:55"
    assert pkt[IPv6].dst == "2001:db8::99"


# --------------------------------------------------------------------------- dad-dos

def test_dad_is_reactive_and_filters_neighbor_solicitations():
    plugin = DADDenial()
    assert plugin.reactive is True
    assert "135" in plugin.sniff_filter(_ctx(plugin))


def test_dad_responds_only_to_unspecified_source_probe():
    plugin = DADDenial()
    ctx = _ctx(plugin)
    # A real DAD probe: source is the unspecified address ::.
    dad = (Ether(src="02:00:00:00:00:aa")
           / IPv6(src="::", dst="ff02::1:ff00:5")
           / ICMPv6ND_NS(tgt="2001:db8::5"))
    replies = plugin.respond(ctx, dad)
    assert len(replies) == 1
    na = replies[0]
    assert na[ICMPv6ND_NA].type == 136
    assert na[ICMPv6ND_NA].O == 1                       # defend with Override (RFC 4862)
    assert na[ICMPv6ND_NA].tgt == "2001:db8::5"         # the solicited target
    assert na[IPv6].src == "2001:db8::5"
    assert na[IPv6].dst == wire.ALL_NODES               # announced to all-nodes
    assert na[IPv6].hlim == 255
    assert na[Ether].dst == ALL_NODES_MAC
    assert na[ICMPv6NDOptDstLLAddr].type == OPT_TGT_LLADDR
    assert na[ICMPv6NDOptDstLLAddr].lladdr == SRC_MAC


def test_dad_ignores_a_normal_neighbor_solicitation():
    plugin = DADDenial()
    normal = (Ether(src="02:00:00:00:00:bb")
              / IPv6(src="2001:db8::2", dst="ff02::1:ff00:5")   # real source, not ::
              / ICMPv6ND_NS(tgt="2001:db8::5"))
    assert plugin.respond(_ctx(plugin), normal) == []


def test_dad_synthetic_trigger_is_a_dad_probe():
    plugin = DADDenial()
    trig = plugin.synthetic_trigger(_ctx(plugin))
    assert trig[IPv6].src == "::"
    assert trig.haslayer(ICMPv6ND_NS)
    # The preview path must build exactly one reply from it.
    assert len(plugin.respond(_ctx(plugin), trig)) == 1


# --------------------------------------------------------------------------- redirect

def test_redirect_builds_spoofed_redirect():
    plugin = Redirect()
    pkt = plugin.build(_ctx(plugin))[0]
    redir = pkt[ICMPv6ND_Redirect]
    assert redir.type == 137
    assert pkt[IPv6].hlim == 255
    assert pkt[IPv6].src == "fe80::1"              # spoofed router link-local
    assert pkt[IPv6].dst == "2001:db8::100"        # the victim
    assert redir.tgt == SRC_IP                     # new first hop defaults to us
    assert redir.dst == "2001:db8::200"            # redirected destination
    assert pkt.haslayer(ICMPv6NDOptDstLLAddr)      # Target LL addr of the new hop
    assert pkt[ICMPv6NDOptDstLLAddr].type == OPT_TGT_LLADDR
    assert pkt[ICMPv6NDOptDstLLAddr].lladdr == SRC_MAC
    assert pkt.haslayer(ICMPv6NDOptRedirectedHdr)  # echo of the triggering packet
    # unicast victim with no explicit MAC -> dry-run-safe placeholder, never an NS
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC


def test_redirect_newhop_and_victim_mac_plumb_through():
    plugin = Redirect()
    ctx = _ctx(plugin, opts=_opts(plugin, newhop="fe80::66",
                                  **{"victim-mac": "02:de:ad:be:ef:01"}))
    pkt = plugin.build(ctx)[0]
    assert pkt[ICMPv6ND_Redirect].tgt == "fe80::66"
    assert pkt[Ether].dst == "02:de:ad:be:ef:01"


# ----------------------------------------------------------------------- cache-exhaust

def test_cache_exhaust_sweeps_distinct_addresses_in_prefix():
    random.seed(20240102)
    plugin = CacheExhaust()
    net = ipaddress.IPv6Network("2001:db8:cafe::/64")
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, prefix=str(net), num=32)))
    assert len(pkts) == 32                               # --num honored
    dsts = [p[IPv6].dst for p in pkts]
    assert len(set(dsts)) == 32                          # distinct destinations
    for p in pkts:
        assert ipaddress.IPv6Address(p[IPv6].dst) in net
        assert p[IPv6].src == SRC_IP
        assert p[IPv6].hlim == 64                        # hop limit is set
        # L2-destined to the router so it must resolve each address (RFC 6583);
        # the router is unicast, so dry-run uses the safe placeholder (no NS).
        assert p[Ether].dst == wire.PLACEHOLDER_PEER_MAC


def test_cache_exhaust_router_mac_is_used_verbatim():
    plugin = CacheExhaust()
    ctx = _ctx(plugin, opts=_opts(plugin, num=4, **{"router-mac": "02:aa:00:00:00:01"}))
    pkts = plugin.build(ctx)
    assert {p[Ether].dst for p in pkts} == {"02:aa:00:00:00:01"}


# ------------------------------------------------------------------ dry-run sends nothing

PROACTIVE = [
    (RogueRA, {}),
    (RAFlood, {"num": 8}),
    (NASpoof, {}),
    (Redirect, {}),
    (CacheExhaust, {"num": 8}),
]


@pytest.mark.parametrize("cls,over", PROACTIVE, ids=lambda v: getattr(v, "id", ""))
def test_proactive_dryrun_sends_nothing(cls, over, spy_send):
    plugin = cls()
    result = plugin.run(_ctx(plugin, opts=_opts(plugin, **over)))
    assert result.packets_sent == 0
    assert result.packets_built >= 1
    for pkt in result.packets:
        bytes(pkt)                      # serializing must not emit a stray NS either
    assert spy_send.total == 0


def test_reactive_dryrun_previews_one_reply_and_sends_nothing(spy_send):
    plugin = DADDenial()
    result = plugin.run(_ctx(plugin))
    assert result.packets_sent == 0
    assert result.packets_built == 1    # one reply, from synthetic_trigger()
    for pkt in result.packets:
        bytes(pkt)
    assert spy_send.total == 0
