"""Correctness + safety tests for the whole ``xlat464`` (464XLAT) category.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - the ``spy_send`` fixture proves it (``.total == 0``). The suite runs
as a non-root user with no network and must never send a packet. Where a test asserts a
property of a *random* field it seeds the RNG first so the result is deterministic.

What this locks in (cross-checked against survey 4 and the cited RFCs):

* clat-dad-dos (RFC 6877 Sec 6.3): REACTIVE. BPF selects NS(135); ``respond`` fires only
                on a ``::``-sourced DAD probe (and ignores a normal NS); one all-nodes
                Override NA + Target-LL option per probe. With ``--clat-addr`` set it
                answers ONLY that target's DAD. ``synthetic_trigger`` is a real DAD probe,
                so the dry-run preview builds exactly one reply.
* plat-exhaust (4 -> 3.1): ``num`` translated IPv6 flows, sources distinct and inside the
                subscriber delegated prefix (the CLAT source), one embedded NAT64 dst
                (RFC 6052 /96), TCP-SYN or UDP; next hop (gateway or the synthesised dst)
                is unicast IPv6 -> ``peer_mac`` returns the dry-run placeholder (never NS).
* clat-source-outside (4 indicator): ONE packet whose IPv6 *source* is the forged
                out-of-delegated-prefix address, dst is the embedded NAT64 address.
"""
from __future__ import annotations

import ipaddress
import random

import pytest
from scapy.layers.l2 import Ether
from scapy.layers.inet import TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
)

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode

from ptjanus6.plugins.xlat464.clat_dad import CLATDadDenial
from ptjanus6.plugins.xlat464.plat_exhaust import PLATExhaust
from ptjanus6.plugins.xlat464.clat_source import CLATSourceOutside

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"
ALL_NODES_MAC = wire.ipv6_multicast_mac(wire.ALL_NODES)  # 33:33:00:00:00:01

# Target-Link-Layer-Address option type code (RFC 4861 Sec 4.6.1); scapy names it
# ICMPv6NDOptDstLLAddr (the option carried by an NA / Redirect).
OPT_TGT_LLADDR = 2

# Well-known NAT64 / PLAT prefix (RFC 6052 / RFC 8215) and its embedding of 8.8.8.8.
NAT64_PREFIX = "64:ff9b::/96"
EMBEDDED_8888 = "64:ff9b::808:808"
# The subscriber delegated prefix the CLAT sources from (module default).
CLAT_PREFIX = "2001:db8:c1a7::/64"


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


# ============================================================ xlat464-clat-dad-dos (reactive)

def test_clat_dad_is_reactive_and_filters_neighbor_solicitations():
    plugin = CLATDadDenial()
    assert plugin.reactive is True
    assert "135" in plugin.sniff_filter(_ctx(plugin))      # BPF selects NS (ICMPv6 type 135)


def test_clat_dad_responds_only_to_unspecified_source_probe():
    plugin = CLATDadDenial()
    # A real DAD probe: the source is the unspecified address ::.
    dad = (Ether(src="02:00:00:00:00:aa")
           / IPv6(src="::", dst="ff02::1:ff00:1")
           / ICMPv6ND_NS(tgt="2001:db8:c1a7::1"))
    replies = plugin.respond(_ctx(plugin), dad)
    assert len(replies) == 1
    na = replies[0]
    assert na[ICMPv6ND_NA].type == 136
    assert na[ICMPv6ND_NA].O == 1                           # defend with Override (RFC 4862 5.4.4)
    assert na[ICMPv6ND_NA].S == 0                           # unsolicited
    assert na[ICMPv6ND_NA].R == 0
    assert na[ICMPv6ND_NA].tgt == "2001:db8:c1a7::1"        # the solicited (CLAT) target
    assert na[IPv6].src == "2001:db8:c1a7::1"               # we claim the address
    assert na[IPv6].dst == wire.ALL_NODES                   # announced to all-nodes
    assert na[IPv6].hlim == 255
    assert na[Ether].dst == ALL_NODES_MAC                   # multicast MAC -> dry-run-safe
    # The correct option for an NA is the TARGET Link-Layer Address (opt type 2),
    # which scapy names ICMPv6NDOptDstLLAddr - carrying OUR MAC as the "owner".
    assert na.haslayer(ICMPv6NDOptDstLLAddr)
    assert na[ICMPv6NDOptDstLLAddr].type == OPT_TGT_LLADDR
    assert na[ICMPv6NDOptDstLLAddr].lladdr == SRC_MAC
    assert not na.haslayer(ICMPv6NDOptSrcLLAddr)


def test_clat_dad_ignores_a_normal_neighbor_solicitation():
    plugin = CLATDadDenial()
    normal = (Ether(src="02:00:00:00:00:bb")
              / IPv6(src="2001:db8:c1a7::9", dst="ff02::1:ff00:1")   # real source, not ::
              / ICMPv6ND_NS(tgt="2001:db8:c1a7::1"))
    assert plugin.respond(_ctx(plugin), normal) == []


def test_clat_dad_addr_filter_answers_only_the_configured_target():
    plugin = CLATDadDenial()
    ctx = _ctx(plugin, opts=_opts(plugin, **{"clat-addr": "2001:db8:c1a7::1"}))
    # DAD for a DIFFERENT target -> ignored (we only deny the CLAT's own address).
    other = (Ether(src="02:00:00:00:00:aa")
             / IPv6(src="::", dst="ff02::1:ff00:2")
             / ICMPv6ND_NS(tgt="2001:db8:c1a7::2"))
    assert plugin.respond(ctx, other) == []
    # DAD for the configured target -> exactly one defending NA.
    mine = (Ether(src="02:00:00:00:00:aa")
            / IPv6(src="::", dst="ff02::1:ff00:1")
            / ICMPv6ND_NS(tgt="2001:db8:c1a7::1"))
    replies = plugin.respond(ctx, mine)
    assert len(replies) == 1
    assert replies[0][ICMPv6ND_NA].tgt == "2001:db8:c1a7::1"


def test_clat_dad_synthetic_trigger_is_a_dad_probe():
    plugin = CLATDadDenial()
    trig = plugin.synthetic_trigger(_ctx(plugin))
    assert trig[IPv6].src == "::"                           # the unspecified-source DAD probe
    assert trig.haslayer(ICMPv6ND_NS)
    # The preview path must build exactly one reply from it.
    assert len(plugin.respond(_ctx(plugin), trig)) == 1


def test_clat_dad_synthetic_trigger_tracks_clat_addr():
    plugin = CLATDadDenial()
    ctx = _ctx(plugin, opts=_opts(plugin, **{"clat-addr": "2001:db8:c1a7::abcd"}))
    trig = plugin.synthetic_trigger(ctx)
    assert trig[ICMPv6ND_NS].tgt == "2001:db8:c1a7::abcd"
    # ...and the filtered respond still fires for it (target matches).
    assert len(plugin.respond(ctx, trig)) == 1


# =================================================================== xlat464-plat-exhaust

def test_plat_exhaust_opens_num_distinct_in_prefix_flows_to_one_nat64_dst():
    random.seed(20240401)
    plugin = PLATExhaust()
    num = 20
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=num)))
    assert len(pkts) == num                                 # --num honored
    # Every flow targets the SAME embedded NAT64 destination (RFC 6052 /96 of v4-dst).
    assert {p[IPv6].dst for p in pkts} == {EMBEDDED_8888}
    assert EMBEDDED_8888 == wire.embed_ipv4(NAT64_PREFIX, "8.8.8.8")
    # Sources are distinct and all inside the subscriber delegated (CLAT) prefix.
    clat_net = ipaddress.IPv6Network(CLAT_PREFIX)
    srcs = [p[IPv6].src for p in pkts]
    assert len(set(srcs)) == num
    for s in srcs:
        assert ipaddress.IPv6Address(s) in clat_net
    for p in pkts:
        assert p[IPv6].hlim == 64
        # Next hop is the (unicast) synthesised NAT64 dst: dry-run placeholder, never NS.
        assert p[Ether].dst == wire.PLACEHOLDER_PEER_MAC
        assert p[Ether].src == SRC_MAC


def test_plat_exhaust_tcp_syn_sets_syn_flag_on_dport():
    random.seed(1)
    plugin = PLATExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=8, proto="tcp-syn", dport=443)))
    for p in pkts:
        assert p.haslayer(TCP)
        assert not p.haslayer(UDP)
        assert p[TCP].flags == "S"                          # half-open SYN
        assert p[TCP].dport == 443


def test_plat_exhaust_udp_carries_a_payload():
    random.seed(1)
    plugin = PLATExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=8, proto="udp", dport=53)))
    for p in pkts:
        assert p.haslayer(UDP)
        assert not p.haslayer(TCP)
        assert p[UDP].dport == 53
        assert len(p[UDP].payload) >= 1                     # non-empty UDP (keeps a binding)


def test_plat_exhaust_custom_prefix_and_v4dst_plumb_through():
    random.seed(1)
    plugin = PLATExhaust()
    ctx = _ctx(plugin, opts=_opts(plugin, num=6, prefix="2001:db8:64::/96", **{
        "v4-dst": "1.1.1.1", "clat-prefix": "2001:db8:aaaa::/64"}))
    pkts = plugin.build(ctx)
    expected_dst = wire.embed_ipv4("2001:db8:64::/96", "1.1.1.1")
    assert {p[IPv6].dst for p in pkts} == {expected_dst}
    src_net = ipaddress.IPv6Network("2001:db8:aaaa::/64")
    for p in pkts:
        assert ipaddress.IPv6Address(p[IPv6].src) in src_net


def test_plat_exhaust_dryrun_gateway_also_uses_placeholder_mac():
    # Gateway set: next hop is the (unicast) gateway IPv6, still placeholder in dry-run.
    random.seed(1)
    plugin = PLATExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=5, gateway="2001:db8:c1a7::1")))
    assert {p[Ether].dst for p in pkts} == {wire.PLACEHOLDER_PEER_MAC}


def test_plat_exhaust_explicit_router_mac_is_used_verbatim():
    random.seed(1)
    plugin = PLATExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=4,
                                                **{"router-mac": "02:aa:00:00:00:01"})))
    assert {p[Ether].dst for p in pkts} == {"02:aa:00:00:00:01"}


# ============================================================= xlat464-clat-source-outside

def test_clat_source_outside_emits_one_out_of_prefix_packet():
    plugin = CLATSourceOutside()
    pkts = plugin.build(_ctx(plugin))
    assert len(pkts) == 1                                   # exactly one indicator packet
    pkt = pkts[0]
    # The anomaly under test (survey 4): the IPv6 SOURCE is the forged out-of-prefix addr.
    assert pkt[IPv6].src == "2001:db8:bad::1"               # default --bogus-src
    # ...and it is NOT inside a plausible subscriber delegated prefix.
    assert ipaddress.IPv6Address(pkt[IPv6].src) not in ipaddress.IPv6Network(CLAT_PREFIX)
    # dst is the embedded NAT64 address (toward the PLAT), hlim set.
    assert pkt[IPv6].dst == EMBEDDED_8888
    assert pkt[IPv6].hlim == 64
    assert pkt.haslayer(UDP)
    # Unicast synth dst -> dry-run placeholder, never an NS.
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC
    assert pkt[Ether].src == SRC_MAC
    bytes(pkt)                                              # serialize must not emit a stray NS


def test_clat_source_outside_options_plumb_through():
    plugin = CLATSourceOutside()
    ctx = _ctx(plugin, opts=_opts(plugin, prefix="2001:db8:64::/96",
                                  **{"bogus-src": "2001:db8:dead::9", "v4-dst": "1.1.1.1"}))
    pkt = plugin.build(ctx)[0]
    assert pkt[IPv6].src == "2001:db8:dead::9"
    assert pkt[IPv6].dst == wire.embed_ipv4("2001:db8:64::/96", "1.1.1.1")


def test_clat_source_outside_explicit_router_mac_is_used_verbatim():
    plugin = CLATSourceOutside()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin,
                                               **{"router-mac": "02:ab:cd:ef:00:11"})))[0]
    assert pkt[Ether].dst == "02:ab:cd:ef:00:11"


# ============================================================== dry-run sends nothing

# plat-exhaust and clat-source both route to a *unicast* synth/gateway dst, so running
# them through peer_mac(sending=False) proves no stray Neighbor Solicitation is emitted.
PROACTIVE = [
    (PLATExhaust, {"num": 20}),
    (PLATExhaust, {"num": 8, "proto": "udp"}),
    (PLATExhaust, {"num": 8, "gateway": "2001:db8:c1a7::1"}),
    (CLATSourceOutside, {}),
]


@pytest.mark.parametrize("cls,over", PROACTIVE, ids=lambda v: getattr(v, "id", ""))
def test_proactive_dryrun_sends_nothing(cls, over, spy_send):
    random.seed(99)
    plugin = cls()
    result = plugin.run(_ctx(plugin, opts=_opts(plugin, **over)))
    assert result.packets_sent == 0
    assert result.packets_built >= 1
    for pkt in result.packets:
        bytes(pkt)                      # serializing must not emit a stray NS either
    assert spy_send.total == 0          # the hard guarantee: nothing on the wire


def test_reactive_clat_dad_dryrun_previews_one_reply_and_sends_nothing(spy_send):
    plugin = CLATDadDenial()
    result = plugin.run(_ctx(plugin))
    assert result.packets_sent == 0
    assert result.packets_built == 1    # one reply, from synthetic_trigger()
    for pkt in result.packets:
        bytes(pkt)
    assert spy_send.total == 0


def test_xlat464_reactive_and_proactive_shapes_validate():
    # The reactive DAD module declares the right shape; the two proactive ones too.
    assert CLATDadDenial.reactive is True
    assert PLATExhaust.reactive is False
    assert CLATSourceOutside.reactive is False
    for cls in (CLATDadDenial, PLATExhaust, CLATSourceOutside):
        cls.validate()                  # reserved-name / shape compliance
