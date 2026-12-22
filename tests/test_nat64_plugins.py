"""Correctness + safety tests for the whole ``nat64`` (IPv4/IPv6 transition) category,
plus the two new transition helpers in ``core/wire.py`` (``embed_ipv4``/``random_host``).

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - the ``spy_send`` fixture proves it (``.total == 0``). The suite runs
as a non-root user with no network and must never send a packet. Where a test asserts a
property of a *random* field it seeds the RNG first so the result is deterministic.

What this locks in (cross-checked against survey 3.x and the cited RFCs):

* wire.embed_ipv4 : RFC 6052 /96 embedding - IPv4 into the low 32 bits of Pref64::/96.
* wire.random_host: a host address that is genuinely inside the given prefix.
* pref64-rogue    : RFC 8781 - Ether/IPv6(ff02::1,hlim=255)/RA/PREF64/SrcLLAddr; PREF64
                    type 38, prefix tracks the option, plc maps the prefix length, and
                    scaledlifetime = lifetime//8 (clamped to 0x1FFF). ff02::1 -> 33:33 MAC.
* pool-exhaust    : RFC 6146 Sec 5.3 - ``num`` flows, distinct in-prefix sources, one
                    embedded NAT64 destination, TCP-SYN or UDP; next hop (gateway or the
                    synthesised dst) resolves to the dry-run placeholder (never an NS).
* hairpin         : RFC 6146 Sec 5.4 - ONE packet whose IPv6 *source* is inside the
                    NAT64 prefix (the MUST-drop violation) and whose dst is also embedded.
"""
from __future__ import annotations

import ipaddress
import random

import pytest
from scapy.layers.l2 import Ether
from scapy.layers.inet import TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6ND_RA,
    ICMPv6NDOptPREF64,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
)

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode

from ptjanus6.plugins.nat64.pref64_rogue import RoguePref64, _PLC
from ptjanus6.plugins.nat64.pool_exhaust import PoolExhaust
from ptjanus6.plugins.nat64.hairpin import Hairpin

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"
ALL_NODES_MAC = wire.ipv6_multicast_mac(wire.ALL_NODES)  # 33:33:00:00:00:01

# RFC 8781: the PREF64 Router-Advertisement option carries option type 38.
PREF64_OPT_TYPE = 38
# Source-Link-Layer-Address option type code (RFC 4861 Sec 4.6.1).
OPT_SRC_LLADDR = 1

# Well-known NAT64 prefix (RFC 6052 / RFC 8215).
NAT64_PREFIX = "64:ff9b::/96"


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


# ============================================================ wire transition helpers

def test_embed_ipv4_matches_rfc6052_examples():
    # The two canonical /96 embeddings from the task brief (RFC 6052 Sec 2.2).
    assert wire.embed_ipv4("64:ff9b::/96", "8.8.8.8") == "64:ff9b::808:808"
    assert wire.embed_ipv4("64:ff9b::/96", "192.0.2.1") == "64:ff9b::c000:201"


def test_embed_ipv4_places_v4_in_low_32_bits():
    # 203.0.113.10 = 0xCB00710A -> low 32 bits of the prefix.
    out = wire.embed_ipv4("64:ff9b::/96", "203.0.113.10")
    assert out == "64:ff9b::cb00:710a"
    packed = ipaddress.IPv6Address(out).packed
    assert packed[-4:] == bytes([203, 0, 113, 10])     # literally the four octets
    assert packed[:12] == ipaddress.IPv6Address("64:ff9b::").packed[:12]  # prefix intact


def test_embed_ipv4_result_is_inside_the_prefix():
    net = ipaddress.IPv6Network(NAT64_PREFIX)
    for v4 in ("8.8.8.8", "192.0.2.1", "203.0.113.10", "1.2.3.4", "255.255.255.255"):
        assert ipaddress.IPv6Address(wire.embed_ipv4(NAT64_PREFIX, v4)) in net


def test_embed_ipv4_handles_a_custom_prefix():
    out = wire.embed_ipv4("2001:db8:64::/96", "8.8.4.4")
    assert out == "2001:db8:64::808:404"
    assert ipaddress.IPv6Address(out) in ipaddress.IPv6Network("2001:db8:64::/96")


def test_embed_ipv4_masks_host_bits_of_a_dirty_prefix():
    # strict=False: any stray low bits in the given prefix are cleared before embedding.
    assert wire.embed_ipv4("64:ff9b::dead:beef/96", "8.8.8.8") == "64:ff9b::808:808"


@pytest.mark.parametrize("prefix", [
    "2001:db8:aaaa::/64",
    "64:ff9b::/96",
    "2001:db8::/48",
    "fd00::/8",
])
def test_random_host_is_inside_prefix(prefix):
    random.seed(0xC0FFEE)
    net = ipaddress.IPv6Network(prefix)
    for _ in range(64):
        assert ipaddress.IPv6Address(wire.random_host(prefix)) in net


def test_random_host_produces_variety_within_a_64():
    random.seed(1234)
    hosts = {wire.random_host("2001:db8:aaaa::/64") for _ in range(50)}
    assert len(hosts) == 50                            # 64 random host bits -> distinct


def test_random_host_on_a_128_is_the_single_address():
    # 128-prefixlen means zero host bits: the only member is the address itself.
    assert wire.random_host("2001:db8::1/128") == "2001:db8::1"


# =================================================================== nat64-pref64-rogue

def test_pref64_rogue_builds_ra_with_pref64_and_srclladdr():
    plugin = RoguePref64()
    pkt = plugin.build(_ctx(plugin))[0]
    # Ether/IPv6(dst=ff02::1,hlim=255)/ICMPv6ND_RA/PREF64/SrcLLAddr (RFC 8781).
    assert pkt[ICMPv6ND_RA].type == 134
    assert pkt[IPv6].dst == wire.ALL_NODES
    assert pkt[IPv6].hlim == 255                        # ND messages require hlim 255
    assert pkt[Ether].dst == ALL_NODES_MAC              # ff02::1 -> 33:33:00:00:00:01
    pr = pkt[ICMPv6NDOptPREF64]
    assert pr.type == PREF64_OPT_TYPE                   # option type 38
    assert pr.prefix == "2001:db8:64::"                 # tracks the --prefix option
    assert pr.plc == 0                                  # default /96 -> code 0
    assert pr.scaledlifetime == 1800 // 8               # lifetime in units of 8s
    # An RA advertises the router's own L2 address via the SOURCE LL option (type 1).
    assert pkt.haslayer(ICMPv6NDOptSrcLLAddr)
    assert pkt[ICMPv6NDOptSrcLLAddr].type == OPT_SRC_LLADDR
    assert pkt[ICMPv6NDOptSrcLLAddr].lladdr == SRC_MAC


def test_pref64_rogue_round_trips_on_the_wire():
    plugin = RoguePref64()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, prefix="2001:db8:cafe::/64")))[0]
    rt = Ether(bytes(pkt))                              # serialize + reparse
    pr = rt[ICMPv6NDOptPREF64]
    assert pr.type == PREF64_OPT_TYPE
    assert pr.prefix == "2001:db8:cafe::"
    assert pr.plc == 1                                  # /64 -> code 1 survives the wire


@pytest.mark.parametrize("plen,code", sorted(_PLC.items()))
def test_pref64_rogue_plc_maps_prefix_length(plen, code):
    plugin = RoguePref64()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, prefix=f"2001:db8::/{plen}")))[0]
    assert pkt[ICMPv6NDOptPREF64].plc == code
    # ...and the RA/IPv6 routerlifetime tracks --lifetime regardless of prefix length.
    assert pkt[ICMPv6ND_RA].routerlifetime == 1800


def test_pref64_rogue_unknown_prefix_length_falls_back_to_zero():
    plugin = RoguePref64()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, prefix="2001:db8::/60")))[0]
    assert pkt[ICMPv6NDOptPREF64].plc == 0             # not in _PLC -> default 0


@pytest.mark.parametrize("lifetime,expected", [
    (0, 0),
    (8, 1),
    (1800, 225),
    (10 ** 9, 0x1FFF),       # 125_000_000 clamps to the 13-bit max
])
def test_pref64_rogue_scaledlifetime_scales_and_clamps(lifetime, expected):
    plugin = RoguePref64()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, lifetime=lifetime)))[0]
    assert pkt[ICMPv6NDOptPREF64].scaledlifetime == expected
    assert pkt[ICMPv6NDOptPREF64].scaledlifetime <= 0x1FFF


def test_pref64_rogue_prefix_and_src_plumb_through():
    plugin = RoguePref64()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, prefix="2001:db8:64::/96",
                                               src="fe80::c0ff:ee")))[0]
    assert pkt[IPv6].src == "fe80::c0ff:ee"
    assert pkt[ICMPv6NDOptPREF64].prefix == "2001:db8:64::"


# ===================================================================== nat64-pool-exhaust

def test_pool_exhaust_opens_num_distinct_in_prefix_flows_to_one_nat64_dst():
    random.seed(20240201)
    plugin = PoolExhaust()
    num = 20
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=num)))
    assert len(pkts) == num                             # --num honored
    # Every flow targets the SAME embedded NAT64 destination (RFC 6052 /96 of v4-dst).
    embedded = wire.embed_ipv4("64:ff9b::/96", "8.8.8.8")
    assert {p[IPv6].dst for p in pkts} == {embedded}
    assert embedded == "64:ff9b::808:808"
    # Sources are distinct and all inside the configured source prefix (binding churn).
    src_net = ipaddress.IPv6Network("2001:db8:aaaa::/64")
    srcs = [p[IPv6].src for p in pkts]
    assert len(set(srcs)) == num
    for s in srcs:
        assert ipaddress.IPv6Address(s) in src_net
    for p in pkts:
        assert p[IPv6].hlim == 64


def test_pool_exhaust_tcp_syn_sets_syn_flag_on_dport():
    random.seed(1)
    plugin = PoolExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=8, proto="tcp-syn", dport=443)))
    for p in pkts:
        assert p.haslayer(TCP)
        assert not p.haslayer(UDP)
        assert p[TCP].flags == "S"                      # half-open SYN
        assert p[TCP].dport == 443


def test_pool_exhaust_udp_carries_a_payload():
    random.seed(1)
    plugin = PoolExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=8, proto="udp", dport=53)))
    for p in pkts:
        assert p.haslayer(UDP)
        assert not p.haslayer(TCP)
        assert p[UDP].dport == 53
        assert len(p[UDP].payload) >= 1                 # non-empty UDP (keeps a binding)


def test_pool_exhaust_dryrun_synth_dst_uses_placeholder_mac():
    # No gateway: next hop is the synthesised NAT64 dst (unicast). In dry-run peer_mac
    # must hand back the obvious placeholder, NEVER an NS to resolve it.
    random.seed(1)
    plugin = PoolExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=5)))
    assert {p[Ether].dst for p in pkts} == {wire.PLACEHOLDER_PEER_MAC}


def test_pool_exhaust_dryrun_gateway_also_uses_placeholder_mac():
    # Gateway set: next hop is the (unicast) gateway, still placeholder in dry-run.
    random.seed(1)
    plugin = PoolExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=5,
                                                gateway="2001:db8:aaaa::1")))
    assert {p[Ether].dst for p in pkts} == {wire.PLACEHOLDER_PEER_MAC}


def test_pool_exhaust_explicit_router_mac_is_used_verbatim():
    random.seed(1)
    plugin = PoolExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=4,
                                                **{"router-mac": "02:aa:00:00:00:01"})))
    assert {p[Ether].dst for p in pkts} == {"02:aa:00:00:00:01"}


# ========================================================================= nat64-hairpin

def test_hairpin_source_is_inside_the_nat64_prefix():
    plugin = Hairpin()
    pkt = plugin.build(_ctx(plugin))[0]
    net = ipaddress.IPv6Network(NAT64_PREFIX)
    src = ipaddress.IPv6Address(pkt[IPv6].src)
    dst = ipaddress.IPv6Address(pkt[IPv6].dst)
    # The violation under test (RFC 6146 Sec 5.4): source is INSIDE Pref64::/n.
    assert src in net
    assert dst in net                                   # dst is also an embedded addr
    assert src != dst
    # Both are the exact RFC 6052 embeddings of the configured v4 addresses.
    assert pkt[IPv6].src == wire.embed_ipv4(NAT64_PREFIX, "203.0.113.10")
    assert pkt[IPv6].dst == wire.embed_ipv4(NAT64_PREFIX, "8.8.8.8")
    assert pkt[IPv6].hlim == 64
    assert pkt.haslayer(UDP)


def test_hairpin_builds_exactly_one_packet():
    plugin = Hairpin()
    assert len(plugin.build(_ctx(plugin))) == 1


def test_hairpin_custom_v4_endpoints_plumb_through():
    plugin = Hairpin()
    ctx = _ctx(plugin, opts=_opts(plugin, prefix="2001:db8:64::/96",
                                  **{"v4-src": "198.51.100.7", "v4-dst": "1.1.1.1"}))
    pkt = plugin.build(ctx)[0]
    net = ipaddress.IPv6Network("2001:db8:64::/96")
    assert pkt[IPv6].src == wire.embed_ipv4("2001:db8:64::/96", "198.51.100.7")
    assert pkt[IPv6].dst == wire.embed_ipv4("2001:db8:64::/96", "1.1.1.1")
    assert ipaddress.IPv6Address(pkt[IPv6].src) in net   # still the violation


def test_hairpin_dryrun_uses_placeholder_mac():
    plugin = Hairpin()
    pkt = plugin.build(_ctx(plugin))[0]
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC   # unicast synth dst, no NS


# ============================================================== dry-run sends nothing

# pool-exhaust and hairpin both route to a *unicast* synth/gateway dst, so running them
# through peer_mac(sending=False) proves no stray Neighbor Solicitation is emitted.
PROACTIVE = [
    (RoguePref64, {}),
    (PoolExhaust, {"num": 20}),
    (PoolExhaust, {"num": 8, "proto": "udp"}),
    (PoolExhaust, {"num": 8, "gateway": "2001:db8:aaaa::1"}),
    (Hairpin, {}),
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


@pytest.mark.parametrize("cls", [RoguePref64, PoolExhaust, Hairpin])
def test_nat64_plugins_are_proactive_and_validate(cls):
    assert cls.reactive is False
    cls.validate()                      # reserved-name / shape compliance
