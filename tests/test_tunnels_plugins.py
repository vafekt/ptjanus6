"""Correctness + safety tests for the whole ``tunnels`` category (survey 7) plus the new
IPv4-next-hop helper ``wire.peer_mac_v4`` and the 6to4 / 6rd address math.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire. Unlike the other categories these attacks carry an IPv4 OUTER header,
so the L2 next hop is resolved over ARP via ``wire.peer_mac_v4`` - the extra safety
property locked in here is that a dry-run build NEVER calls ``scapy.layers.l2.getmacbyip``
(no ARP request) and hands back ``PLACEHOLDER_PEER_MAC`` instead. ``spy_send`` still
proves ``.total == 0`` for the send primitives.

What this locks in (cross-checked against survey 7.x and the cited RFCs):

* peer_mac_v4         : explicit wins; dry-run -> placeholder with NO ARP; sending ->
                        getmacbyip (raise on failure) (mirrors peer_mac over ARP).
* _six2four / 6to4    : 2002:WWXX:YYZZ::/48 from an IPv4, optional embedded host IPv4.
* _sixrd_source / 6rd : embeds a full IPv4 immediately after the 6rd prefix bits.
* proto41-inject (7.1): Ether/IP(proto 41)/IPv6/ICMPv6EchoRequest - IPv6-in-IPv4.
* 6rd-spoof (7.3)     : outer IP.src == outer-src; inner IPv6.src embeds spoof-v4 into the
                        6rd prefix and MUST differ from the outer IPv4 (the mismatch).
* loop (RFC 6324)     : inner dst in R2's 6to4 prefix carrying R1's IPv4, src the mirror;
                        hoplimit clamps to [1,255]; inner/outer overridable.
"""
from __future__ import annotations

import ipaddress

import pytest
from scapy.layers.l2 import Ether
from scapy.layers.inet import IP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode

from ptjanus6.plugins.tunnels.proto41_inject import Proto41Inject
from ptjanus6.plugins.tunnels.sixrd_spoof import SixRDSpoof, _sixrd_source
from ptjanus6.plugins.tunnels.loop import TunnelLoop, _isatap, _six2four

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"

# IPv4 protocol number for IPv6 encapsulation (6in4 / 6to4 / 6rd), RFC 4213 / RFC 7123.
PROTO_41 = 41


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


@pytest.fixture
def no_arp(monkeypatch):
    """Make any ARP resolution explode, so a dry-run that leaks an ARP request fails loud.

    ``peer_mac_v4`` does ``from scapy.layers.l2 import getmacbyip`` lazily inside its
    sending branch, so patching the module attribute is picked up at call time.
    """
    import scapy.layers.l2 as _l2

    def _boom(*a, **k):
        raise AssertionError("getmacbyip called during a dry-run build (ARP leak!)")

    monkeypatch.setattr(_l2, "getmacbyip", _boom, raising=False)
    return _boom


# ===================================================================== wire.peer_mac_v4

def test_peer_mac_v4_dryrun_returns_placeholder_without_arp(no_arp):
    # sending=False must NOT touch ARP and must return the obvious synthetic placeholder.
    assert wire.peer_mac_v4("192.0.2.2", "lo", sending=False) == wire.PLACEHOLDER_PEER_MAC


def test_peer_mac_v4_explicit_wins_without_arp(no_arp):
    # An explicit MAC is trusted even when sending -> ARP is never consulted.
    assert wire.peer_mac_v4("192.0.2.2", "lo", sending=True,
                            explicit="02:11:22:33:44:55") == "02:11:22:33:44:55"


def test_peer_mac_v4_sending_resolves_via_arp(monkeypatch):
    import scapy.layers.l2 as _l2
    seen = []
    monkeypatch.setattr(_l2, "getmacbyip", lambda ip: seen.append(ip) or "02:aa:bb:cc:dd:01",
                        raising=False)
    assert wire.peer_mac_v4("192.0.2.2", "lo", sending=True) == "02:aa:bb:cc:dd:01"
    assert seen == ["192.0.2.2"]            # resolved exactly the requested IPv4 over ARP


def test_peer_mac_v4_sending_raises_when_arp_fails(monkeypatch):
    import scapy.layers.l2 as _l2
    monkeypatch.setattr(_l2, "getmacbyip", lambda ip: None, raising=False)
    with pytest.raises(ValueError):
        wire.peer_mac_v4("192.0.2.2", "lo", sending=True)


# ======================================================================= 6to4 math (_six2four)

def test_six2four_no_host_is_2002_prefix():
    # 2002:WWXX:YYZZ::/48 for 192.0.2.2 (0xC0000202 -> c000:0202).
    assert _six2four("192.0.2.2") == "2002:c000:202::"


def test_six2four_with_embedded_host():
    # dst in R2's 6to4 prefix carrying R1's IPv4 (and the mirror).
    assert _six2four("192.0.2.1", host_v4="192.0.2.2") == "2002:c000:201::c000:202"
    assert _six2four("192.0.2.2", host_v4="192.0.2.1") == "2002:c000:202::c000:201"


@pytest.mark.parametrize("v4", ["0.0.0.0", "255.255.255.255", "203.0.113.9", "8.8.8.8"])
def test_six2four_is_inside_2002_slash16(v4):
    net = ipaddress.IPv6Network("2002::/16")
    assert ipaddress.IPv6Address(_six2four(v4)) in net


# ======================================================================= 6rd math (_sixrd_source)

def test_sixrd_source_embeds_ipv4_right_after_prefix():
    # The worked example from the brief: 2001:db8::/32 + 198.51.100.7 (0xC6336407).
    assert _sixrd_source("2001:db8::/32", "198.51.100.7") == "2001:db8:c633:6407::"


def test_sixrd_source_result_is_inside_the_6rd_prefix():
    net = ipaddress.IPv6Network("2001:db8::/32")
    assert ipaddress.IPv6Address(_sixrd_source("2001:db8::/32", "203.0.113.9")) in net


def test_sixrd_source_raises_when_no_room_for_32_bits():
    # A /100 prefix leaves only 28 bits - not enough to embed a full IPv4.
    with pytest.raises(ValueError):
        _sixrd_source("2001:db8::/100", "198.51.100.7")


# ===================================================================== tunnels-proto41-inject

def test_proto41_inject_wraps_ipv6_in_ipv4_protocol_41():
    plugin = Proto41Inject()
    pkt = plugin.build(_ctx(plugin))[0]
    # Outer is IPv4 protocol 41 (IPv6 encapsulation); inner is a real IPv6 packet.
    assert pkt.haslayer(IP)
    assert pkt[IP].proto == PROTO_41                    # the smuggling vector (RFC 7123)
    assert isinstance(pkt[IP].payload, IPv6)            # inner really is IPv6, under the IPv4
    assert pkt[IP].src == "203.0.113.9"                 # default --outer-src
    assert pkt[IP].dst == "192.0.2.2"                   # default --outer-dst
    assert pkt[IPv6].src == "2001:db8::1"               # default --inner-src
    assert pkt[IPv6].dst == "2001:db8::2"               # default --inner-dst
    assert pkt[IPv6].hlim == 64
    assert pkt.haslayer(ICMPv6EchoRequest)
    # IPv4 next hop, unicast: dry-run placeholder MAC, never an ARP request.
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC
    assert pkt[Ether].src == SRC_MAC


def test_proto41_inject_survives_the_wire():
    plugin = Proto41Inject()
    pkt = plugin.build(_ctx(plugin))[0]
    rt = Ether(bytes(pkt))                              # serialize + reparse
    assert rt[IP].proto == PROTO_41                     # proto-41 encapsulation survives
    assert rt.haslayer(IPv6)
    assert rt[IPv6].dst == "2001:db8::2"


def test_proto41_inject_options_plumb_through():
    plugin = Proto41Inject()
    ctx = _ctx(plugin, opts=_opts(plugin, **{
        "outer-src": "198.51.100.1", "outer-dst": "203.0.113.5",
        "inner-src": "2001:db8:aaaa::1", "inner-dst": "2001:db8:bbbb::2"}))
    pkt = plugin.build(ctx)[0]
    assert pkt[IP].src == "198.51.100.1"
    assert pkt[IP].dst == "203.0.113.5"
    assert pkt[IPv6].src == "2001:db8:aaaa::1"
    assert pkt[IPv6].dst == "2001:db8:bbbb::2"
    assert pkt[IP].proto == PROTO_41


def test_proto41_inject_explicit_dst_mac_is_used_verbatim():
    plugin = Proto41Inject()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin,
                                               **{"dst-mac": "02:ab:cd:ef:00:11"})))[0]
    assert pkt[Ether].dst == "02:ab:cd:ef:00:11"       # explicit MAC trusted, no ARP


# ========================================================================= tunnels-6rd-spoof

def test_sixrd_spoof_inner_source_embeds_spoof_v4_and_mismatches_outer():
    plugin = SixRDSpoof()
    pkt = plugin.build(_ctx(plugin))[0]
    # Outer IPv4 source is the real sender; inner 6rd source embeds a DIFFERENT IPv4.
    assert pkt[IP].src == "203.0.113.9"                 # default --outer-src (real)
    assert pkt[IP].dst == "192.0.2.1"                   # the 6rd BR
    assert pkt[IP].proto == PROTO_41
    # The embedding math: 2001:db8::/32 + 198.51.100.7 -> 2001:db8:c633:6407::.
    assert pkt[IPv6].src == "2001:db8:c633:6407::"
    assert pkt[IPv6].src == _sixrd_source("2001:db8::/32", "198.51.100.7")
    assert pkt[IPv6].dst == "2001:4860:4860::8888"      # default --inner-dst
    assert pkt[IPv6].hlim == 64
    # The MUST-drop condition (RFC 5969 Sec 9.2): embedded inner IPv4 != outer IPv4.
    embedded_v4 = ipaddress.IPv6Address(pkt[IPv6].src).packed[4:8]
    assert embedded_v4 == ipaddress.IPv4Address("198.51.100.7").packed
    assert embedded_v4 != ipaddress.IPv4Address(pkt[IP].src).packed   # the mismatch
    assert pkt[IP].src != "198.51.100.7"               # outer src is NOT the spoofed v4
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC  # IPv4 next hop, dry-run-safe


def test_sixrd_spoof_prefix_and_spoof_v4_plumb_through():
    plugin = SixRDSpoof()
    ctx = _ctx(plugin, opts=_opts(plugin, **{
        "sixrd-prefix": "2001:db8:6000::/40", "spoof-v4": "192.0.2.200",
        "outer-src": "203.0.113.1"}))
    pkt = plugin.build(ctx)[0]
    assert pkt[IPv6].src == _sixrd_source("2001:db8:6000::/40", "192.0.2.200")
    assert ipaddress.IPv6Address(pkt[IPv6].src) in ipaddress.IPv6Network("2001:db8:6000::/40")
    assert pkt[IP].src == "203.0.113.1"
    # Still a genuine mismatch for the test to be meaningful.
    assert pkt[IP].src != "192.0.2.200"


def test_sixrd_spoof_explicit_dst_mac_is_used_verbatim():
    plugin = SixRDSpoof()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin,
                                               **{"dst-mac": "02:ab:cd:ef:00:22"})))[0]
    assert pkt[Ether].dst == "02:ab:cd:ef:00:22"


# ============================================================================= tunnels-loop

def test_loop_default_seed_is_the_cross_type_isatap_6to4_pair():
    plugin = TunnelLoop()
    pkt = plugin.build(_ctx(plugin))[0]
    # Default seed (RFC 6324 Sec 3.2) is a CROSS-TYPE ISATAP<->6to4 pair (the 6to4<->6to4
    # pairing is the one that does NOT loop): inner src = ISATAP addr in R1's prefix
    # embedding R2's IPv4; inner dst = 6to4 addr in R2's prefix embedding R1's IPv4.
    assert pkt[IPv6].src == _isatap("2001:db8:a::/64", "192.0.2.2")
    assert pkt[IPv6].dst == _six2four("192.0.2.2", host_v4="192.0.2.1")
    assert pkt[IPv6].src == "2001:db8:a::5efe:c000:202"   # ISATAP ::0:5efe:w.x.y.z
    assert pkt[IPv6].dst == "2002:c000:202::c000:201"     # 6to4
    assert pkt[IPv6].hlim == 255                          # default loop budget
    assert pkt[IP].src == "203.0.113.9"                 # default --outer-src
    assert pkt[IP].dst == "192.0.2.1"                   # --outer-dst defaults to R1's IPv4
    assert pkt[IP].proto == PROTO_41
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC  # IPv4 next hop, dry-run-safe


@pytest.mark.parametrize("hoplimit,expected", [
    (0, 1),            # below floor -> clamped up to 1
    (-5, 1),
    (1, 1),
    (64, 64),
    (255, 255),
    (256, 255),        # above ceiling -> clamped down to 255
    (1000, 255),
])
def test_loop_hoplimit_clamps_to_1_255(hoplimit, expected):
    plugin = TunnelLoop()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, hoplimit=hoplimit)))[0]
    assert pkt[IPv6].hlim == expected


def test_loop_inner_src_dst_are_overridable():
    plugin = TunnelLoop()
    ctx = _ctx(plugin, opts=_opts(plugin, **{
        "inner-src": "2001:db8:1111::1", "inner-dst": "2001:db8:2222::2"}))
    pkt = plugin.build(ctx)[0]
    assert pkt[IPv6].src == "2001:db8:1111::1"
    assert pkt[IPv6].dst == "2001:db8:2222::2"


def test_loop_outer_dst_override_and_router_ipv4s_track():
    plugin = TunnelLoop()
    ctx = _ctx(plugin, opts=_opts(plugin, **{
        "r1-v4": "198.51.100.1", "r2-v4": "198.51.100.2", "outer-dst": "203.0.113.50"}))
    pkt = plugin.build(ctx)[0]
    assert pkt[IP].dst == "203.0.113.50"               # explicit outer-dst overrides R1
    assert pkt[IPv6].src == _isatap("2001:db8:a::/64", "198.51.100.2")  # ISATAP(R1 prefix, R2 v4)
    assert pkt[IPv6].dst == _six2four("198.51.100.2", host_v4="198.51.100.1")  # 6to4(R2, R1)


def test_loop_explicit_dst_mac_is_used_verbatim():
    plugin = TunnelLoop()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin,
                                               **{"dst-mac": "02:ab:cd:ef:00:33"})))[0]
    assert pkt[Ether].dst == "02:ab:cd:ef:00:33"


# ============================================================== dry-run sends nothing / no ARP

PROACTIVE = [
    (Proto41Inject, {}),
    (SixRDSpoof, {}),
    (TunnelLoop, {}),
    (TunnelLoop, {"hoplimit": 10}),
]


@pytest.mark.parametrize("cls,over", PROACTIVE, ids=lambda v: getattr(v, "id", ""))
def test_proactive_dryrun_sends_nothing_and_never_arps(cls, over, spy_send, no_arp):
    plugin = cls()
    result = plugin.run(_ctx(plugin, opts=_opts(plugin, **over)))
    assert result.packets_sent == 0
    assert result.packets_built >= 1
    for pkt in result.packets:
        assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC   # unicast IPv4 hop, no ARP
        bytes(pkt)                      # serializing must not emit anything either
    assert spy_send.total == 0          # the hard guarantee: nothing on the wire


@pytest.mark.parametrize("cls", [Proto41Inject, SixRDSpoof, TunnelLoop])
def test_tunnels_plugins_are_proactive_and_validate(cls):
    assert cls.reactive is False
    cls.validate()                      # reserved-name / shape compliance
