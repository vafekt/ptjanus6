"""Correctness + safety tests for the whole ``dslite`` (DS-Lite / RFC 6333) category.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - the ``spy_send`` fixture proves it (``.total == 0``). The suite runs
as a non-root user with no network and must never send a packet. Where a test asserts a
property of a *random* field it seeds the RNG first so the result is deterministic.

The defining invariant of a DS-Lite softwire is that it is IPv4-in-IPv6: the OUTER IPv6
Next Header is 4 (IPv4), which scapy produces for ``IPv6()/IP()`` and ``nh=4`` on a
Fragment header. The AFTR (the outer IPv6 destination) sits on the provider access
segment and is on-link, so unicast L2 goes through ``wire.peer_mac(..., sending=False)``
which in dry-run returns ``PLACEHOLDER_PEER_MAC`` and never emits a Neighbor Solicitation.

What this locks in (cross-checked against survey 5.x and RFC 6333 / Al-Azzawi & Lencse,
Electronics 2023):

* b4-spoof (5.2)    : Ether/IPv6(src=<spoofed B4>,dst=AFTR,nh=4)/IP(inner)/<L4>. The outer
                      source is the *victim* B4 (the attribution forgery, RFC 6333 Sec 6.6
                      has no endpoint auth); inner IPv4 src/dst track the options; proto
                      switches tcp-syn -> TCP SYN on dport, udp -> UDP, icmp -> ICMP.
* aftr-exhaust (5.1): ``num`` softwire DNS flows IPv6(src=B4,dst=AFTR,nh=4)/IP(src,dst=
                      resolver)/UDP(random sport, dport 53)/DNS. Without --churn every
                      outer source is the one B4; with --churn the outer source rotates
                      *within* the delegated prefix (RFC 7785 churn). Each flow is a fresh
                      binding (distinct source port).
* softwire-frag (5.3): ``num`` incomplete first fragments IPv6(src=B4,dst=AFTR)/
                      IPv6ExtHdrFragment(offset=0, M=1, nh=4, unique id)/Raw. The inner
                      Next Header is 4 (softwire); the fragmentable payload is clamped to a
                      multiple of 8 octets (RFC 8200 non-last-fragment rule).
"""
from __future__ import annotations

import ipaddress
import random

import pytest
from scapy.layers.l2 import Ether
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.dns import DNS
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode

from ptjanus6.plugins.dslite.b4_spoof import B4Spoof
from ptjanus6.plugins.dslite.aftr_exhaust import AFTRExhaust
from ptjanus6.plugins.dslite.softwire_frag import SoftwireFragDoS

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"

# IPv6 Next Header value for IPv4 (the DS-Lite softwire encapsulation, RFC 6333 / RFC 2473).
NH_IPV4 = 4
# IPv6 Next Header value for a Fragment extension header (RFC 8200).
NH_FRAGMENT = 44

AFTR = "2001:db8:a::1"                       # default AFTR softwire address (unicast, on-link)
B4 = "2001:db8:b4::2"                         # default B4 outer source
DELEGATED_PREFIX = "2001:db8:b400::/56"       # default --delegated-prefix (RFC 7785 /56)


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


# ==================================================================== dslite-b4-spoof (5.2)

def test_b4_spoof_builds_spoofed_softwire():
    plugin = B4Spoof()
    pkt = plugin.build(_ctx(plugin))[0]
    # Outer IPv6 is the softwire: source is the *spoofed* victim B4, dst is the AFTR, and
    # the Next Header is 4 (IPv4-in-IPv6) - the forged-attribution attack of RFC 6333 Sec 6.6.
    assert pkt[IPv6].src == B4                 # the invariant: outer source == spoofed B4
    assert pkt[IPv6].dst == AFTR
    assert pkt[IPv6].nh == NH_IPV4             # IPv6()/IP() => outer nh 4 (softwire)
    # Inner IPv4 packet tracks the options; default proto is a TCP SYN to --dport.
    assert pkt.haslayer(IP)
    assert pkt[IP].src == "192.168.1.100"
    assert pkt[IP].dst == "203.0.113.1"
    assert pkt[TCP].flags == "S"
    assert pkt[TCP].dport == 80
    # AFTR is unicast and on-link; dry-run peer_mac hands back the placeholder, never an NS.
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC
    assert pkt[Ether].src == SRC_MAC
    bytes(pkt)                                 # serialize must not emit a stray NS


@pytest.mark.parametrize("proto,present,absent", [
    ("tcp-syn", TCP, (UDP, ICMP)),
    ("udp", UDP, (TCP, ICMP)),
    ("icmp", ICMP, (TCP, UDP)),
])
def test_b4_spoof_proto_switch(proto, present, absent):
    plugin = B4Spoof()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, proto=proto)))[0]
    assert pkt.haslayer(present)
    for layer in absent:
        assert not pkt.haslayer(layer)
    # The transport rides inside the inner IPv4 packet, under the nh==4 softwire.
    assert pkt[IPv6].nh == NH_IPV4
    assert pkt[IP].haslayer(present)
    if proto == "tcp-syn":
        assert pkt[TCP].flags == "S"


def test_b4_spoof_options_plumb_through():
    plugin = B4Spoof()
    ctx = _ctx(plugin, opts=_opts(plugin, aftr="2001:db8:cafe::9", b4="2001:db8:b4::ff",
                                  **{"inner-src": "10.0.0.5", "inner-dst": "198.51.100.9"},
                                  proto="udp", dport=5353))
    pkt = plugin.build(ctx)[0]
    assert pkt[IPv6].src == "2001:db8:b4::ff"      # spoofed outer source follows --b4
    assert pkt[IPv6].dst == "2001:db8:cafe::9"     # outer destination follows --aftr
    assert pkt[IP].src == "10.0.0.5"
    assert pkt[IP].dst == "198.51.100.9"
    assert pkt[UDP].dport == 5353


def test_b4_spoof_explicit_aftr_mac_is_used_verbatim():
    plugin = B4Spoof()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, **{"aftr-mac": "02:ab:cd:ef:00:11"})))[0]
    assert pkt[Ether].dst == "02:ab:cd:ef:00:11"   # explicit MAC trusted, no ND


def test_b4_spoof_nh4_survives_the_wire():
    plugin = B4Spoof()
    pkt = plugin.build(_ctx(plugin))[0]
    rt = Ether(bytes(pkt))                          # serialize + reparse
    assert rt[IPv6].nh == NH_IPV4                   # softwire encapsulation survives
    assert rt[IPv6].src == B4
    assert rt.haslayer(IP) and rt.haslayer(TCP)
    assert rt[TCP].flags == "S"


# ================================================================ dslite-aftr-exhaust (5.1)

def test_aftr_exhaust_opens_num_dns_flows_through_the_aftr():
    random.seed(20240501)
    plugin = AFTRExhaust()
    num = 16
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=num)))
    assert len(pkts) == num                         # --num honored
    for p in pkts:
        # Outer softwire: our one B4 -> AFTR, nh 4; no churn so every source is the same B4.
        assert p[IPv6].src == B4
        assert p[IPv6].dst == AFTR
        assert p[IPv6].nh == NH_IPV4
        # Inner: a DNS/UDP query to the outside resolver on port 53 (RFC 6333 Sec 4.2 binding).
        assert p[IP].dst == "8.8.8.8"
        assert p[IP].src == "192.168.1.100"
        assert p[UDP].dport == 53
        assert p.haslayer(DNS)
        # AFTR is unicast + on-link: dry-run peer_mac => placeholder, never an NS.
        assert p[Ether].dst == wire.PLACEHOLDER_PEER_MAC
    # Each flow is a distinct binding: the inner source ports vary.
    assert len({p[UDP].sport for p in pkts}) > 1


def test_aftr_exhaust_churn_rotates_source_within_delegated_prefix():
    random.seed(20240502)
    plugin = AFTRExhaust()
    num = 20
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=num, churn=True)))
    net = ipaddress.IPv6Network(DELEGATED_PREFIX)
    srcs = [p[IPv6].src for p in pkts]
    # --churn rotates the OUTER B4 address (RFC 7785): sources vary, each a fresh port quota.
    assert len(set(srcs)) == num
    # ...but every churned source stays inside the subscriber's delegated prefix.
    for s in srcs:
        assert ipaddress.IPv6Address(s) in net
    # Churn only touches the outer source; the inner flow is unchanged.
    for p in pkts:
        assert p[IPv6].dst == AFTR
        assert p[IPv6].nh == NH_IPV4
        assert p[IP].dst == "8.8.8.8"
        assert p[UDP].dport == 53


def test_aftr_exhaust_resolver_and_inner_src_plumb_through():
    plugin = AFTRExhaust()
    ctx = _ctx(plugin, opts=_opts(plugin, num=4, resolver="1.1.1.1",
                                  **{"inner-src": "10.1.2.3"}))
    pkts = plugin.build(ctx)
    assert {p[IP].dst for p in pkts} == {"1.1.1.1"}
    assert {p[IP].src for p in pkts} == {"10.1.2.3"}


def test_aftr_exhaust_explicit_aftr_mac_is_used_verbatim():
    plugin = AFTRExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=4,
                                                **{"aftr-mac": "02:ab:cd:ef:00:22"})))
    assert {p[Ether].dst for p in pkts} == {"02:ab:cd:ef:00:22"}


# ============================================================ dslite-softwire-frag-dos (5.3)

def test_softwire_frag_builds_incomplete_first_fragments():
    random.seed(20240503)
    plugin = SoftwireFragDoS()
    num = 16
    size = 800
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=num, size=size)))
    assert len(pkts) == num                         # --num honored
    for p in pkts:
        assert p[IPv6].src == B4
        assert p[IPv6].dst == AFTR
        assert p[IPv6].nh == NH_FRAGMENT            # outer chains into a Fragment header
        frag = p[IPv6ExtHdrFragment]
        assert frag.offset == 0                     # FIRST fragment
        assert frag.m == 1                          # ...and More-fragments set (never completed)
        assert frag.nh == NH_IPV4                   # the softwire payload is IPv4-in-IPv6
        # The fragmentable payload is exactly the clamped (multiple-of-8) size.
        assert len(frag.payload) == size
        # AFTR is unicast + on-link: dry-run peer_mac => placeholder, never an NS.
        assert p[Ether].dst == wire.PLACEHOLDER_PEER_MAC
        bytes(p)                                    # serialize must not emit a stray NS


def test_softwire_frag_identifications_are_unique():
    random.seed(20240504)
    plugin = SoftwireFragDoS()
    num = 20
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=num)))
    ids = [p[IPv6ExtHdrFragment].id for p in pkts]
    # 32-bit random IDs: a flood of distinct half-open reassembly contexts (nearly all unique).
    assert len(set(ids)) >= num - 1


@pytest.mark.parametrize("size,expected", [
    (0, 8),        # max(8, ...) floor
    (3, 8),        # below the floor -> 8
    (8, 8),
    (800, 800),    # already a multiple of 8
    (1280, 1280),  # default
    (1281, 1280),  # rounded DOWN to the nearest multiple of 8
    (1287, 1280),
])
def test_softwire_frag_size_clamped_to_multiple_of_8(size, expected):
    plugin = SoftwireFragDoS()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, num=2, size=size)))[0]
    frag = pkt[IPv6ExtHdrFragment]
    assert len(frag.payload) == expected
    assert len(frag.payload) % 8 == 0               # RFC 8200: non-last fragments multiple of 8


def test_softwire_frag_nh4_survives_the_wire():
    plugin = SoftwireFragDoS()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, num=2, size=64)))[0]
    rt = Ether(bytes(pkt))                           # serialize + reparse
    frag = rt[IPv6ExtHdrFragment]
    assert frag.nh == NH_IPV4                        # softwire Next Header survives the wire
    assert frag.m == 1
    assert frag.offset == 0


def test_softwire_frag_explicit_aftr_mac_is_used_verbatim():
    plugin = SoftwireFragDoS()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=4,
                                                **{"aftr-mac": "02:ab:cd:ef:00:33"})))
    assert {p[Ether].dst for p in pkts} == {"02:ab:cd:ef:00:33"}


# ============================================================== dry-run sends nothing

# All three route to the AFTR, a *unicast* on-link destination, so running them through
# peer_mac(sending=False) proves no stray Neighbor Solicitation is emitted in dry-run.
PROACTIVE = [
    (B4Spoof, {}),
    (B4Spoof, {"proto": "udp"}),
    (B4Spoof, {"proto": "icmp"}),
    (AFTRExhaust, {"num": 20}),
    (AFTRExhaust, {"num": 20, "churn": True}),
    (SoftwireFragDoS, {"num": 20}),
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


@pytest.mark.parametrize("cls", [B4Spoof, AFTRExhaust, SoftwireFragDoS])
def test_dslite_plugins_are_proactive_and_validate(cls):
    assert cls.reactive is False
    cls.validate()                      # reserved-name / shape compliance
