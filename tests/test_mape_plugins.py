"""Correctness + safety tests for the whole ``mape`` (MAP-E / MAP-T, RFC 7597) category,
plus the new PSID port-set helper ``wire.map_psid_port``.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - the ``spy_send`` fixture proves it (``.total == 0``). The suite runs
as a non-root user with no network and must never send a packet. Where a test asserts a
property of a *random* field it seeds the RNG first so the result is deterministic.

The defining invariant of a MAP-E softwire is that it is IPv4-in-IPv6: the OUTER IPv6
Next Header is 4 (IPv4), which scapy produces for ``IPv6()/IP()`` and ``nh=4`` on a
Fragment header. The BR (the outer IPv6 destination) is a unicast softwire address, so
unicast L2 goes through ``wire.peer_mac(..., sending=False)`` which in dry-run returns
``PLACEHOLDER_PEER_MAC`` and never emits a Neighbor Solicitation.

The heart of this category is the RFC 7597 Appendix B port-set math (``map_psid_port``).
A 16-bit port splits into ``[A high bits | PSID (k bits) | M low bits]`` with
``A = psid_offset`` and ``M = 16 - A - k``. A port belongs to a PSID iff its PSID-bits
equal that PSID; selecting range index ``i >= 1`` skips range 0 (the well-known ports
0..2^(16-A)-1). These tests prove membership directly rather than trusting a formula.

What this locks in (cross-checked against survey 6.x and RFC 7597 / Al-Azzawi & Lencse,
Computer Journal 2024/2025):

* wire.map_psid_port   : RFC 7597 App. B - known values (1044, 2071), PSID membership for
                         many (psid,k,a) combos, the well-known-range skip (i>=1), the
                         psid_len==0 full-IPv4 special case, and the A+k>16 guard.
* mape-port-inject (6.1): Ether/IPv6(src=CE,dst=BR,nh=4)/IP(inner)/<TCP SYN|UDP>. The inner
                         source PORT is in the CE's PSID set; --out-of-rule picks a port
                         whose embedded PSID DIFFERS (a conformant BR must drop it).
* mape-ce-exhaust (6.3): ``num`` DNS flows IPv6(src=CE,dst=BR,nh=4)/IP(src,dst=resolver)/
                         UDP(distinct in-rule sport, dport 53)/DNS. Each sport is DISTINCT
                         and in the CE's PSID set.
* mape-br-frag (6.4)   : ``num`` incomplete first fragments IPv6(src=CE,dst=BR)/
                         IPv6ExtHdrFragment(offset=0, M=1, nh=4, id=..)/Raw. Default ids are
                         near-unique; --collide reuses ONE id; payload is a multiple of 8.
"""
from __future__ import annotations

import random

import pytest
from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.dns import DNS
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode

from ptjanus6.plugins.mape.port_inject import PortInject
from ptjanus6.plugins.mape.ce_exhaust import CEExhaust
from ptjanus6.plugins.mape.br_frag import BRFragDoS

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"

# IPv6 Next Header value for IPv4 (the MAP-E softwire encapsulation, RFC 7597 / RFC 2473).
NH_IPV4 = 4
# IPv6 Next Header value for a Fragment extension header (RFC 8200).
NH_FRAGMENT = 44

BR = "2001:db8:a::1"            # default MAP Border Relay (outer destination, unicast)
# Default victim CE MAP IPv6 source is now EA-encoded (RFC 7597 Sec 5.2): the IID carries
# the shared IPv4 (198.51.100.5) and the PSID (5), so a BR can bind source<->PSID.
CE = "2001:db8:ce00::c633:6405:5"
CE_PREFIX = "2001:db8:ce00::/40"

# Default PSID parameters shared by port-inject / ce-exhaust.
PSID = 5
PSID_LEN = 8
PSID_OFFSET = 6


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


def _psid_of(port: int, psid_len: int, psid_offset: int = PSID_OFFSET) -> int:
    """Extract the PSID embedded in ``port`` (RFC 7597 App. B): (port >> M) & (2^k - 1)."""
    m = 16 - psid_offset - psid_len
    return (port >> m) & ((1 << psid_len) - 1)


def _range_index(port: int, psid_offset: int = PSID_OFFSET) -> int:
    """The 'A' high bits of ``port`` - the range index i (0 == the well-known range)."""
    return port >> (16 - psid_offset)


# ===================================================================== wire.map_psid_port

def test_map_psid_port_known_values():
    # The two reference values from the task brief / RFC 7597 App. B worked example
    # (A=6, k=8, so M=2):  port = (i << 10) | (psid << 2) | j.
    assert wire.map_psid_port(5, 8, 6, 1, 0) == 1044   # 1024 | (5<<2) | 0
    assert wire.map_psid_port(5, 8, 6, 2, 3) == 2071   # 2048 | (5<<2) | 3


@pytest.mark.parametrize("psid,k,a,i,j", [
    (5, 8, 6, 1, 0),
    (5, 8, 6, 2, 3),
    (5, 8, 6, 3, 1),
    (0, 8, 6, 1, 0),
    (255, 8, 6, 1, 0),     # top PSID of a /8 sharing
    (3, 4, 6, 1, 0),
    (1, 2, 6, 1, 0),
    (7, 4, 8, 1, 0),       # a different offset
    (1, 10, 6, 1, 0),      # A+k == 16 boundary: M == 0, exactly one port per range
])
def test_map_psid_port_is_actually_in_the_psid_set(psid, k, a, i, j):
    """The returned port must genuinely belong to the PSID's set (RFC 7597 App. B).

    Membership is the defining property, not the formula: extract the PSID-bits back
    out and prove they equal the requested PSID, and prove the high A bits are >= 1 so
    the port never lands in the well-known range (0..2^(16-A)-1).
    """
    port = wire.map_psid_port(psid, k, a, i, j)
    assert 0 < port <= 0xFFFF                           # a real 16-bit port
    assert _psid_of(port, k, a) == psid                 # the embedded PSID is the one asked for
    assert _range_index(port, a) >= 1                   # i >= 1 => above the well-known range
    assert port >= (1 << (16 - a))                      # ...i.e. strictly past range 0


def test_map_psid_port_walks_a_whole_in_rule_port_set():
    """Enumerating ranges i>=1 and offsets j must yield distinct ports all in the set."""
    k, a = 8, 6
    m = 16 - a - k                                       # == 2 -> block of 4 ports per range
    ports = [
        wire.map_psid_port(PSID, k, a, i=i, j=j)
        for i in range(1, 1 << a)                        # every non-well-known range
        for j in range(1 << m)
    ]
    assert len(ports) == ((1 << a) - 1) * (1 << m)       # 63 ranges * 4 = 252 ports
    assert len(set(ports)) == len(ports)                 # all distinct
    assert all(_psid_of(p, k, a) == PSID for p in ports)  # ...and every one is in-set
    assert all(0 < p <= 0xFFFF for p in ports)           # ...and a valid 16-bit port


def test_map_psid_port_j_is_masked_into_the_block():
    # j selects within the M-bit block; a j beyond 2^M wraps and stays in the same PSID.
    k, a = 8, 6                                          # M == 2 -> block size 4
    base = wire.map_psid_port(PSID, k, a, i=1, j=0)
    assert wire.map_psid_port(PSID, k, a, i=1, j=4) == base        # 4 & 3 == 0
    assert wire.map_psid_port(PSID, k, a, i=1, j=7) == base + 3    # 7 & 3 == 3
    assert _psid_of(wire.map_psid_port(PSID, k, a, i=1, j=99), k, a) == PSID


def test_map_psid_port_full_ipv4_special_case_returns_nonzero_port():
    # psid_len == 0 means no sharing (a full IPv4 address): every port is in the set, so
    # for a realistic offset the helper returns a usable (nonzero, valid 16-bit) port.
    port = wire.map_psid_port(0, 0, 6)
    assert 0 < port <= 0xFFFF
    # offset 0 is degenerate (no non-well-known ranges: valid i is 1..0), so i=1 overflows
    # 16 bits and is correctly rejected rather than returning an invalid >65535 "port".
    with pytest.raises(ValueError):
        wire.map_psid_port(0, 0, 0)


def test_map_psid_port_raises_when_offset_plus_len_exceeds_16():
    # A + k > 16 leaves no room for the M (port-offset) field - RFC 7597 App. B is undefined.
    with pytest.raises(ValueError):
        wire.map_psid_port(1, 12, 6)                     # 6 + 12 = 18 > 16
    with pytest.raises(ValueError):
        wire.map_psid_port(0, 11, 6)                     # 6 + 11 = 17 > 16
    # The boundary A + k == 16 is legal (M == 0, one port per range).
    assert wire.map_psid_port(1, 10, 6) <= 0xFFFF


# ==================================================================== mape-port-inject (6.1)

def test_port_inject_builds_in_rule_softwire():
    plugin = PortInject()
    pkt = plugin.build(_ctx(plugin))[0]
    # Outer softwire: our forged source is the victim CE, dst is the BR, Next Header 4.
    assert pkt[IPv6].src == CE
    assert pkt[IPv6].dst == BR
    assert pkt[IPv6].nh == NH_IPV4                        # IPv6()/IP() => outer nh 4 (softwire)
    # Inner IPv4 carries the forged flow; default proto is a TCP SYN to --dport.
    assert pkt.haslayer(IP)
    assert pkt[IP].src == "198.51.100.5"
    assert pkt[IP].dst == "203.0.113.1"
    assert pkt[TCP].flags == "S"
    assert pkt[TCP].dport == 80
    # The inner SOURCE port is exactly the in-rule port for the CE's PSID (RFC 7597 App. B).
    assert pkt[TCP].sport == wire.map_psid_port(PSID, PSID_LEN, PSID_OFFSET)
    assert pkt[TCP].sport == 1044
    assert _psid_of(pkt[TCP].sport, PSID_LEN) == PSID     # ...and provably in the PSID set
    assert _range_index(pkt[TCP].sport) >= 1              # never the well-known range
    # BR is unicast + on-link: dry-run peer_mac => placeholder, never an NS.
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC
    assert pkt[Ether].src == SRC_MAC
    bytes(pkt)                                            # serialize must not emit a stray NS


@pytest.mark.parametrize("proto,present,absent", [
    ("tcp-syn", TCP, UDP),
    ("udp", UDP, TCP),
])
def test_port_inject_proto_switch(proto, present, absent):
    plugin = PortInject()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, proto=proto)))[0]
    assert pkt.haslayer(present)
    assert not pkt.haslayer(absent)
    assert pkt[IPv6].nh == NH_IPV4                        # transport rides under the softwire
    # Whichever transport, the source port is the in-rule PSID port.
    assert pkt[present].sport == wire.map_psid_port(PSID, PSID_LEN, PSID_OFFSET)
    if proto == "tcp-syn":
        assert pkt[TCP].flags == "S"


def test_port_inject_out_of_rule_uses_a_port_from_a_different_psid():
    plugin = PortInject()
    in_rule = plugin.build(_ctx(plugin))[0]
    out_rule = plugin.build(_ctx(plugin, opts=_opts(plugin, **{"out-of-rule": True})))[0]
    # The valid attack reuses the CE's own PSID; --out-of-rule picks a port whose embedded
    # PSID is a DIFFERENT one the CE does not own (a conformant BR must drop + count it).
    assert _psid_of(in_rule[TCP].sport, PSID_LEN) == PSID
    assert _psid_of(out_rule[TCP].sport, PSID_LEN) != PSID
    assert _range_index(out_rule[TCP].sport) >= 1         # still a real (non-well-known) port
    assert 0 < out_rule[TCP].sport <= 0xFFFF


# ---- the real binding test: the forged SOURCE itself encodes the PSID (RFC 7597 Sec 5.2) ----

def test_map_ce_address_round_trips_ipv4_and_psid():
    # The CE IID is |0:16|IPv4:32|PSID:16|; a BR reads IPv4+PSID straight out of the source.
    a = wire.map_ce_address(CE_PREFIX, "198.51.100.5", 5)
    assert a == CE
    assert wire.map_decode_ce(a) == ("198.51.100.5", 5)
    for ipv4, psid in [("203.0.113.9", 0), ("10.0.0.1", 200), ("198.51.100.5", 255)]:
        assert wire.map_decode_ce(wire.map_ce_address(CE_PREFIX, ipv4, psid)) == (ipv4, psid)


def test_port_inject_source_encodes_the_victim_psid_and_binds_in_rule():
    """The in-rule packet's OUTER source decodes to the same (IPv4, PSID) that its INNER
    source port falls in - so a real BR source<->PSID binding check (Sec 8.1) accepts it
    for the RIGHT reason, not because the check was skipped."""
    plugin = PortInject()
    pkt = plugin.build(_ctx(plugin))[0]
    src_ipv4, src_psid = wire.map_decode_ce(pkt[IPv6].src)
    assert src_ipv4 == pkt[IP].src == "198.51.100.5"       # source address IPv4 == inner IPv4
    assert src_psid == PSID                                # source address PSID == the CE's PSID
    assert _psid_of(pkt[TCP].sport, PSID_LEN) == src_psid  # ...and the inner port agrees -> BIND


def test_port_inject_out_of_rule_source_psid_mismatches_the_port():
    """--out-of-rule keeps the victim's encoded source (PSID 5) but a port in a DIFFERENT
    PSID, so source-PSID != port-PSID: a faithful BR drops it. This is what makes the
    accept/drop outcome a property of the BR's binding check, not of a port the lab chose."""
    plugin = PortInject()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, **{"out-of-rule": True})))[0]
    _, src_psid = wire.map_decode_ce(pkt[IPv6].src)
    assert src_psid == PSID                                # source still claims the victim PSID
    assert _psid_of(pkt[TCP].sport, PSID_LEN) != src_psid  # but the port belongs to another PSID


def test_port_inject_explicit_ce_overrides_the_computed_source():
    plugin = PortInject()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, ce="2001:db8:ce00::dead")))[0]
    assert pkt[IPv6].src == "2001:db8:ce00::dead"          # explicit --ce wins over the encoder


@pytest.mark.parametrize("psid,plen", [(0, 8), (5, 8), (255, 8), (3, 4), (1, 2)])
def test_port_inject_out_of_rule_differs_across_psids(psid, plen):
    plugin = PortInject()
    opts = _opts(plugin, psid=psid, **{"psid-len": plen, "out-of-rule": True})
    pkt = plugin.build(_ctx(plugin, opts=opts))[0]
    assert _psid_of(pkt[TCP].sport, plen) != psid         # out-of-rule for every PSID


def test_port_inject_options_plumb_through():
    plugin = PortInject()
    ctx = _ctx(plugin, opts=_opts(
        plugin, br="2001:db8:cafe::9", ce="2001:db8:ce00::ff",
        **{"inner-src": "100.64.0.5", "inner-dst": "198.51.100.9",
           "psid": 3, "psid-len": 4, "psid-offset": 6, "dport": 8080, "proto": "udp"}))
    pkt = plugin.build(ctx)[0]
    assert pkt[IPv6].src == "2001:db8:ce00::ff"           # forged outer source follows --ce
    assert pkt[IPv6].dst == "2001:db8:cafe::9"            # outer destination follows --br
    assert pkt[IP].src == "100.64.0.5"
    assert pkt[IP].dst == "198.51.100.9"
    assert pkt[UDP].dport == 8080
    # The source port follows the supplied PSID parameters and is in that PSID's set.
    assert pkt[UDP].sport == wire.map_psid_port(3, 4, 6)
    assert _psid_of(pkt[UDP].sport, 4) == 3


def test_port_inject_explicit_br_mac_is_used_verbatim():
    plugin = PortInject()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, **{"br-mac": "02:ab:cd:ef:00:11"})))[0]
    assert pkt[Ether].dst == "02:ab:cd:ef:00:11"          # explicit MAC trusted, no ND


def test_port_inject_nh4_survives_the_wire():
    plugin = PortInject()
    pkt = plugin.build(_ctx(plugin))[0]
    rt = Ether(bytes(pkt))                                # serialize + reparse
    assert rt[IPv6].nh == NH_IPV4                         # softwire encapsulation survives
    assert rt[IPv6].src == CE and rt[IPv6].dst == BR
    assert rt.haslayer(IP) and rt.haslayer(TCP)
    assert rt[TCP].sport == 1044                          # in-rule port survives the wire
    assert rt[TCP].flags == "S"


# ==================================================================== mape-ce-exhaust (6.3)

def test_ce_exhaust_opens_num_distinct_in_rule_dns_flows():
    random.seed(20240601)
    plugin = CEExhaust()
    num = 200                                             # within the 252-port /8 set
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=num)))
    assert len(pkts) == num                               # --num honored exactly
    sports = [p[UDP].sport for p in pkts]
    # Each flow is a fresh binding: the source ports are DISTINCT...
    assert len(set(sports)) == num
    for p, sport in zip(pkts, sports):
        # Outer softwire: the CE -> BR, nh 4.
        assert p[IPv6].src == CE
        assert p[IPv6].dst == BR
        assert p[IPv6].nh == NH_IPV4
        # ...and EACH source port is genuinely in the CE's PSID set (RFC 7597 App. B).
        assert _psid_of(sport, PSID_LEN) == PSID
        assert _range_index(sport) >= 1
        assert 0 < sport <= 0xFFFF
        # Inner: a DNS/UDP query to the outside resolver on port 53.
        assert p[IP].dst == "8.8.8.8"
        assert p[IP].src == "198.51.100.5"
        assert p[UDP].dport == 53
        assert p.haslayer(DNS)
        # BR is unicast + on-link: dry-run peer_mac => placeholder, never an NS.
        assert p[Ether].dst == wire.PLACEHOLDER_PEER_MAC
        bytes(p)                                          # serialize must not emit a stray NS


def test_ce_exhaust_resolver_and_inner_src_plumb_through():
    plugin = CEExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(
        plugin, num=8, resolver="9.9.9.9", **{"inner-src": "100.64.0.7"})))
    assert {p[IP].dst for p in pkts} == {"9.9.9.9"}
    assert {p[IP].src for p in pkts} == {"100.64.0.7"}


def test_ce_exhaust_honours_psid_parameters():
    plugin = CEExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(
        plugin, num=16, psid=3, **{"psid-len": 4, "psid-offset": 6})))
    # Every source port belongs to the *configured* PSID 3 of a /4 sharing.
    for p in pkts:
        assert _psid_of(p[UDP].sport, 4) == 3
    assert len({p[UDP].sport for p in pkts}) == 16        # still distinct bindings


def test_ce_exhaust_explicit_br_mac_is_used_verbatim():
    plugin = CEExhaust()
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=4,
                                                **{"br-mac": "02:ab:cd:ef:00:22"})))
    assert {p[Ether].dst for p in pkts} == {"02:ab:cd:ef:00:22"}


def test_ce_exhaust_default_num_stays_within_the_port_space():
    # Regression: ce_exhaust must cap the flood at the CE's port-set size and emit only
    # valid in-set 16-bit ports. At shipped defaults (num=2048, psid-len=8, offset=6) the
    # set holds (2^6 - 1) * 2^2 = 252 ports, so build() clamps to 252 (never overflows).
    plugin = CEExhaust()
    pkts = plugin.build(_ctx(plugin))                     # shipped defaults: num=2048, k=8
    assert len(pkts) == (2 ** 6 - 1) * (2 ** (16 - 6 - 8))   # == 252, clamped to the set size
    sports = set()
    for p in pkts:
        assert 0 < p[UDP].sport <= 0xFFFF                 # every sport is a real 16-bit port
        assert _psid_of(p[UDP].sport, PSID_LEN) == PSID   # ...and in the CE's PSID set
        bytes(p)                                          # ...and the packet serializes
        sports.add(p[UDP].sport)
    assert len(sports) == len(pkts)                       # ...and all distinct


# ====================================================================== mape-br-frag (6.4)

def test_br_frag_builds_incomplete_first_fragments():
    random.seed(20240604)
    plugin = BRFragDoS()
    num = 32
    size = 800
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=num, size=size)))
    assert len(pkts) == num                               # --num honored
    for p in pkts:
        assert p[IPv6].src == CE
        assert p[IPv6].dst == BR
        assert p[IPv6].nh == NH_FRAGMENT                  # outer chains into a Fragment header
        frag = p[IPv6ExtHdrFragment]
        assert frag.offset == 0                           # FIRST fragment
        assert frag.m == 1                                # ...and More-fragments set (never completed)
        assert frag.nh == NH_IPV4                         # the softwire payload is IPv4-in-IPv6
        assert len(frag.payload) == size                  # payload is exactly the clamped size
        # BR is unicast + on-link: dry-run peer_mac => placeholder, never an NS.
        assert p[Ether].dst == wire.PLACEHOLDER_PEER_MAC
        bytes(p)                                           # serialize must not emit a stray NS


def test_br_frag_default_ids_are_near_unique():
    random.seed(20240605)
    plugin = BRFragDoS()
    num = 40
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=num)))
    ids = [p[IPv6ExtHdrFragment].id for p in pkts]
    # 32-bit random IDs: a flood of distinct half-open reassembly contexts (nearly all unique).
    assert len(set(ids)) >= num - 1


def test_br_frag_collide_reuses_one_id():
    random.seed(20240606)
    plugin = BRFragDoS()
    num = 40
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=num, collide=True)))
    ids = {p[IPv6ExtHdrFragment].id for p in pkts}
    assert len(ids) == 1                                  # ONE id across all packets (collision case)


@pytest.mark.parametrize("size,expected", [
    (0, 8),        # max(8, ...) floor
    (3, 8),        # below the floor -> 8
    (8, 8),
    (800, 800),    # already a multiple of 8
    (1280, 1280),  # default
    (1281, 1280),  # rounded DOWN to the nearest multiple of 8
    (1287, 1280),
])
def test_br_frag_size_clamped_to_multiple_of_8(size, expected):
    plugin = BRFragDoS()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, num=2, size=size)))[0]
    frag = pkt[IPv6ExtHdrFragment]
    assert len(frag.payload) == expected
    assert len(frag.payload) % 8 == 0                     # RFC 8200: non-last fragments multiple of 8


def test_br_frag_nh4_survives_the_wire():
    plugin = BRFragDoS()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, num=2, size=64)))[0]
    rt = Ether(bytes(pkt))                                # serialize + reparse
    frag = rt[IPv6ExtHdrFragment]
    assert frag.nh == NH_IPV4                             # softwire Next Header survives the wire
    assert frag.m == 1
    assert frag.offset == 0


def test_br_frag_options_plumb_through():
    plugin = BRFragDoS()
    pkt = plugin.build(_ctx(plugin, opts=_opts(
        plugin, num=2, br="2001:db8:cafe::9", ce="2001:db8:ce00::ff",
        **{"br-mac": "02:ab:cd:ef:00:33"})))[0]
    assert pkt[IPv6].src == "2001:db8:ce00::ff"
    assert pkt[IPv6].dst == "2001:db8:cafe::9"
    assert pkt[Ether].dst == "02:ab:cd:ef:00:33"          # explicit MAC trusted, no ND


# ============================================================== dry-run sends nothing

# All three route to the BR, a *unicast* on-link destination, so running them through
# peer_mac(sending=False) proves no stray Neighbor Solicitation is emitted in dry-run.
# ce-exhaust is given a sane num (<= port-set size) so every built packet serializes.
PROACTIVE = [
    (PortInject, {}),
    (PortInject, {"proto": "udp"}),
    (PortInject, {"out-of-rule": True}),
    (CEExhaust, {"num": 50}),
    (BRFragDoS, {"num": 50}),
    (BRFragDoS, {"num": 50, "collide": True}),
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


@pytest.mark.parametrize("cls", [PortInject, CEExhaust, BRFragDoS])
def test_mape_plugins_are_proactive_and_validate(cls):
    assert cls.reactive is False
    assert cls.category == "mape"
    cls.validate()                      # reserved-name / shape compliance
