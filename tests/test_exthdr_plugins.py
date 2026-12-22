"""Correctness + safety tests for the whole ``exthdr`` (extension-header) category.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - the ``spy_send`` fixture proves it (``.total == 0``), and each
built frame is serialized (``bytes(pkt)``) so a stray serialize-time Neighbor
Solicitation would be caught too. The suite runs as a non-root user with no network
and must never send a packet.

What this locks in, per module (cross-checked against survey 2.3 / 2.6 and the RFCs):

* raguard-evasion (RFC 6105/7113): a rogue RA (ICMPv6 134 + PrefixInfo + *Source* LL
  addr) hidden behind extension headers / fragmentation. method=dstopt -> one
  Destination Options header in front of the RA; double-dstopt -> two; frag -> the RA
  type byte (134 = 0x86) is pushed OUT of the first fragment (the stateless-RA-Guard
  bypass) and lands in a later one. dst is ff02::1 multicast, so dry-run-safe.
* rh0 (RFC 5095): IPv6ExtHdrRouting type 0, Segments Left defaulting to the waypoint
  count, addresses tracking the waypoints; unicast dst -> dry-run-safe placeholder MAC.
* hbh-abuse (RFC 2711): Hop-by-Hop header carrying RouterAlert(value) plus ``pad`` extra
  PadN options; unicast dst -> dry-run-safe placeholder MAC.
* padn-covert (RFC 8200): a PadN option whose optdata == the smuggled bytes, carried in
  a Destination Options (default) or Hop-by-Hop header; the bytes survive serialization.
* unknown-option (RFC 8200/4443): a Destination Options header with an unknown option
  whose type byte high 2 bits are '10' (discard + send ICMPv6 Parameter Problem), dst
  defaulting to ff02::1 multicast, source = the ``reflect`` victim when set.
"""
from __future__ import annotations

import pytest
from scapy.layers.l2 import Ether
from scapy.layers.inet6 import (
    HBHOptUnknown,
    ICMPv6EchoRequest,
    ICMPv6ND_RA,
    ICMPv6NDOptPrefixInfo,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
    PadN,
    RouterAlert,
)

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode

from ptjanus6.plugins.exthdr.hbh_abuse import HopByHopAbuse
from ptjanus6.plugins.exthdr.padn_covert import PadNCovert
from ptjanus6.plugins.exthdr.raguard_evasion import RAGuardEvasion
from ptjanus6.plugins.exthdr.rh0 import RoutingHeader0
from ptjanus6.plugins.exthdr.unknown_option import UnknownOption

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"
ALL_NODES_MAC = wire.ipv6_multicast_mac(wire.ALL_NODES)  # 33:33:00:00:00:01

RA_TYPE = 0x86          # ICMPv6 Router Advertisement type byte, 134
# The "unfragmentable" head scapy keeps in every fragment: IPv6 (40) + Fragment (8).
FRAG_HEAD = 48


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


def _count(pkt, cls):
    """How many layers of ``cls`` the frame carries (DestOpt stacking etc.)."""
    return list(pkt.layers()).count(cls)


# ----------------------------------------------------------------- raguard-evasion

def test_raguard_dstopt_hides_ra_behind_one_destopt_header():
    plugin = RAGuardEvasion()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, method="dstopt")))[0]
    # Ether / IPv6 / IPv6ExtHdrDestOpt / ICMPv6ND_RA / ...
    assert isinstance(pkt[IPv6].payload, IPv6ExtHdrDestOpt)   # EH sits before the RA
    assert _count(pkt, IPv6ExtHdrDestOpt) == 1
    assert isinstance(pkt[IPv6ExtHdrDestOpt].payload, ICMPv6ND_RA)
    assert pkt[ICMPv6ND_RA].type == 134
    assert pkt[IPv6].hlim == 255                              # RA requires hlim 255
    assert pkt[IPv6].dst == wire.ALL_NODES                    # ff02::1 (multicast)
    assert pkt[Ether].dst == ALL_NODES_MAC                    # 33:33:00:00:00:01, dry-run-safe
    # An RA advertises the (rogue) router's own L2 address via the SOURCE LL option.
    assert pkt.haslayer(ICMPv6NDOptSrcLLAddr)
    assert pkt[ICMPv6NDOptSrcLLAddr].lladdr == SRC_MAC
    pi = pkt[ICMPv6NDOptPrefixInfo]
    assert (pi.prefix, pi.prefixlen, pi.L, pi.A) == ("2001:db8:dead:beef::", 64, 1, 1)


def test_raguard_double_dstopt_stacks_two_headers():
    plugin = RAGuardEvasion()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, method="double-dstopt")))[0]
    assert _count(pkt, IPv6ExtHdrDestOpt) == 2               # two chained DestOpt headers
    assert pkt.haslayer(ICMPv6ND_RA)
    assert pkt[ICMPv6ND_RA].type == 134


def test_raguard_prefix_and_lifetime_plumb_through():
    plugin = RAGuardEvasion()
    ctx = _ctx(plugin, opts=_opts(plugin, prefix="2a00:1450:4001:81f::/48", lifetime=600))
    pkt = plugin.build(ctx)[0]
    pi = pkt[ICMPv6NDOptPrefixInfo]
    assert pi.prefix == "2a00:1450:4001:81f::"
    assert pi.prefixlen == 48
    assert pkt[ICMPv6ND_RA].routerlifetime == 600
    assert pi.validlifetime == 600 and pi.preferredlifetime == 600


@pytest.mark.parametrize("fragsize", [64, 56])
def test_raguard_frag_pushes_ra_out_of_first_fragment(fragsize):
    plugin = RAGuardEvasion()
    frags = plugin.build(_ctx(plugin, opts=_opts(plugin, method="frag", fragsize=fragsize)))
    # A real split yields multiple pieces, every one a Fragment (not one intact packet).
    assert len(frags) >= 2
    assert all(f.haslayer(IPv6ExtHdrFragment) for f in frags)

    # The stateless-RA-Guard bypass: the RA type byte (0x86) must NOT be in the first
    # fragment's fragmentable part (everything after the 48-byte IPv6+Fragment header).
    head = bytes(frags[0][IPv6])
    assert len(head) > FRAG_HEAD
    assert RA_TYPE not in head[FRAG_HEAD:]

    # ... but it must still be SOMEWHERE in a later fragment (relocated, not lost).
    later = b"".join(bytes(f[IPv6])[FRAG_HEAD:] for f in frags[1:])
    assert RA_TYPE in later


# ------------------------------------------------------------------------- rh0

def test_rh0_builds_type0_routing_header_with_waypoints():
    plugin = RoutingHeader0()
    pkt = plugin.build(_ctx(plugin))[0]
    rh = pkt[IPv6ExtHdrRouting]
    assert rh.type == 0                                   # RH0 (deprecated, RFC 5095)
    assert rh.addresses == ["2001:db8::2", "2001:db8::3"]
    assert rh.segleft == 2                                # defaults to the waypoint count
    assert pkt.haslayer(ICMPv6EchoRequest)
    assert pkt[IPv6].dst == "2001:db8::1"                 # default unicast target
    assert pkt[IPv6].src == SRC_IP
    # unicast dst, no explicit MAC -> dry-run-safe placeholder, never an NS
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC


def test_rh0_segleft_override_is_independent_of_waypoint_count():
    plugin = RoutingHeader0()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, segleft=5)))[0]
    rh = pkt[IPv6ExtHdrRouting]
    assert rh.segleft == 5                                # explicit Segments Left
    assert len(rh.addresses) == 2                         # waypoints untouched


def test_rh0_target_becomes_destination():
    plugin = RoutingHeader0()
    pkt = plugin.build(_ctx(plugin, targets=["2001:db8::abc"]))[0]
    assert pkt[IPv6].dst == "2001:db8::abc"


def test_rh0_explicit_dst_mac_used_verbatim():
    plugin = RoutingHeader0()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, **{"dst-mac": "02:11:22:33:44:55"})))[0]
    assert pkt[Ether].dst == "02:11:22:33:44:55"


# --------------------------------------------------------------------- hbh-abuse

def test_hbh_builds_hopbyhop_with_router_alert():
    plugin = HopByHopAbuse()
    pkt = plugin.build(_ctx(plugin))[0]
    assert pkt.haslayer(IPv6ExtHdrHopByHop)
    hbh = pkt[IPv6ExtHdrHopByHop]
    assert isinstance(hbh.options[0], RouterAlert)
    assert pkt[RouterAlert].value == 0                    # default: MLD (RFC 2711)
    assert pkt.haslayer(ICMPv6EchoRequest)
    # unicast dst, no explicit MAC -> dry-run-safe placeholder, never an NS
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC


def test_hbh_pad_stacks_padn_options_and_ra_value_plumbs():
    plugin = HopByHopAbuse()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, **{"ra-value": 1, "pad": 3})))[0]
    hbh = pkt[IPv6ExtHdrHopByHop]
    assert pkt[RouterAlert].value == 1                    # --ra-value plumbs through
    assert sum(1 for o in hbh.options if isinstance(o, PadN)) == 3   # --pad extra PadN
    # the Router Alert leads, the padding follows
    assert isinstance(hbh.options[0], RouterAlert)


def test_hbh_pad_zero_is_just_the_router_alert():
    plugin = HopByHopAbuse()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, pad=0)))[0]
    hbh = pkt[IPv6ExtHdrHopByHop]
    assert sum(1 for o in hbh.options if isinstance(o, PadN)) == 0


# ------------------------------------------------------------------- padn-covert

def test_padn_covert_smuggles_bytes_in_destopt_by_default():
    plugin = PadNCovert()
    pkt = plugin.build(_ctx(plugin))[0]
    assert pkt.haslayer(IPv6ExtHdrDestOpt)                 # default carrier is DestOpt
    assert not pkt.haslayer(IPv6ExtHdrHopByHop)
    assert pkt[PadN].optdata == b"ptjanus6"                # bytes ride inside the PadN
    assert b"ptjanus6" in bytes(pkt)                       # ... and survive serialization
    assert pkt.haslayer(ICMPv6EchoRequest)
    # unicast dst, no explicit MAC -> dry-run-safe placeholder, never an NS
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC


def test_padn_covert_hbh_carrier_and_custom_payload():
    plugin = PadNCovert()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, header="hbh", data="SECRET42")))[0]
    assert pkt.haslayer(IPv6ExtHdrHopByHop)                # carrier switched to HbH
    assert not pkt.haslayer(IPv6ExtHdrDestOpt)
    assert pkt[PadN].optdata == b"SECRET42"
    assert b"SECRET42" in bytes(pkt)                       # smuggled bytes present on the wire


# ----------------------------------------------------------------- unknown-option

def test_unknown_option_builds_discard_type_in_destopt_multicast():
    plugin = UnknownOption()
    pkt = plugin.build(_ctx(plugin))[0]
    assert pkt.haslayer(IPv6ExtHdrDestOpt)
    opt = pkt[HBHOptUnknown]
    # high 2 bits '10' => discard the packet and send an ICMPv6 Parameter Problem
    assert opt.otype == 0x80
    assert (opt.otype >> 6) == 0b10
    assert pkt[IPv6].dst == wire.ALL_NODES                 # default multicast = every on-link node
    assert pkt[Ether].dst == ALL_NODES_MAC                 # 33:33:00:00:00:01, dry-run-safe
    assert pkt[IPv6].src == SRC_IP                         # no reflect victim -> our own source
    assert pkt.haslayer(ICMPv6EchoRequest)


def test_unknown_option_reflect_sets_the_spoofed_source():
    plugin = UnknownOption()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, reflect="2001:db8::dead")))[0]
    assert pkt[IPv6].src == "2001:db8::dead"               # spoofed victim (the reflection target)


def test_unknown_option_otype_parses_hex_and_keeps_high_bits():
    plugin = UnknownOption()
    otype_opt = next(o for o in plugin.options() if o.name == "otype")
    # the default option byte already carries the '10' discard-and-report high bits
    assert (otype_opt.default >> 6) == 0b10
    # ... and the CLI parser reads the byte as hex (int(s, 0)), preserving those bits
    assert otype_opt.type("0x80") == 0x80
    assert (otype_opt.type("0xC0") >> 6) == 0b11           # a different (11) discard variant


def test_unknown_option_unicast_dst_is_dryrun_safe():
    plugin = UnknownOption()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, dst="2001:db8::1")))[0]
    assert pkt[IPv6].dst == "2001:db8::1"
    # a unicast dst with no explicit MAC must resolve to the placeholder, never an NS
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC


# --------------------------------------------------------------- category discipline

def test_all_exthdr_plugins_validate():
    """Each module satisfies its declared shape and uses no reserved option name."""
    for cls in (RAGuardEvasion, RoutingHeader0, HopByHopAbuse, PadNCovert, UnknownOption):
        cls.validate()                                     # raises on a reserved-name clash
        assert cls.reactive is False                       # all are proactive build() modules


def test_all_exthdr_plugins_have_remediation():
    for cls in (RAGuardEvasion, RoutingHeader0, HopByHopAbuse, PadNCovert, UnknownOption):
        assert cls().remediation()


# ------------------------------------------------------------- dry-run sends nothing

PROACTIVE = [
    (RAGuardEvasion, {"method": "dstopt"}),
    (RAGuardEvasion, {"method": "double-dstopt"}),
    (RAGuardEvasion, {"method": "frag"}),
    (RoutingHeader0, {}),
    (HopByHopAbuse, {"pad": 2}),
    (PadNCovert, {}),
    (PadNCovert, {"header": "hbh"}),
    (UnknownOption, {}),
    (UnknownOption, {"dst": "2001:db8::1"}),   # unicast path must stay NS-free in dry-run
]


@pytest.mark.parametrize("cls,over", PROACTIVE)
def test_proactive_dryrun_sends_nothing(cls, over, spy_send):
    plugin = cls()
    result = plugin.run(_ctx(plugin, opts=_opts(plugin, **over)))
    assert result.packets_sent == 0
    assert result.packets_built >= 1
    for pkt in result.packets:
        bytes(pkt)                      # serializing must not emit a stray NS either
    assert spy_send.total == 0
