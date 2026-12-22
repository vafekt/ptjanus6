"""Correctness + safety tests for the whole ``icmpv6`` category.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - the ``spy_send`` fixture proves it (``.total == 0``). The suite runs
as a non-root user with no network and must never send a packet (no NS either: a unicast
target resolves to the obviously-synthetic placeholder MAC, never a live ND lookup).

What this locks in, per module (cross-checked against survey 2.5 and the cited RFCs):

* ptb-blackhole (RFC 8201/4443/8021/6946): a forged ICMPv6 Packet Too Big (type 2) whose
                outer IPv6 is src=dest / dst=victim, carrying an *embedded* "offending"
                packet (src=victim / dst=dest / EchoRequest) so the victim matches it to a
                destination-cache entry. The forged ``mtu`` tracks the ``mtu`` option,
                including a sub-1280 value (the atomic-fragment trigger of RFC 6946/8021).
                Unicast victim -> dry-run placeholder MAC (no NS).
* echo-flood  (RFC 4443): direct mode floods EchoRequest (type 128) at ``targets[0]`` from
                our (or a spoofed) source; smurf mode aims an EchoRequest at a multicast
                ``group`` (default ff02::1 -> 33:33 MAC, dry-run-safe) with the source
                spoofed to the victim so every reply reflects. ``size`` controls payload.
* node-info   (RFC 4620): a Node Information Query (type 139). subject=ipv6 ->
                ICMPv6NIQueryIPv6 carrying the target address; subject=name ->
                ICMPv6NIQueryName carrying the name. The ``qtype`` option maps
                noop/name/ipv6/ipv4 -> 0/2/3/4, and scapy derives the subject Code
                (0=IPv6 / 1=name) per RFC 4620. Unicast target -> placeholder MAC (no NS).
"""
from __future__ import annotations

import pytest
from scapy.layers.l2 import Ether
from scapy.layers.inet6 import (
    ICMPv6EchoRequest,
    ICMPv6NIQueryIPv6,
    ICMPv6NIQueryName,
    ICMPv6PacketTooBig,
    IPv6,
)

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode

from ptjanus6.plugins.icmpv6.echo_flood import EchoFlood
from ptjanus6.plugins.icmpv6.node_info import NodeInfoQuery
from ptjanus6.plugins.icmpv6.ptb_blackhole import PacketTooBigBlackhole

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"
ALL_NODES_MAC = wire.ipv6_multicast_mac(wire.ALL_NODES)  # 33:33:00:00:00:01

# ICMPv6 message type codes (RFC 4443 / RFC 4620).
TYPE_PACKET_TOO_BIG = 2
TYPE_ECHO_REQUEST = 128
TYPE_NODE_INFO_QUERY = 139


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


# ---------------------------------------------------------------------- ptb-blackhole

def test_ptb_builds_forged_packet_too_big():
    plugin = PacketTooBigBlackhole()
    victim = "2001:db8:aaaa::1"
    pkt = plugin.build(_ctx(plugin, targets=[victim]))[0]

    # Structure: Ether / IPv6(outer) / PacketTooBig / IPv6(embedded offending) / Echo.
    assert [layer.__name__ for layer in pkt.layers()] == [
        "Ether", "IPv6", "ICMPv6PacketTooBig", "IPv6", "ICMPv6EchoRequest",
    ]

    ptb = pkt[ICMPv6PacketTooBig]
    assert ptb.type == TYPE_PACKET_TOO_BIG          # ICMPv6 type 2 (RFC 4443 Sec 3.2)

    # The outer packet is the spoofed error: it appears to come from `dest` toward the
    # victim.  getlayer(IPv6, 1) is the outer header, getlayer(IPv6, 2) the embedded one.
    outer = pkt.getlayer(IPv6, 1)
    assert outer.src == "2001:db8::1"               # forged origin == dest (default)
    assert outer.dst == victim                      # delivered to the victim == targets[0]
    assert ptb.mtu == 1280                          # default forged MTU

    # The embedded "offending" packet must look like one the victim sent toward dest, so
    # the host matches it to a destination-cache entry before shrinking its PMTU.
    embedded = pkt.getlayer(IPv6, 2)
    assert isinstance(embedded, IPv6)
    assert embedded.src == victim                   # src = victim ...
    assert embedded.dst == "2001:db8::1"            # ... dst = dest  (mirror of the outer)
    assert embedded.haslayer(ICMPv6EchoRequest)

    # Unicast victim, no explicit MAC -> dry-run-safe placeholder, never an NS.
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC


@pytest.mark.parametrize("mtu", [1280, 1500, 1000, 576])
def test_ptb_mtu_tracks_option_including_sub_1280(mtu):
    plugin = PacketTooBigBlackhole()
    pkt = plugin.build(_ctx(plugin, targets=["2001:db8:aaaa::1"],
                            opts=_opts(plugin, mtu=mtu)))[0]
    # A sub-1280 value (1000, 576) is the whole point of the RFC 6946/8021 variant:
    # the module must forge exactly what was asked, it must not clamp to 1280.
    assert pkt[ICMPv6PacketTooBig].mtu == mtu


def test_ptb_dest_and_victim_mac_plumb_through():
    plugin = PacketTooBigBlackhole()
    victim = "2001:db8:aaaa::7"
    dest = "2001:db8:beef::2"
    ctx = _ctx(plugin, targets=[victim],
               opts=_opts(plugin, dest=dest, **{"dst-mac": "02:de:ad:be:ef:01"}))
    pkt = plugin.build(ctx)[0]
    assert pkt.getlayer(IPv6, 1).src == dest        # outer src follows --dest
    assert pkt.getlayer(IPv6, 1).dst == victim
    assert pkt.getlayer(IPv6, 2).src == victim      # embedded mirrors it
    assert pkt.getlayer(IPv6, 2).dst == dest
    assert pkt[Ether].dst == "02:de:ad:be:ef:01"    # explicit victim MAC used verbatim


# ------------------------------------------------------------------------- echo-flood

def test_echo_flood_direct_targets_victim():
    plugin = EchoFlood()
    target = "2001:db8::99"
    pkt = plugin.build(_ctx(plugin, targets=[target]))[0]
    echo = pkt[ICMPv6EchoRequest]
    assert echo.type == TYPE_ECHO_REQUEST           # ICMPv6 type 128 (RFC 4443 Sec 4.1)
    assert pkt[IPv6].dst == target                  # direct flood at targets[0]
    assert pkt[IPv6].src == SRC_IP                  # from our own source by default
    assert echo.data == b"\x00" * 56                # default payload is 56 zero bytes
    # Unicast target, no explicit MAC -> dry-run-safe placeholder, never an NS.
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC


@pytest.mark.parametrize("size", [0, 1, 56, 1000])
def test_echo_flood_size_controls_payload(size):
    plugin = EchoFlood()
    pkt = plugin.build(_ctx(plugin, targets=["2001:db8::99"],
                            opts=_opts(plugin, size=size)))[0]
    assert pkt[ICMPv6EchoRequest].data == b"\x00" * size


def test_echo_flood_spoof_src_in_direct_mode():
    plugin = EchoFlood()
    pkt = plugin.build(_ctx(plugin, targets=["2001:db8::99"],
                            opts=_opts(plugin, **{"spoof-src": "2001:db8::f00d"})))[0]
    assert pkt[IPv6].src == "2001:db8::f00d"
    assert pkt[IPv6].dst == "2001:db8::99"          # dst is still the direct target


def test_echo_flood_smurf_reflects_off_multicast_group():
    plugin = EchoFlood()
    victim = "2001:db8::99"
    pkt = plugin.build(_ctx(plugin, targets=[victim], opts=_opts(plugin, smurf=True)))[0]
    # smurf: request goes to the multicast group, source forged to the victim so every
    # responder's Echo Reply reflects onto the victim.
    assert pkt[IPv6].dst == wire.ALL_NODES          # default group ff02::1
    assert pkt[IPv6].src == victim                  # spoofed to the victim (targets[0])
    # Multicast maps deterministically to a 33:33 MAC - dry-run-safe, no NS.
    assert pkt[Ether].dst == ALL_NODES_MAC


def test_echo_flood_smurf_group_and_spoof_src_plumb_through():
    plugin = EchoFlood()
    ctx = _ctx(plugin, targets=["2001:db8::99"],
               opts=_opts(plugin, smurf=True, group="ff02::2",
                          **{"spoof-src": "2001:db8::dead"}))
    pkt = plugin.build(ctx)[0]
    assert pkt[IPv6].dst == "ff02::2"               # --group overrides the default
    assert pkt[IPv6].src == "2001:db8::dead"        # --spoof-src wins over targets[0]
    assert pkt[Ether].dst == wire.ipv6_multicast_mac("ff02::2")  # 33:33:00:00:00:02


# -------------------------------------------------------------------------- node-info

def test_node_info_ipv6_subject_queries_target_address():
    plugin = NodeInfoQuery()
    target = "2001:db8::5"
    pkt = plugin.build(_ctx(plugin, targets=[target]))[0]
    assert pkt.haslayer(ICMPv6NIQueryIPv6)
    ni = pkt[ICMPv6NIQueryIPv6]
    assert ni.type == TYPE_NODE_INFO_QUERY          # ICMPv6 type 139 (RFC 4620)
    assert ni.data == target                        # subject = the target's own address
    assert ni.qtype == 3                            # default qtype "ipv6" -> 3
    assert pkt[IPv6].dst == target
    assert pkt[IPv6].src == SRC_IP
    # Unicast target, no explicit MAC -> dry-run-safe placeholder, never an NS.
    assert pkt[Ether].dst == wire.PLACEHOLDER_PEER_MAC


def test_node_info_name_subject_queries_name():
    plugin = NodeInfoQuery()
    ctx = _ctx(plugin, targets=["2001:db8::5"],
               opts=_opts(plugin, subject="name", qtype="name", name="myhost"))
    pkt = plugin.build(ctx)[0]
    assert pkt.haslayer(ICMPv6NIQueryName)
    assert not pkt.haslayer(ICMPv6NIQueryIPv6)
    ni = pkt[ICMPv6NIQueryName]
    assert ni.type == TYPE_NODE_INFO_QUERY
    assert ni.data == b"myhost"                     # subject name carried in the query
    assert ni.qtype == 2                            # qtype "name" -> 2


@pytest.mark.parametrize("qtype,expected", [("noop", 0), ("name", 2),
                                            ("ipv6", 3), ("ipv4", 4)])
def test_node_info_qtype_maps_to_rfc4620(qtype, expected):
    plugin = NodeInfoQuery()
    pkt = plugin.build(_ctx(plugin, targets=["2001:db8::5"],
                            opts=_opts(plugin, qtype=qtype)))[0]
    assert pkt[ICMPv6NIQueryIPv6].qtype == expected


def test_node_info_subject_code_is_rfc4620_conformant():
    """RFC 4620 Code: 0 = IPv6-address subject, 1 = name subject.

    scapy derives Code from the Data at serialize time, so serialize the built NI layer
    and read its Code byte (ICMPv6 header offset 1). We read it off the built layer
    directly rather than re-dissecting the whole frame via ``Ether(bytes(...))``, which
    avoids an order/state-sensitive scapy NI-dissector edge case.
    """
    plugin = NodeInfoQuery()

    ipv6_pkt = plugin.build(_ctx(plugin, targets=["2001:db8::5"]))[0]
    assert bytes(ipv6_pkt.lastlayer())[1] == 0                   # IPv6-address subject

    name_pkt = plugin.build(_ctx(plugin, targets=["2001:db8::5"],
                                 opts=_opts(plugin, subject="name", name="myhost")))[0]
    assert bytes(name_pkt.lastlayer())[1] == 1                   # name subject


# ------------------------------------------------------------------ dry-run sends nothing

# Each case names its target explicitly; the unicast ones (ptb victim, direct echo, both
# node-info subjects) prove that a dry-run resolves to the placeholder MAC and never fires
# a Neighbor Solicitation, while the smurf case proves a multicast group stays 33:33.
PROACTIVE = [
    (PacketTooBigBlackhole, {}, ["2001:db8:aaaa::1"]),            # unicast victim
    (EchoFlood, {}, ["2001:db8::99"]),                            # unicast direct flood
    (EchoFlood, {"smurf": True}, ["2001:db8::99"]),               # multicast smurf
    (NodeInfoQuery, {}, ["2001:db8::5"]),                         # unicast, ipv6 subject
    (NodeInfoQuery, {"subject": "name"}, ["2001:db8::5"]),        # unicast, name subject
]


@pytest.mark.parametrize("cls,over,targets", PROACTIVE,
                         ids=lambda v: getattr(v, "id", ""))
def test_proactive_dryrun_sends_nothing(cls, over, targets, spy_send):
    plugin = cls()
    result = plugin.run(_ctx(plugin, targets=targets, opts=_opts(plugin, **over)))
    assert result.packets_sent == 0
    assert result.packets_built >= 1
    for pkt in result.packets:
        bytes(pkt)                      # serializing must not emit a stray NS either
    assert spy_send.total == 0          # no sendp_l2 / sendp / send / getmacbyip6


@pytest.mark.parametrize("cls", [PacketTooBigBlackhole, EchoFlood, NodeInfoQuery],
                         ids=lambda c: c.id)
def test_icmpv6_plugins_validate(cls):
    # proactive shape (build overridden) + no option collides with a reserved CLI flag.
    cls.validate()
