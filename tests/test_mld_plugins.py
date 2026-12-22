"""Correctness + safety tests for the whole ``mld`` (Multicast Listener Discovery) category.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - the ``spy_send`` fixture proves it (``.total == 0``). All MLD
destinations are multicast, so a dry-run is inherently NS-free (``ether_for`` maps a
multicast dst deterministically to its 33:33 MAC; see ``test_nd_plugins`` for the
unicast placeholder path that this category never needs).

What this locks in, per module (cross-checked against survey 2.5 and RFC 2710/3810/2711):

* query-rogue  : version 1 => ICMPv6MLQuery (type 130); version 2 => ICMPv6MLQuery2
                 (type 130, MLDv2 fields present). dst = ff02::1 (all-nodes). ``mrd`` and
                 ``group``/``mladdr`` plumb; ``src`` overrides the IPv6 source. General
                 Query default group is ``::``.
* done-leave   : ICMPv6MLDone (type 132), mladdr = group. dst = ff02::2 (all-routers).
                 ``spoof-src`` forges the IPv6 source; ``group`` plumbs.
* report-inject: version 2 => ICMPv6MLReport2 (type 143) carrying exactly one
                 ICMPv6MLDMultAddrRec(dst=group, rtype=4 = CHANGE_TO_EXCLUDE, the
                 all-sources join), dst = ff02::16. version 1 => ICMPv6MLReport
                 (type 131, mladdr=group), dst = the group itself. ``spoof-src`` plumbs.

Every message MUST (RFC 2711) carry a Hop-by-Hop Router Alert option (value 0 =
"contains an MLD message") and use IPv6 hlim 1 - asserted for every packet via
``_assert_mld_envelope``.
"""
from __future__ import annotations

import ipaddress

import pytest
from scapy.layers.l2 import Ether
from scapy.layers.inet6 import (
    ICMPv6MLDMultAddrRec,
    ICMPv6MLDone,
    ICMPv6MLQuery,
    ICMPv6MLQuery2,
    ICMPv6MLReport,
    ICMPv6MLReport2,
    IPv6,
    IPv6ExtHdrHopByHop,
    RouterAlert,
)

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode

from ptjanus6.plugins.mld.done_leave import DoneLeave
from ptjanus6.plugins.mld.query_rogue import RogueQuerier
from ptjanus6.plugins.mld.report_inject import MLDV2_ALL_ROUTERS, ReportInject

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"

ALL_NODES_MAC = wire.ipv6_multicast_mac(wire.ALL_NODES)      # ff02::1  -> 33:33:00:00:00:01
ALL_ROUTERS_MAC = wire.ipv6_multicast_mac(wire.ALL_ROUTERS)  # ff02::2  -> 33:33:00:00:00:02
MLDV2_ROUTERS_MAC = wire.ipv6_multicast_mac(MLDV2_ALL_ROUTERS)  # ff02::16 -> 33:33:00:00:00:16

# RFC 2711: the IPv6 Router Alert hop-by-hop option. otype 5, value 0 = "the datagram
# contains a Multicast Listener Discovery message".
RA_OPT_TYPE = 5
RA_VALUE_MLD = 0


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


def _router_alert(pkt):
    """Return the Router Alert option carried in the packet's Hop-by-Hop header, or None."""
    assert pkt.haslayer(IPv6ExtHdrHopByHop), "MLD message must carry a Hop-by-Hop header"
    for opt in pkt[IPv6ExtHdrHopByHop].options:
        if isinstance(opt, RouterAlert):
            return opt
    return None


def _assert_mld_envelope(pkt, *, dst, dst_mac):
    """Assert the invariants every MLD message shares (RFC 2710/2711).

    hlim == 1, a Hop-by-Hop Router Alert (value 0) is present, and the frame is addressed
    to a multicast destination (so building/serialising it can never trigger an NS).
    """
    assert pkt[IPv6].hlim == 1, "MLD messages must use IPv6 hop limit 1"
    assert pkt[IPv6].dst == dst
    # all MLD destinations are multicast -> deterministic 33:33 MAC, no neighbour lookup
    assert ipaddress.IPv6Address(dst).is_multicast
    assert pkt[Ether].dst == dst_mac
    ra = _router_alert(pkt)
    assert ra is not None, "MLD messages MUST carry a Router Alert option (RFC 2711)"
    assert ra.otype == RA_OPT_TYPE
    assert ra.value == RA_VALUE_MLD
    # the Hop-by-Hop header must chain into the ICMPv6 payload (next header 58)
    assert pkt[IPv6ExtHdrHopByHop].nh == 58


# --------------------------------------------------------------------------- query-rogue

def test_query_rogue_v1_general_query_to_all_nodes():
    plugin = RogueQuerier()
    pkt = plugin.build(_ctx(plugin))[0]                     # default version "1"
    _assert_mld_envelope(pkt, dst=wire.ALL_NODES, dst_mac=ALL_NODES_MAC)
    assert pkt.haslayer(ICMPv6MLQuery)
    assert not pkt.haslayer(ICMPv6MLQuery2)                 # a true MLDv1 query, not v2
    q = pkt[ICMPv6MLQuery]
    assert q.type == 130
    assert q.mladdr == "::"                                 # General Query (all groups)
    assert q.mrd == 1                                       # tiny Max Response Delay default


def test_query_rogue_v2_uses_mlquery2():
    plugin = RogueQuerier()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, version="2")))[0]
    _assert_mld_envelope(pkt, dst=wire.ALL_NODES, dst_mac=ALL_NODES_MAC)
    assert pkt.haslayer(ICMPv6MLQuery2)
    assert not pkt.haslayer(ICMPv6MLQuery)                  # MLDv2 query is a distinct type
    assert pkt[ICMPv6MLQuery2].type == 130
    assert pkt[ICMPv6MLQuery2].mladdr == "::"


def test_query_rogue_mrd_and_group_plumb_through():
    plugin = RogueQuerier()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, group="ff38::abcd", mrd=25)))[0]
    assert pkt[ICMPv6MLQuery].mladdr == "ff38::abcd"        # group-specific query
    assert pkt[ICMPv6MLQuery].mrd == 25
    # a group-specific query is sent to the group itself (RFC 2710 Sec 4 / RFC 3810 5.1.15)
    assert pkt[IPv6].dst == "ff38::abcd"
    assert pkt[Ether].dst == wire.ipv6_multicast_mac("ff38::abcd")


def test_query_rogue_src_override_wins_querier_election():
    plugin = RogueQuerier()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, src="fe80::1")))[0]
    assert pkt[IPv6].src == "fe80::1"


def test_query_rogue_src_defaults_to_our_identity():
    plugin = RogueQuerier()
    pkt = plugin.build(_ctx(plugin))[0]
    assert pkt[IPv6].src == SRC_IP


# ----------------------------------------------------------------------------- done-leave

def test_done_leave_builds_done_to_all_routers():
    plugin = DoneLeave()
    pkt = plugin.build(_ctx(plugin))[0]
    _assert_mld_envelope(pkt, dst=wire.ALL_ROUTERS, dst_mac=ALL_ROUTERS_MAC)
    done = pkt[ICMPv6MLDone]
    assert done.type == 132
    assert done.mladdr == "ff38::1234"                      # default forced-leave group
    assert pkt[IPv6].src == SRC_IP                          # our identity by default


def test_done_leave_group_and_spoof_src_plumb_through():
    plugin = DoneLeave()
    ctx = _ctx(plugin, opts=_opts(plugin, group="ff05::dead",
                                  **{"spoof-src": "2001:db8::99"}))
    pkt = plugin.build(ctx)[0]
    assert pkt[ICMPv6MLDone].mladdr == "ff05::dead"
    assert pkt[IPv6].src == "2001:db8::99"                  # forged as the victim leaving
    assert pkt[IPv6].dst == wire.ALL_ROUTERS                # Done still goes to ff02::2


# -------------------------------------------------------------------------- report-inject

def test_report_inject_v2_change_to_exclude_to_mldv2_routers():
    plugin = ReportInject()
    pkt = plugin.build(_ctx(plugin))[0]                     # default version "2"
    _assert_mld_envelope(pkt, dst=MLDV2_ALL_ROUTERS, dst_mac=MLDV2_ROUTERS_MAC)
    assert MLDV2_ALL_ROUTERS == "ff02::16"
    rep = pkt[ICMPv6MLReport2]
    assert rep.type == 143
    assert len(rep.records) == 1
    rec = rep.records[0]
    assert isinstance(rec, ICMPv6MLDMultAddrRec)
    assert rec.dst == "ff38::1234"                          # the joined group
    assert rec.rtype == 4                                   # CHANGE_TO_EXCLUDE = all-source join
    assert list(rec.sources) == []                          # EXCLUDE {} => every source


def test_report_inject_v1_report_to_the_group_itself():
    plugin = ReportInject()
    pkt = plugin.build(_ctx(plugin, opts=_opts(plugin, version="1", group="ff38::cafe")))[0]
    # an MLDv1 report is sent to the group being reported, which is itself multicast
    group_mac = wire.ipv6_multicast_mac("ff38::cafe")
    _assert_mld_envelope(pkt, dst="ff38::cafe", dst_mac=group_mac)
    assert not pkt.haslayer(ICMPv6MLReport2)
    rep = pkt[ICMPv6MLReport]
    assert rep.type == 131
    assert rep.mladdr == "ff38::cafe"


def test_report_inject_spoof_src_plumbs_through():
    plugin = ReportInject()
    ctx = _ctx(plugin, opts=_opts(plugin, **{"spoof-src": "2001:db8::beef"}))
    pkt = plugin.build(ctx)[0]
    assert pkt[IPv6].src == "2001:db8::beef"
    pkt_v1 = plugin.build(_ctx(plugin, opts=_opts(plugin, version="1",
                                                  **{"spoof-src": "2001:db8::beef"})))[0]
    assert pkt_v1[IPv6].src == "2001:db8::beef"


# --------------------------------------------------------- validation / reserved-name shape

@pytest.mark.parametrize("cls", [RogueQuerier, DoneLeave, ReportInject])
def test_mld_plugins_validate(cls):
    # proactive plugins (override build, no reserved option names, no duplicate options)
    cls.validate()
    assert cls.reactive is False
    for opt in cls().options():
        assert opt.name not in cls.RESERVED_OPTION_NAMES


# ------------------------------------------------------------------ dry-run sends nothing

PROACTIVE = [
    (RogueQuerier, {}),
    (RogueQuerier, {"version": "2"}),
    (DoneLeave, {}),
    (ReportInject, {}),
    (ReportInject, {"version": "1"}),
]


@pytest.mark.parametrize("cls,over", PROACTIVE, ids=lambda v: getattr(v, "id", ""))
def test_proactive_dryrun_sends_nothing(cls, over, spy_send):
    plugin = cls()
    result = plugin.run(_ctx(plugin, opts=_opts(plugin, **over)))
    assert result.packets_sent == 0
    assert result.packets_built >= 1
    for pkt in result.packets:
        bytes(pkt)                      # serialising must not emit a stray NS either
    assert spy_send.total == 0
