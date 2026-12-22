"""Layer-1 tests for the active/recon capability and the recon-discover module.

Construction + analysis only: no interface is touched and nothing is sent (the active
send/sniff loop is exercised live in labs / the real-wire smoke test, not here)."""
from __future__ import annotations

from ipaddress import IPv6Address

import pytest
from scapy.layers.dhcp6 import (
    DHCP6_Advertise,
    DHCP6_Reply,
    DHCP6_Solicit,
)
from scapy.layers.inet import UDP
from scapy.layers.inet6 import (
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6ND_RS,
    ICMPv6NDOptPrefixInfo,
    ICMPv6NDOptRDNSS,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
)
from scapy.layers.l2 import Ether

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, RunMode
from ptjanus6.plugins.recon.discover import ReconDiscover
from ptjanus6.plugins.recon.host_sweep import ReconHostSweep
from ptjanus6.plugins.recon.monitor import ReconMonitor

SRC_MAC = "02:11:22:33:44:55"
SRC_IP = "fe80::1"
ROUTER_IP = "fe80::abcd"
ROUTER_MAC = "aa:bb:cc:dd:ee:ff"
HOST_IP = "2001:db8:777::2"
HOST_MAC = "de:ad:be:ef:00:02"


def _ctx(plugin, run_mode=RunMode.DRYRUN, **over):
    opts = {o.name: o.default for o in plugin.options()}
    opts.update(over)                          # e.g. mode="active"/"passive" (plugin opt)
    return AttackContext(mode=run_mode, opts=opts, interface="lo",
                         src_mac=SRC_MAC, src_ip=SRC_IP)


def _ra():
    return (Ether(src=ROUTER_MAC, dst="33:33:00:00:00:01")
            / IPv6(src=ROUTER_IP, dst="ff02::1", hlim=255)
            / ICMPv6ND_RA(routerlifetime=1800, prf=1)
            / ICMPv6NDOptPrefixInfo(prefix="2001:db8:abcd::", prefixlen=64, L=1, A=1)
            / ICMPv6NDOptRDNSS(dns=["2001:db8:abcd::53"]))


def _echo_reply(src=HOST_IP, mac=HOST_MAC):
    return (Ether(src=mac, dst=SRC_MAC) / IPv6(src=src, dst=SRC_IP)
            / ICMPv6EchoReply(id=0x6a36, seq=1))


# --------------------------------------------------------------- active-shape contract
def test_active_plugin_must_override_sniff_filter_and_analyze():
    class Bad(AttackPlugin):
        id = "x-bad"
        active = True

        def build(self, ctx):
            return []

    with pytest.raises(TypeError):
        Bad.validate()


def test_recon_discover_validates():
    ReconDiscover.validate()   # overrides build + sniff_filter + analyze


# --------------------------------------------------------------------------- probes
def test_active_mode_builds_echo_and_router_solicitation():
    p = ReconDiscover()
    probes = p.build(_ctx(p, mode="active"))
    assert len(probes) == 2
    assert probes[0].haslayer(ICMPv6EchoRequest) and probes[0][IPv6].dst == "ff02::1"
    assert probes[1].haslayer(ICMPv6ND_RS) and probes[1][IPv6].dst == "ff02::2"


def test_passive_mode_sends_no_probes():
    p = ReconDiscover()
    assert p.build(_ctx(p, mode="passive")) == []


def test_dryrun_run_previews_probes_and_sends_nothing(spy_send):
    p = ReconDiscover()
    result = p.run(_ctx(p))                 # dry-run default
    assert result.packets_built == 2 and result.packets_sent == 0
    assert spy_send["sendp_l2"] == 0 and spy_send["sendp"] == 0 and spy_send["send"] == 0
    assert any("nothing sent" in n for n in result.notes)


# --------------------------------------------------------------------------- analysis
def test_analyze_extracts_router_prefix_and_rdnss():
    p = ReconDiscover()
    findings = p.analyze(_ctx(p), [Ether(bytes(_ra()))])
    routers = [f for f in findings if f["type"] == "router"]
    assert len(routers) == 1
    r = routers[0]
    assert r["address"] == ROUTER_IP and r["mac"] == ROUTER_MAC
    assert r["lifetime"] == 1800
    assert "2001:db8:abcd::/64" in r["prefixes"]
    assert "2001:db8:abcd::53" in r["dns"]


def test_analyze_extracts_live_host_from_echo_reply():
    p = ReconDiscover()
    findings = p.analyze(_ctx(p), [Ether(bytes(_echo_reply()))])
    hosts = [f for f in findings if f["type"] == "host"]
    assert len(hosts) == 1
    assert hosts[0]["address"] == HOST_IP and hosts[0]["via"] == "echo-reply"
    assert hosts[0]["mac"] == HOST_MAC


def test_analyze_ignores_our_own_probe_source():
    p = ReconDiscover()
    own = Ether(src=SRC_MAC) / IPv6(src=SRC_IP, dst="ff02::1") / ICMPv6EchoRequest()
    assert p.analyze(_ctx(p), [Ether(bytes(own))]) == []


def test_analyze_dedups_host_that_is_also_a_router():
    p = ReconDiscover()
    # same node answers echo AND advertises: it should appear once, as a router.
    ra = _ra()
    echo = _echo_reply(src=ROUTER_IP, mac=ROUTER_MAC)
    findings = p.analyze(_ctx(p), [Ether(bytes(ra)), Ether(bytes(echo))])
    addrs = [(f["type"], f["address"]) for f in findings]
    assert addrs == [("router", ROUTER_IP)]


# ============================================================ recon-host-sweep
def test_host_sweep_validates_and_builds_solicited_node_ns():
    ReconHostSweep.validate()
    p = ReconHostSweep()
    probes = p.build(_ctx(p, prefix="2001:db8:1::/64", num=3, iids=None, method="ns"))
    assert len(probes) == 3
    for i, pkt in enumerate(probes, start=1):
        r = Ether(bytes(pkt))
        target = f"2001:db8:1::{i}"
        assert r.haslayer(ICMPv6ND_NS)
        assert r[ICMPv6ND_NS].tgt == target
        assert IPv6Address(r[IPv6].dst) == IPv6Address(wire.unspecified_solicited_node(target))
        assert r[IPv6].hlim == 255
        assert r.haslayer(ICMPv6NDOptSrcLLAddr)


def test_host_sweep_iids_parsing_dedup_and_prefix_bounds():
    p = ReconHostSweep()
    cands = p._candidates(_ctx(p, prefix="2001:db8:1::/64", num=2,
                                iids="1,0x100,fffe,::53,bad_tok"))
    assert cands == [
        "2001:db8:1::1",
        "2001:db8:1::2",
        "2001:db8:1::100",
        "2001:db8:1::fffe",
        "2001:db8:1::35",  # decimal 53
    ]
    # Small /126 has only 4 addresses (::0..::3): extra large IIDs must not escape/overflow.
    bounded = p._candidates(_ctx(p, prefix="2001:db8:1::/126", num=10, iids="fffe"))
    assert bounded == ["2001:db8:1::1", "2001:db8:1::2", "2001:db8:1::3"]

    with pytest.raises(ValueError):
        p._candidates(_ctx(p, num=-1))


def test_host_sweep_echo_mode_and_dryrun_send_nothing(spy_send):
    p = ReconHostSweep()
    res = p.run(_ctx(p, prefix="2001:db8:1::/64", num=2, method="echo"))
    assert res.packets_built == 2 and res.packets_sent == 0
    assert all(pk.haslayer(ICMPv6EchoRequest) for pk in res.packets)
    assert spy_send.total == 0


def test_host_sweep_analyze_uses_na_tgt_and_filters_unspecified():
    p = ReconHostSweep()
    # NA sent from link-local src answering for global target -> report global target
    na = Ether(bytes(
        Ether(src=HOST_MAC, dst=SRC_MAC)
        / IPv6(src="fe80::99", dst=SRC_IP, hlim=255)
        / ICMPv6ND_NA(tgt=HOST_IP, R=0, S=1, O=1)
    ))
    unspec = Ether(bytes(
        Ether(src=HOST_MAC, dst=SRC_MAC)
        / IPv6(src="::", dst=SRC_IP)
        / ICMPv6EchoReply(id=1, seq=1)
    ))
    own = Ether(bytes(
        Ether(src=SRC_MAC, dst=SRC_MAC)
        / IPv6(src=SRC_IP, dst="ff02::1")
        / ICMPv6EchoReply(id=1, seq=1)
    ))
    findings = p.analyze(_ctx(p), [na, unspec, own, Ether(bytes(_echo_reply("2001:db8:777::9")))])
    assert [(f["address"], f["via"]) for f in findings] == [
        ("2001:db8:777::2", "neighbor-adv"),
        ("2001:db8:777::9", "echo-reply"),
    ]


# ============================================================ recon-monitor
def test_monitor_validates_builds_zero_and_sends_nothing(spy_send):
    ReconMonitor.validate()
    p = ReconMonitor()
    assert p.build(_ctx(p)) == []
    bpf = p.sniff_filter(_ctx(p))
    assert "icmp6" in bpf and "546" in bpf and "547" in bpf
    res = p.run(_ctx(p))
    assert res.packets_built == 0 and res.packets_sent == 0
    assert spy_send.total == 0


def test_monitor_analyze_extracts_segment_roles_dedups_and_ignores_dad():
    p = ReconMonitor()
    ra = _ra()
    router_ns = (Ether(src=ROUTER_MAC, dst=SRC_MAC)
                 / IPv6(src=ROUTER_IP, dst=SRC_IP) / ICMPv6ND_NS(tgt=HOST_IP))
    dad_ns = (Ether(src=HOST_MAC, dst="33:33:ff:00:00:02")
              / IPv6(src="::", dst="ff02::1:ff00:2") / ICMPv6ND_NS(tgt=HOST_IP))
    host_na = (Ether(src=HOST_MAC, dst=SRC_MAC)
               / IPv6(src=HOST_IP, dst=SRC_IP) / ICMPv6ND_NA(tgt=HOST_IP))
    srv_adv = (Ether(src="02:00:00:00:00:53", dst=SRC_MAC)
               / IPv6(src="fe80::53", dst=SRC_IP)
               / UDP(sport=547, dport=546) / DHCP6_Advertise(trid=1))
    cli_sol = (Ether(src="02:00:00:00:00:10", dst="33:33:00:01:00:02")
               / IPv6(src="fe80::10", dst="ff02::1:2")
               / UDP(sport=546, dport=547) / DHCP6_Solicit(trid=2))
    dual_srv = (Ether(src="02:00:00:00:00:10", dst=SRC_MAC)
                / IPv6(src="fe80::10", dst=SRC_IP)
                / UDP(sport=547, dport=546) / DHCP6_Reply(trid=3))

    pkts = [Ether(bytes(x)) for x in (ra, router_ns, dad_ns, host_na, srv_adv, cli_sol, dual_srv)]
    findings = p.analyze(_ctx(p), pkts)

    types_addrs = [(f["type"], f["address"]) for f in findings]
    # Router deduplicated from hosts; "::" DAD NS ignored; dual DHCPv6 role preserved
    assert ("router", ROUTER_IP) in types_addrs
    assert ("host", ROUTER_IP) not in types_addrs
    assert all(f["address"] != "::" for f in findings)
    assert ("host", HOST_IP) in types_addrs
    assert ("dhcp6-server", "fe80::53") in types_addrs
    assert ("dhcp6-client", "fe80::10") in types_addrs
    assert ("dhcp6-server", "fe80::10") in types_addrs
