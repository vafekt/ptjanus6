"""verify() unit tests for the sibling provisioning/rogue modules (synthetic packets).

Each test feeds the module's real verify() the attacker-observable packets a re-homed/
mis-pointed victim emits, and asserts a high/observable finding. No packets are sent.
"""
from __future__ import annotations

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from ptjanus6.core.context import AttackContext


def _ctx(opts: dict | None = None):
    return AttackContext(interface="eth1", opts=dict(opts or {}))


# ---------------------------------------------------------------- MAP-E / MAP-T / lw4o6

def test_mape_softwire_finding():
    from ptjanus6.plugins.mape.s46_spoof import MAPES46Spoof
    ctx = _ctx({"mode": "mape", "br": "2001:db8:ba5e::1"})
    pkts = [Ether() / IPv6(src="2001:db8:ce00::1", dst="2001:db8:ba5e::1")
            / IP(src="198.51.100.5", dst="203.0.113.1") / TCP()]
    f = MAPES46Spoof().verify(ctx, pkts)
    assert len(f) == 1 and f[0]["vantage"] == "observable" and f[0]["severity"] == "high"
    assert "2001:db8:ce00::1" in f[0]["detail"]
    assert MAPES46Spoof().verify_filter(ctx).startswith("ip6 proto 4")


def test_mapt_dmr_finding():
    from ptjanus6.plugins.mape.s46_spoof import MAPES46Spoof
    ctx = _ctx({"mode": "mapt", "dmr": "64:ff9b::", "dmr-len": 96})
    pkts = [Ether() / IPv6(src="2001:db8:ce00::1", dst="64:ff9b::203.0.113.1") / UDP()]
    f = MAPES46Spoof().verify(ctx, pkts)
    assert len(f) == 1 and "DMR" in f[0]["title"]
    assert "net" in MAPES46Spoof().verify_filter(ctx)


def test_mape_empty():
    from ptjanus6.plugins.mape.s46_spoof import MAPES46Spoof
    assert MAPES46Spoof().verify(_ctx({"mode": "mape"}), []) == []


# ---------------------------------------------------------------- rogue PREF64 (NAT64)

def test_pref64_finding():
    from ptjanus6.plugins.nat64.pref64_rogue import RoguePref64
    ctx = _ctx({"prefix": "2001:db8:64::/96"})
    pkts = [Ether() / IPv6(src="2001:db8:1::10", dst="2001:db8:64::203.0.113.1") / TCP()]
    f = RoguePref64().verify(ctx, pkts)
    assert len(f) == 1 and f[0]["vantage"] == "observable"
    assert "2001:db8:1::10" in f[0]["detail"]


def test_pref64_ignores_other_dst():
    from ptjanus6.plugins.nat64.pref64_rogue import RoguePref64
    ctx = _ctx({"prefix": "2001:db8:64::/96"})
    pkts = [Ether() / IPv6(src="2001:db8:1::10", dst="2001:db8:999::1") / TCP()]
    assert RoguePref64().verify(ctx, pkts) == []


# ---------------------------------------------------------------- rogue 6rd provisioning

def test_sixrd_finding():
    from ptjanus6.plugins.tunnels.sixrd_provision_spoof import SixrdProvisionSpoof
    ctx = _ctx({"sixrd-br": "192.0.2.254"})
    pkts = [Ether() / IP(src="192.0.2.100", dst="192.0.2.254", proto=41)
            / IPv6(src="2001:db8:6000::1", dst="2001:4860:4860::8888") / TCP()]
    f = SixrdProvisionSpoof().verify(ctx, pkts)
    assert len(f) == 1 and f[0]["vantage"] == "observable"
    # 6rd identifies the CE by its OUTER IPv4 source; the inner IPv6 is in the evidence.
    assert "192.0.2.100" in f[0]["detail"]
    assert "2001:db8:6000::1" in f[0]["evidence"]
    assert SixrdProvisionSpoof().verify_filter(ctx).startswith("ip proto 41")


def test_sixrd_empty():
    from ptjanus6.plugins.tunnels.sixrd_provision_spoof import SixrdProvisionSpoof
    assert SixrdProvisionSpoof().verify(_ctx(), []) == []


# ---------------------------------------------------------------- rogue DHCPv6 server

def test_dhcpv6_rogue_dns_finding():
    from ptjanus6.plugins.dhcpv6.rogue_server import RogueDHCPv6Server
    ctx = _ctx({"dns": "2001:db8:dead::53"})
    pkts = [Ether() / IPv6(src="2001:db8:1::77", dst="2001:db8:dead::53") / UDP(dport=53)]
    f = RogueDHCPv6Server().verify(ctx, pkts)
    assert len(f) == 1 and f[0]["vantage"] == "observable"
    assert "2001:db8:1::77" in f[0]["detail"]


def test_dhcpv6_rogue_empty():
    from ptjanus6.plugins.dhcpv6.rogue_server import RogueDHCPv6Server
    assert RogueDHCPv6Server().verify(_ctx(), []) == []
