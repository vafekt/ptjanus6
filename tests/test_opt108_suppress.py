"""Unit tests for dhcpv4-opt108-suppress (RFC 8925 option 108). No packets are sent."""
from __future__ import annotations

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from ptjanus6.core.context import AttackContext
from ptjanus6.plugins.dhcpv4.opt108_suppress import OPT108, DHCPv4Opt108Suppress


def _ctx(opts: dict | None = None):
    return AttackContext(interface="eth1", src_mac="02:00:00:00:00:01",
                         src_ip="2001:db8::1", opts=dict(opts or {}))


def _discover(mac: str = "02:00:00:00:00:04"):
    return (Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
            / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67)
            / BOOTP(op=1, xid=0x1234, chaddr=b"\x02\x00\x00\x00\x00\x04")
            / DHCP(options=[("message-type", "discover"),
                            ("param_req_list", [1, 3, 6, 108]), "end"]))


def _opt_dict(pkt):
    return {o[0]: o[1] for o in pkt[DHCP].options if isinstance(o, tuple)}


# ---------------------------------------------------------------- reply construction

def test_offer_carries_option_108():
    reply = DHCPv4Opt108Suppress()._reply_for(_ctx({"v6only-wait": 1800}), _discover())
    assert reply is not None
    opts = _opt_dict(Ether(bytes(reply)))          # round-trip through the wire bytes
    assert opts["message-type"] == 2               # OFFER
    assert opts[OPT108] == 1800                     # option 108 = V6ONLY_WAIT seconds


def test_request_gets_ack():
    req = _discover()
    req[DHCP].options = [("message-type", "request"), ("param_req_list", [108]), "end"]
    reply = DHCPv4Opt108Suppress()._reply_for(_ctx(), req)
    assert _opt_dict(Ether(bytes(reply)))["message-type"] == 5   # ACK


def test_respond_dryrun_previews_offer():
    p = DHCPv4Opt108Suppress()
    ctx = _ctx()
    out = p.respond(ctx, p.synthetic_trigger(ctx))
    assert len(out) == 1
    assert _opt_dict(Ether(bytes(out[0])))[OPT108] >= 1


def test_ignores_non_discover_request():
    req = _discover()
    req[DHCP].options = [("message-type", "decline"), "end"]
    assert DHCPv4Opt108Suppress().respond(_ctx(), req) == []


def test_respond_none_trigger():
    assert DHCPv4Opt108Suppress().respond(_ctx(), None) == []


# ---------------------------------------------------------------- verification

def test_verify_observable_when_chained_with_nat64():
    p = DHCPv4Opt108Suppress()
    ctx = _ctx({"nat64-prefix": "64:ff9b::/96"})
    pkts = [Ether() / IPv6(src="2001:db8:1::50", dst="64:ff9b::203.0.113.1") / UDP(dport=53)]
    f = p.verify(ctx, pkts)
    assert len(f) == 1 and f[0]["vantage"] == "observable" and f[0]["severity"] == "high"
    assert "2001:db8:1::50" in f[0]["detail"]
    assert p.verify_filter(ctx).startswith("ip6 dst net")


def test_verify_inferred_standalone_correlated_to_offered_client():
    p = DHCPv4Opt108Suppress()
    ctx = _ctx()   # no nat64-prefix
    p.respond(ctx, _discover("02:00:00:00:00:04"))   # we offered option 108 to this client
    # the SAME host (by L2 address) then emits unicast IPv6
    pkts = [Ether(src="02:00:00:00:00:04")
            / IPv6(src="2001:db8:1::50", dst="2001:4860:4860::8888") / UDP(dport=53)]
    f = p.verify(ctx, pkts)
    assert len(f) == 1 and f[0]["vantage"] == "inferred" and f[0]["severity"] == "medium"
    assert "2001:db8:1::50" in f[0]["detail"]
    assert p.verify_filter(ctx) == "ip6 and not multicast"


def test_verify_standalone_ignores_hosts_we_never_offered():
    """A host we never sent an offer to (normal dual-stack traffic, the gateway) must not
    be reported as a victim - correlation by L2 address kills that false positive."""
    p = DHCPv4Opt108Suppress()
    ctx = _ctx()
    p.respond(ctx, _discover("02:00:00:00:00:04"))   # offered only to ...:04
    pkts = [Ether(src="02:00:00:00:00:99")           # a different, un-offered host
            / IPv6(src="2001:db8:beef::9", dst="2606:4700:4700::1111") / UDP()]
    assert p.verify(ctx, pkts) == []


def test_verify_excludes_our_own_src():
    p = DHCPv4Opt108Suppress()
    ctx = _ctx()
    pkts = [Ether() / IPv6(src="2001:db8::1", dst="2001:4860:4860::8888") / UDP()]  # our src
    assert p.verify(ctx, pkts) == []


def test_verify_prefix_set_but_no_match_is_empty():
    p = DHCPv4Opt108Suppress()
    ctx = _ctx({"nat64-prefix": "64:ff9b::/96"})
    pkts = [Ether() / IPv6(src="2001:db8:1::50", dst="2001:db8:999::1") / UDP()]
    assert p.verify(ctx, pkts) == []


def test_verify_empty():
    assert DHCPv4Opt108Suppress().verify(_ctx(), []) == []


# ---------------------------------------------------------------- registry wiring

def test_registered_and_discovered():
    from ptjanus6.core.registry import load_registry
    reg = load_registry()
    cls = reg.get("dhcpv4-opt108-suppress")
    assert cls is not None and cls.category == "dhcpv4"
    # it must have discovered cleanly, not landed in import_errors
    assert not any("opt108" in mod for mod, _ in reg.import_errors)
    # aliases resolve too
    assert reg.get("opt108-suppress") is cls
