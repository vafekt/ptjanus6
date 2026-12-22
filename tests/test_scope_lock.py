"""Target-scope safety lock: the engine never puts a frame aimed at a specific host
outside the declared --target scope on the wire. Link-scoped traffic (multicast,
link-local, loopback, unspecified) and frames with no IP layer always pass; with no
declared scope there is nothing to enforce. No real packets are sent (wire is spied)."""
from __future__ import annotations

from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import Ether

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, RunMode
from ptjanus6.core.safety import packet_in_scope


def _ctx(targets, **kw):
    kw.setdefault("interface", "eth0")
    kw.setdefault("src_mac", "02:00:00:00:00:01")
    return AttackContext(targets=list(targets), **kw)


def _f(dst):
    return Ether(dst="33:33:00:00:00:01") / IPv6(src="2001:db8::1", dst=dst) / ICMPv6EchoRequest()


# ------------------------------------------------------------ target_host (scope -> dst)
def test_target_host_returns_bare_address_unchanged():
    assert _ctx(["2001:db8::5"]).target_host("default::1") == "2001:db8::5"


def test_target_host_resolves_cidr_to_representative_host():
    # A prefix scope must yield a concrete address, not a string scapy would reject.
    assert _ctx(["2001:db8:a::/64"]).target_host("default::1") == "2001:db8:a::1"


def test_target_host_single_host_cidr_uses_network_address():
    assert _ctx(["2001:db8::5/128"]).target_host("default::1") == "2001:db8::5"


def test_target_host_uses_default_without_scope():
    assert _ctx([]).target_host("2001:db8::1") == "2001:db8::1"
    assert _ctx([]).target_host(None) is None


def test_target_host_ipv4_scope_resolves():
    assert _ctx(["198.51.100.0/24"]).target_host("10.0.0.1") == "198.51.100.1"


# ------------------------------------------------------------ packet_in_scope (pure)
def test_allows_unicast_inside_target():
    assert packet_in_scope(_ctx(["2001:db8::/64"]), _f("2001:db8::2")) is True


def test_blocks_unicast_outside_target():
    assert packet_in_scope(_ctx(["2001:db8::/64"]), _f("2001:dead::5")) is False


def test_allows_multicast_even_outside_target():
    assert packet_in_scope(_ctx(["2001:db8::/64"]), _f("ff02::1")) is True
    assert packet_in_scope(_ctx(["2001:db8::/64"]), _f("ff05::1:3")) is True   # site-scoped


def test_allows_link_local():
    assert packet_in_scope(_ctx(["2001:db8::/64"]), _f("fe80::abcd")) is True


def test_allows_loopback_and_unspecified():
    assert packet_in_scope(_ctx(["2001:db8::/64"]), _f("::1")) is True
    assert packet_in_scope(_ctx(["2001:db8::/64"]), _f("::")) is True


def test_noop_without_targets():
    assert packet_in_scope(_ctx([]), _f("2001:dead::5")) is True


def test_single_address_target_exact_match():
    assert packet_in_scope(_ctx(["2001:db8::9"]), _f("2001:db8::9")) is True
    assert packet_in_scope(_ctx(["2001:db8::9"]), _f("2001:db8::10")) is False


def test_allows_frame_with_no_ip_layer():
    assert packet_in_scope(_ctx(["2001:db8::/64"]), Ether(dst="33:33:00:00:00:01")) is True
    assert packet_in_scope(_ctx(["2001:db8::/64"]), object()) is True   # robust to junk


def test_outer_header_decides_for_tunnel():
    inner = IPv6(src="2001:db8::1", dst="2001:db8::2")
    in_scope = Ether() / IPv6(src="2001:db8::1", dst="2001:db8::9") / inner
    out_scope = Ether() / IPv6(src="2001:db8::1", dst="2001:dead::9") / inner
    assert packet_in_scope(_ctx(["2001:db8::/64"]), in_scope) is True
    assert packet_in_scope(_ctx(["2001:db8::/64"]), out_scope) is False


def test_unparseable_target_degrades_to_noop():
    assert packet_in_scope(_ctx(["not-an-address"]), _f("2001:dead::5")) is True


def test_ipv4_target_and_family_mismatch():
    v4 = Ether() / IP(src="192.0.2.1", dst="192.0.2.9") / UDP()
    assert packet_in_scope(_ctx(["192.0.2.0/24"]), v4) is True
    v4_out = Ether() / IP(src="192.0.2.1", dst="198.51.100.9") / UDP()
    assert packet_in_scope(_ctx(["192.0.2.0/24"]), v4_out) is False
    # a v6 unicast dst is not inside a v4-only scope
    assert packet_in_scope(_ctx(["192.0.2.0/24"]), _f("2001:dead::5")) is False


# ------------------------------------------------------------ engine integration
class _TwoFrames(AttackPlugin):
    id = "t-scope-two"
    category = "t"
    dangerous = False

    def build(self, ctx):
        return [_f("2001:db8::2"), _f("2001:dead::9")]   # one in-scope, one out


class _AllOut(AttackPlugin):
    id = "t-scope-out"
    category = "t"
    dangerous = False

    def build(self, ctx):
        return [_f("2001:dead::1"), _f("2001:dead::2")]


class _ReactOut(AttackPlugin):
    id = "t-scope-react"
    category = "t"
    reactive = True
    dangerous = False

    def sniff_filter(self, ctx):
        return "icmp6"

    def respond(self, ctx, trigger):
        return [_f("2001:dead::9")]   # reply aimed outside scope


def test_engine_blocks_out_of_scope_and_counts(spy_send):
    res = _TwoFrames().run(_ctx(["2001:db8::/64"], mode=RunMode.ATTACK, src_ip="2001:db8::1"))
    assert res.packets_sent == 1
    assert res.packets_blocked == 1
    assert spy_send["sendp_l2"] == 1
    assert any("safety lock" in n and "blocked 1" in n for n in res.notes)


def test_engine_blocks_everything_when_all_out_of_scope(spy_send):
    res = _AllOut().run(_ctx(["2001:db8::/64"], mode=RunMode.ATTACK, src_ip="2001:db8::1"))
    assert res.packets_sent == 0
    assert res.packets_blocked == 2
    assert spy_send.total == 0


def test_no_lock_without_declared_scope(spy_send):
    # No --target => nothing to enforce; the out-of-"scope" frame is still sent.
    res = _AllOut().run(_ctx([], mode=RunMode.ATTACK, src_ip="2001:db8::1"))
    assert res.packets_sent == 2 and res.packets_blocked == 0
    assert spy_send["sendp_l2"] == 2


def test_scope_lock_applies_to_reactive_replies(monkeypatch, spy_send):
    import scapy.sendrecv as sr
    monkeypatch.setattr(sr, "sniff", lambda **kw: kw["prn"](object()))
    res = _ReactOut().run(_ctx(["2001:db8::/64"], mode=RunMode.ATTACK, src_ip="2001:db8::1",
                               count=1, timeout=1.0))
    assert res.packets_sent == 0 and res.packets_blocked == 1
    assert spy_send.total == 0


def test_dryrun_never_reaches_the_lock(spy_send):
    # Dry-run builds but sends nothing, so nothing is blocked either (0 sent, 0 blocked).
    res = _AllOut().run(_ctx(["2001:db8::/64"], mode=RunMode.DRYRUN))
    assert res.packets_sent == 0 and res.packets_blocked == 0
    assert spy_send.total == 0
