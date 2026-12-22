"""Comprehensive unit tests for all core modules: context, plugin engine,
registry, safety/KillSwitch, wire helpers, and package entrypoint."""
from __future__ import annotations

import atexit
import runpy
import signal
import subprocess
import sys
import threading
import types

import pytest
from scapy.layers.inet6 import (
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrHopByHop,
)
from scapy.layers.l2 import Ether

import ptjanus6
from ptjanus6 import _version
from ptjanus6.core import plugin as plugin_mod
from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, AttackResult, PluginOption, RunMode
from ptjanus6.core.registry import CoverageRow, Registry, load_registry
from ptjanus6.core.safety import KillSwitch, lab_banner


# ===================================================================== package / __main__
def test_package_metadata_and_main_entrypoint(monkeypatch, capsys):
    assert ptjanus6.__version__ == _version.__version__
    monkeypatch.setattr(sys, "argv", ["ptjanus6", "--version"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("ptjanus6", run_name="__main__")
    assert exc.value.code == 0
    assert _version.__version__ in capsys.readouterr().out


# ===================================================================== AttackContext / RunMode
def test_context_mode_coercion_and_opt():
    ctx_dry = AttackContext(interface="lo", mode="dry-run", opts={"k": 42})
    assert ctx_dry.mode is RunMode.DRYRUN
    assert ctx_dry.mode.sends_packets is False
    assert ctx_dry.opt("k") == 42
    assert ctx_dry.opt("missing", "fallback") == "fallback"

    ctx_atk = AttackContext(interface="lo", mode="attack")
    assert ctx_atk.mode is RunMode.ATTACK
    assert ctx_atk.mode.sends_packets is True

    with pytest.raises(ValueError):
        AttackContext(interface="lo", mode="invalid-mode")


# ===================================================================== AttackPlugin defaults
def test_attack_plugin_base_defaults_and_dataclasses():
    class Minimal(AttackPlugin):
        id = "t-minimal"
        name = "Minimal"
        category = "t"

        def build(self, ctx):
            return []

    p = Minimal()
    ctx = AttackContext(interface="lo")
    assert AttackPlugin.build(p, ctx) == []
    assert p.sniff_filter(ctx) is None
    assert p.respond(ctx, None) == []
    assert p.synthetic_trigger(ctx) is None
    assert p.analyze(ctx, []) == []
    assert p.options() == []
    assert p.remediation() == ""
    assert p.undo(ctx) is None

    opt = PluginOption("x", "help")
    assert opt.default is None and opt.is_flag is False
    res = AttackResult(plugin_id="t-minimal", mode=RunMode.DRYRUN)
    assert res.packets == [] and res.findings == [] and res.extra == {}


def test_validate_catches_active_reserved_and_duplicate_options():
    class BadActive(AttackPlugin):
        id = "t-badactive"
        active = True

        def sniff_filter(self, ctx):
            return "icmp6"

    with pytest.raises(TypeError, match="analyze"):
        BadActive.validate()

    class BadReserved(AttackPlugin):
        id = "t-badres"

        def options(self):
            return [PluginOption("target", "collides with common CLI flag")]

        def build(self, ctx):
            return []

    with pytest.raises(TypeError, match="collides"):
        BadReserved.validate()

    class BadDuplicate(AttackPlugin):
        id = "t-baddup"

        def options(self):
            return [PluginOption("foo", "one"), PluginOption("foo", "two")]

        def build(self, ctx):
            return []

    with pytest.raises(TypeError, match="twice"):
        BadDuplicate.validate()


# ===================================================================== engine loops
def test_execute_period_fallback_sleeps(monkeypatch, spy_send):
    class P(AttackPlugin):
        id = "t-period"
        category = "t"
        dangerous = False

        def build(self, ctx):
            return [Ether(src="02:00:00:00:00:01", dst="33:33:00:00:00:01")]

    sleeps = []
    monkeypatch.setattr(plugin_mod.time, "sleep", lambda d: sleeps.append(d))
    res = P().run(
        AttackContext(interface="lo", mode=RunMode.ATTACK, count=2, rate=0.0, period=0.25)
    )
    assert res.packets_sent == 2
    assert sleeps == [0.25, 0.25]


def test_run_active_attack_mode_probes_sniffs_and_analyzes(monkeypatch):
    sent_pkts = []
    monkeypatch.setattr(wire, "sendp_l2", lambda pkt, iface, verbose=False: sent_pkts.append(pkt))
    monkeypatch.setattr(plugin_mod.time, "sleep", lambda _d: None)

    captured_reply = Ether(src="aa:bb:cc:dd:ee:ff", dst="02:00:00:00:00:01") / IPv6(
        src="fe80::2", dst="fe80::1"
    ) / ICMPv6EchoReply()

    class FakeAsyncSniffer:
        last_kwargs = None

        def __init__(self, **kwargs):
            FakeAsyncSniffer.last_kwargs = kwargs
            self.started = False

        def start(self):
            self.started = True

        def stop(self):
            return [captured_reply]

    import scapy.sendrecv as sr

    monkeypatch.setattr(sr, "AsyncSniffer", FakeAsyncSniffer)

    class ActiveDemo(AttackPlugin):
        id = "t-act"
        category = "t"
        active = True
        dangerous = True

        def build(self, ctx):
            eth = Ether(src="02:00:00:00:00:01", dst="33:33:00:00:00:01")
            return [eth / IPv6() / ICMPv6EchoRequest()]

        def sniff_filter(self, ctx):
            return "icmp6"

        def analyze(self, ctx, packets):
            return [{"type": "host", "address": p[IPv6].src} for p in packets]

    ctx = AttackContext(
        interface="eth0", mode=RunMode.ATTACK, authorized=True, targets=["fe80::/64"], timeout=1.5
    )
    res = ActiveDemo().run(ctx)
    assert FakeAsyncSniffer.last_kwargs["iface"] == "eth0"
    assert FakeAsyncSniffer.last_kwargs["filter"] == "icmp6"
    assert len(sent_pkts) == 1
    assert res.packets_sent == 1
    assert res.findings == [{"type": "host", "address": "fe80::2"}]
    assert any("listened 1.5s" in n for n in res.notes)


def test_run_active_attack_mode_keyboard_interrupt(monkeypatch):
    monkeypatch.setattr(plugin_mod.time, "sleep", lambda _d: None)

    def _boom(*_a, **_kw):
        raise KeyboardInterrupt

    monkeypatch.setattr(wire, "sendp_l2", _boom)

    class FakeAsyncSniffer:
        def __init__(self, **_kw):
            pass

        def start(self):
            pass

        def stop(self):
            return []

    import scapy.sendrecv as sr

    monkeypatch.setattr(sr, "AsyncSniffer", FakeAsyncSniffer)

    class ActiveInt(AttackPlugin):
        id = "t-act-int"
        category = "t"
        active = True
        dangerous = False

        def build(self, ctx):
            return [object()]

        def sniff_filter(self, ctx):
            return "icmp6"

        def analyze(self, ctx, packets):
            return []

    res = ActiveInt().run(AttackContext(interface="eth0", mode=RunMode.ATTACK, timeout=0.0))
    assert res.interrupted is True
    assert any("interrupted after 0" in n for n in res.notes)


def test_run_reactive_attack_mode_handles_triggers_and_interrupt(monkeypatch):
    sent = []
    monkeypatch.setattr(
        wire, "sendp_l2", lambda pkt, iface, verbose=False: sent.append((pkt, iface))
    )

    class ReactDemo(AttackPlugin):
        id = "t-react-atk"
        category = "t"
        reactive = True
        dangerous = True

        def sniff_filter(self, ctx):
            return "icmp6"

        def respond(self, ctx, trigger):
            eth = Ether(src="02:00:00:00:00:01", dst="33:33:00:00:00:01")
            return [eth / IPv6() / ICMPv6EchoReply()]

    import scapy.sendrecv as sr

    def fake_sniff(**kwargs):
        kwargs["prn"](object())
        kwargs["prn"](object())

    monkeypatch.setattr(sr, "sniff", fake_sniff)
    ctx = AttackContext(
        interface="eth0",
        mode=RunMode.ATTACK,
        authorized=True,
        targets=["2001:db8::/64"],
        count=2,
        timeout=2.0,
    )
    res = ReactDemo().run(ctx)
    assert res.packets_sent == 2
    assert len(sent) == 2
    assert res.interrupted is False

    def interrupting_sniff(**kwargs):
        kwargs["prn"](object())
        raise KeyboardInterrupt

    monkeypatch.setattr(sr, "sniff", interrupting_sniff)
    res2 = ReactDemo().run(ctx)
    assert res2.interrupted is True
    assert res2.packets_sent == 1
    assert any("interrupted after 1" in n for n in res2.notes)


# ===================================================================== Registry extras
def test_registry_onerror_in_category_and_coverage(monkeypatch):
    import pkgutil

    real = load_registry()
    nd_mods = real.in_category("nd")
    assert len(nd_mods) == 6
    assert all(m.category == "nd" for m in nd_mods)
    cov = real.coverage()
    assert all(isinstance(r, CoverageRow) for r in cov)

    reg = Registry()

    def fake_walk(path, prefix="", onerror=None):
        try:
            raise ImportError("walk error")
        except ImportError:
            onerror(prefix + "badmod")
        return []

    monkeypatch.setattr(pkgutil, "walk_packages", fake_walk)
    reg.discover("ptjanus6.plugins")
    assert reg.import_errors == [("ptjanus6.plugins.badmod", "walk error")]


# ===================================================================== Safety: KillSwitch & banner
def test_killswitch_arm_disarm_and_thread_fallback(monkeypatch):
    unregistered = []
    signals_set = []
    orig_sigint = signal.getsignal(signal.SIGINT)
    orig_sigterm = signal.getsignal(signal.SIGTERM)
    monkeypatch.setattr(atexit, "unregister", lambda fn: unregistered.append(fn))
    monkeypatch.setattr(signal, "signal", lambda sig, handler: signals_set.append((sig, handler)))

    ks = KillSwitch()
    ks.disarm()  # no-op when not armed
    assert ks._armed is False

    ks.register(lambda: None)
    assert ks._armed is True
    ks.arm()  # idempotent when already armed
    ks.disarm()
    assert ks._armed is False
    assert unregistered == [ks.fire]
    assert any(s == signal.SIGINT and h == orig_sigint for s, h in signals_set)
    assert any(s == signal.SIGTERM and h == orig_sigterm for s, h in signals_set)

    # Background thread arm() gracefully ignores signal.signal ValueError
    def _raise_valerr(*_a, **_k):
        raise ValueError("signal only works in main thread")

    monkeypatch.setattr(signal, "signal", _raise_valerr)
    ks2 = KillSwitch()
    exc_box = []

    def worker():
        try:
            ks2.register(lambda: None)
        except Exception as exc:
            exc_box.append(exc)

    t = threading.Thread(target=worker)
    t.start()
    t.join()
    assert exc_box == []
    assert ks2._armed is True
    ks2.disarm()  # handles ValueError during restore too


def test_lab_banner_prints_and_respects_condition(capsys):
    from ptjanus6.plugins.nd.ra_rogue import RogueRA

    p = RogueRA()
    ctx = AttackContext(
        interface="eth0", mode=RunMode.ATTACK, authorized=True, targets=["2001:db8::/64"]
    )
    lab_banner(p, ctx, condition=False)
    assert capsys.readouterr().out == ""

    lab_banner(p, ctx, condition=True)
    out = capsys.readouterr().out
    assert "ACTIVE ATTACK" in out and "nd-ra-rogue" in out and "2001:db8::/64" in out


# ===================================================================== wire.py full unit coverage
def test_wire_validation_and_interface_helpers(monkeypatch):
    assert wire.is_valid_mac("02:aa:bb:cc:dd:ee") is True
    assert wire.is_valid_mac("bad-mac") is False
    assert wire.is_valid_mac("") is False
    assert wire.is_valid_ip("2001:db8::1") is True
    assert wire.is_valid_ip("192.0.2.1") is True
    assert wire.is_valid_ip("999.999.999.999") is False

    assert wire.unspecified_solicited_node("2001:db8::1:abcd") == "ff02::1:ff01:abcd"

    monkeypatch.setattr(wire, "get_if_hwaddr", lambda iface: "02:11:22:33:44:55")
    assert wire.get_src_mac("eth0") == "02:11:22:33:44:55"

    import netifaces

    monkeypatch.setattr(
        netifaces,
        "ifaddresses",
        lambda iface: {netifaces.AF_INET6: [{"addr": "2001:db8::1"}, {"addr": "fe80::42%eth0"}]},
    )
    assert wire.get_link_local("eth0") == "fe80::42"

    def _boom_ifaddr(_iface):
        raise RuntimeError("no iface")

    monkeypatch.setattr(netifaces, "ifaddresses", _boom_ifaddr)
    assert wire.get_link_local("missing") is None

    monkeypatch.setattr(netifaces, "interfaces", lambda: ["lo", "eth0"])
    assert wire.validate_interface("eth0") == (True, ["lo", "eth0"])
    assert wire.validate_interface("eth9") == (False, ["lo", "eth0"])

    def _boom_ifaces():
        raise RuntimeError("boom")

    monkeypatch.setattr(netifaces, "interfaces", _boom_ifaces)
    assert wire.validate_interface("eth0") == (True, [])


def test_wire_interface_is_up_all_outcomes(monkeypatch):
    up_out = "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> state UP"
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: types.SimpleNamespace(returncode=0, stdout=up_out),
    )
    assert wire.interface_is_up("eth0") is True

    down_out = "2: eth0: <BROADCAST,MULTICAST> state DOWN"
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: types.SimpleNamespace(returncode=0, stdout=down_out),
    )
    assert wire.interface_is_up("eth0") is False

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: types.SimpleNamespace(returncode=1, stdout=""),
    )
    assert wire.interface_is_up("eth0") is None

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(OSError("no ip")))
    assert wire.interface_is_up("eth0") is None


def test_wire_mac_resolution_and_sendp_l2(monkeypatch):
    import scapy.layers.inet6 as inet6
    import scapy.layers.l2 as l2

    monkeypatch.setattr(inet6, "getmacbyip6", lambda addr, chainCC=1: "aa:bb:cc:dd:ee:01")
    assert wire.resolve_mac6("2001:db8::1", "eth0") == "aa:bb:cc:dd:ee:01"
    assert wire.peer_mac("2001:db8::1", "eth0", sending=True) == "aa:bb:cc:dd:ee:01"
    assert (
        wire.peer_mac("2001:db8::1", "eth0", sending=True, explicit="11:22:33:44:55:66")
        == "11:22:33:44:55:66"
    )
    assert wire.peer_mac("ff02::1", "eth0", sending=True) == "33:33:00:00:00:01"
    assert wire.peer_mac("2001:db8::1", "eth0", sending=False) == wire.PLACEHOLDER_PEER_MAC

    def _nd_fail(_addr, chainCC=1):
        raise RuntimeError("nd fail")

    monkeypatch.setattr(inet6, "getmacbyip6", _nd_fail)
    assert wire.resolve_mac6("2001:db8::1", "eth0") is None
    with pytest.raises(ValueError, match="could not resolve"):
        wire.peer_mac("2001:db8::1", "eth0", sending=True)

    monkeypatch.setattr(l2, "getmacbyip", lambda addr: "aa:bb:cc:dd:ee:02")
    assert wire.peer_mac_v4("192.0.2.1", "eth0", sending=True) == "aa:bb:cc:dd:ee:02"
    assert (
        wire.peer_mac_v4("192.0.2.1", "eth0", sending=True, explicit="11:22:33:44:55:77")
        == "11:22:33:44:55:77"
    )
    assert wire.peer_mac_v4("192.0.2.1", "eth0", sending=False) == wire.PLACEHOLDER_PEER_MAC
    monkeypatch.setattr(l2, "getmacbyip", lambda addr: None)
    with pytest.raises(ValueError, match="could not ARP-resolve"):
        wire.peer_mac_v4("192.0.2.1", "eth0", sending=True)

    calls = []
    monkeypatch.setattr(
        wire, "sendp", lambda pkt, iface, verbose=0: calls.append((pkt, iface, verbose))
    )
    wire.sendp_l2("PKT", "eth0", verbose=False)
    wire.sendp_l2("PKT", "eth0", verbose=True)
    assert calls == [("PKT", "eth0", 0), ("PKT", "eth0", 1)]


def test_wire_transition_and_eh_helpers():
    assert wire.embed_ipv4("64:ff9b::/96", "8.8.8.8") == "64:ff9b::808:808"
    assert wire.embed_ipv4("2001:db8::/64", "192.0.2.1") == "2001:db8::c0:2:100:0"
    with pytest.raises(ValueError, match="RFC 6052"):
        wire.embed_ipv4("2001:db8::/60", "8.8.8.8")

    from ipaddress import IPv6Address, IPv6Network

    rh = wire.random_host("2001:db8:1::/64")
    assert IPv6Address(rh) in IPv6Network("2001:db8:1::/64")

    assert wire.map_psid_port(0, 0, psid_offset=6, i=1, j=5) == (1 << 10) + 5
    p = wire.map_psid_port(5, 8, psid_offset=6, i=2, j=1)
    assert 1024 <= p <= 65535
    with pytest.raises(ValueError, match="exceed"):
        wire.map_psid_port(0, 12, psid_offset=6)
    with pytest.raises(ValueError, match="exceeds 16 bits"):
        wire.map_psid_port(0, 0, psid_offset=6, i=100)

    ce = wire.map_ce_address("2001:db8:ce00::/40", "198.51.100.5", 0x1234)
    assert wire.map_decode_ce(ce) == ("198.51.100.5", 0x1234)

    # dhcp6_fqdn edge cases: empty label, underscore ASCII, IDNA, >63 label
    assert wire.dhcp6_fqdn("a..b") == b"\x01a\x00\x01b\x00"
    assert wire.dhcp6_fqdn("aftr_1.example") == b"\x06aftr_1\x07example\x00"
    assert wire.dhcp6_fqdn("münchen.example").startswith(b"\x0exn--mnchen-3ya")
    with pytest.raises(ValueError, match="too long"):
        wire.dhcp6_fqdn("a" * 64 + ".example")

    lw = wire.s46_cont_lw([wire.s46_br("2001:db8::1")], [b"\x00\x5c\x00\x00"])
    assert lw.optcode == wire.OPTION_S46_CONT_LW == 96
    assert bytes(lw.data).endswith(b"\x00\x5c\x00\x00")

    assert isinstance(wire.hop_by_hop([]), IPv6ExtHdrHopByHop)
    assert isinstance(wire.dest_opts([]), IPv6ExtHdrDestOpt)
