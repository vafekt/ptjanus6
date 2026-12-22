"""Proactive send loop (count / rate / clean interrupt) and reactive dry-run preview
(I3), plus validate() shape enforcement and the "dry-run sends nothing, even through
pcap writing" guarantee (I5) for both plugin shapes."""
import pytest
from scapy.all import Ether
from scapy.layers.inet6 import IPv6, ICMPv6EchoReply, ICMPv6EchoRequest

from ptjanus6.core import plugin as plugin_mod
from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, RunMode
from ptjanus6.output import pcap as pcap_out


# =========================================================================== fixtures
class OneFrameProactive(AttackPlugin):
    id = "t-oneframe"
    name = "one-frame"
    category = "t"
    dangerous = False

    def build(self, ctx):
        eth = wire.ether_for(wire.ALL_NODES, ctx.src_mac or wire.PLACEHOLDER_MAC)
        return [eth / IPv6(src="fe80::1", dst=wire.ALL_NODES) / ICMPv6EchoRequest()]


class UnicastProactive(AttackPlugin):
    """Builds a UNICAST-targeted frame with an explicit dst MAC (the normal reply path)."""
    id = "t-unicast"
    name = "unicast"
    category = "t"
    dangerous = False

    def build(self, ctx):
        eth = wire.ether_for("2001:db8::2", ctx.src_mac or wire.PLACEHOLDER_MAC,
                             dst_mac="aa:bb:cc:dd:ee:ff")
        return [eth / IPv6(src="2001:db8::1", dst="2001:db8::2") / ICMPv6EchoRequest()]


class PingReplyReactive(AttackPlugin):
    id = "t-pingreply"
    name = "ping-reply"
    category = "t"
    reactive = True
    dangerous = False

    def sniff_filter(self, ctx):
        return "icmp6"

    def respond(self, ctx, trigger):
        eth = wire.ether_for(wire.ALL_NODES, ctx.src_mac or wire.PLACEHOLDER_MAC)
        return [eth / IPv6(src=ctx.src_ip or "fe80::1", dst=wire.ALL_NODES) / ICMPv6EchoReply()]

    def synthetic_trigger(self, ctx):
        return (Ether() / IPv6(src="2001:db8::9", dst="2001:db8::1") / ICMPv6EchoRequest())


class ReactiveNoTrigger(PingReplyReactive):
    id = "t-notrigger"

    def synthetic_trigger(self, ctx):
        return None


def _attack_ctx(**kw):
    kw.setdefault("interface", "eth0")
    kw.setdefault("mode", RunMode.ATTACK)
    kw.setdefault("src_mac", "02:00:00:00:00:01")
    kw.setdefault("src_ip", "fe80::1")
    return AttackContext(**kw)


# =========================================================================== count (I3)
def test_execute_sends_count_times(spy_send):
    plugin = OneFrameProactive()
    result = plugin.run(_attack_ctx(count=3))
    assert spy_send["sendp_l2"] == 3
    assert result.packets_sent == 3
    assert result.packets_built == 1
    assert result.interrupted is False


def test_execute_count_one_default(spy_send):
    plugin = OneFrameProactive()
    result = plugin.run(_attack_ctx(count=1))
    assert spy_send["sendp_l2"] == 1
    assert result.packets_sent == 1


# =========================================================================== rate (I3)
def test_execute_rate_inserts_delay(monkeypatch, spy_send):
    sleeps = []
    monkeypatch.setattr(plugin_mod.time, "sleep", lambda d: sleeps.append(d))
    plugin = OneFrameProactive()
    result = plugin.run(_attack_ctx(count=2, rate=50.0))
    assert result.packets_sent == 2
    assert len(sleeps) == 2, "rate>0 must sleep once per sent packet"
    assert all(abs(d - (1.0 / 50.0)) < 1e-9 for d in sleeps)


def test_execute_no_rate_no_delay(monkeypatch, spy_send):
    sleeps = []
    monkeypatch.setattr(plugin_mod.time, "sleep", lambda d: sleeps.append(d))
    OneFrameProactive().run(_attack_ctx(count=2, rate=0.0))
    assert sleeps == [], "rate=0 (unlimited) must not sleep"


# =========================================================================== KeyboardInterrupt (I3)
def test_execute_returns_partial_on_keyboard_interrupt(monkeypatch):
    calls = {"n": 0}

    def _interrupting_send(pkt, interface, *, verbose=False):
        calls["n"] += 1
        if calls["n"] == 3:
            raise KeyboardInterrupt
    monkeypatch.setattr(wire, "sendp_l2", _interrupting_send)

    plugin = OneFrameProactive()
    # count=0 => continuous; the interrupt is the only thing that stops it.
    result = plugin.run(_attack_ctx(count=0))

    assert result.interrupted is True
    assert result.packets_sent == 2, "sent is counted only after a successful send"
    assert any("interrupted after 2" in n for n in result.notes)


# =========================================================================== reactive dry-run (I3)
def test_reactive_dryrun_previews_without_sending(spy_send):
    plugin = PingReplyReactive()
    ctx = AttackContext(interface="", mode=RunMode.DRYRUN,
                        src_mac="02:00:00:00:00:01", src_ip="fe80::1")
    result = plugin.run(ctx)
    assert result.packets_built == 1, "dry-run previews the reply via synthetic_trigger+respond"
    assert result.packets_sent == 0
    assert result.packets and result.packets[0].haslayer(ICMPv6EchoReply)
    assert spy_send.total == 0


def test_reactive_dryrun_without_trigger_notes_it(spy_send):
    result = ReactiveNoTrigger().run(
        AttackContext(interface="", mode=RunMode.DRYRUN, src_mac="02:00:00:00:00:01"))
    assert result.packets_built == 0
    assert any("synthetic_trigger" in n for n in result.notes)
    assert spy_send.total == 0


# =========================================================================== dry-run + pcap (I5)
def test_proactive_dryrun_sends_nothing_even_when_writing_pcap(spy_send, tmp_path):
    plugin = UnicastProactive()
    ctx = AttackContext(interface="", mode=RunMode.DRYRUN, src_mac="02:00:00:00:00:01")
    result = plugin.run(ctx)
    assert result.packets_sent == 0

    out = pcap_out.write_pcap(str(tmp_path / "out.pcap"), result.packets)
    # Writing the pcap of a unicast-targeted frame must NOT send and must NOT trigger an
    # NS to resolve the dst (I5). All send/resolve primitives stay at zero.
    assert spy_send.total == 0
    assert spy_send["getmacbyip6"] == 0

    from scapy.utils import rdpcap
    read_back = rdpcap(out)
    assert len(read_back) == 1
    assert read_back[0].dst == "aa:bb:cc:dd:ee:ff"


def test_reactive_dryrun_sends_nothing_even_when_writing_pcap(spy_send, tmp_path):
    plugin = PingReplyReactive()
    ctx = AttackContext(interface="", mode=RunMode.DRYRUN,
                        src_mac="02:00:00:00:00:01", src_ip="fe80::1")
    result = plugin.run(ctx)
    pcap_out.write_pcap(str(tmp_path / "reactive.pcap"), result.packets)
    assert spy_send.total == 0


# =========================================================================== validate() shapes
def test_validate_accepts_well_formed_proactive():
    OneFrameProactive.validate()  # must not raise


def test_validate_accepts_well_formed_reactive():
    PingReplyReactive.validate()  # must not raise


def test_validate_rejects_proactive_without_build():
    class Bad(AttackPlugin):
        id = "t-bad"
        name = "bad"
        category = "t"
    with pytest.raises(TypeError, match="build"):
        Bad.validate()


def test_validate_rejects_reactive_missing_respond():
    class BadReactive(AttackPlugin):
        id = "t-badreact"
        name = "bad-react"
        category = "t"
        reactive = True

        def sniff_filter(self, ctx):
            return "icmp6"
        # respond() left as the base no-op -> invalid
    with pytest.raises(TypeError, match="sniff_filter|respond"):
        BadReactive.validate()
