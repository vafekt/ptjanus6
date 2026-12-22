"""Adversarial safety / kill-switch audit of the ptjanus6 core engine.

These tests think like an attacker attacking *their own tool*: they try to reach a
send in dry-run, to bypass the authorization gate through the reactive / continuous /
undo paths, and to crash plugin discovery. No root, no real packets: ``spy_send``
replaces every send/resolve primitive with a counter, and ``_neutralize_exit_hooks``
(both in conftest.py) keep the kill-switch from touching process-global state.

The three defects this file originally flagged as ``xfail(strict=True)`` (registry
discovery crashing on a plugin whose options()/__init__ raises, and ether_for silently
serializing an unresolved unicast dst to broadcast) have since been FIXED by the parent;
those are now plain regression tests that assert the corrected behaviour.
"""
from __future__ import annotations

import types

import pytest

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, RunMode
from ptjanus6.core.registry import Registry, load_registry
from ptjanus6.core.safety import AuthorizationError, KillSwitch
from ptjanus6.main import _resolve_mode
from ptjanus6.plugins.nd.dad_dos import DADDenial
from ptjanus6.plugins.nd.ra_rogue import RogueRA


# --------------------------------------------------------------------------- helpers
class _DangerousUndoableProactive(AttackPlugin):
    """A dangerous, undoable plugin whose undo *would* send if it ever fired."""

    id = "adv-undoable"
    name = "adv-undoable"
    category = "adv"
    dangerous = True
    undoable = True

    def __init__(self):
        self.undo_fired = 0

    def build(self, ctx):
        # one all-nodes multicast frame (deterministic L2, no resolution needed)
        from scapy.layers.inet6 import ICMPv6ND_RA, IPv6
        eth = wire.ether_for(wire.ALL_NODES, ctx.src_mac or wire.PLACEHOLDER_MAC)
        return [eth / IPv6(src=ctx.src_ip or "fe80::1", dst=wire.ALL_NODES) / ICMPv6ND_RA()]

    def undo(self, ctx):
        def _revert():
            self.undo_fired += 1
            wire.sendp_l2(object(), ctx.interface)   # the ONLY wire primitive
        return _revert


class _DangerousProactive(AttackPlugin):
    id = "adv-danger"
    name = "adv-danger"
    category = "adv"
    dangerous = True

    def build(self, ctx):
        # a non-empty build: if the gate failed we would have had packets to send
        return [object()]


def _ctx(**kw):
    kw.setdefault("interface", "eth0")
    kw.setdefault("src_mac", "02:00:00:00:00:01")
    kw.setdefault("src_ip", "fe80::1")
    return AttackContext(**kw)


# ======================================================================= Invariant 1
# DRY-RUN IS THE DEFAULT AND SENDS ZERO PACKETS / CHANGES ZERO STATE.

def test_dryrun_is_the_context_default_and_fail_closed():
    """The default mode is dry-run, and only ATTACK sends. `_resolve_mode` is fail-closed:
    a missing / false `--attack` resolves to dry-run."""
    assert AttackContext(interface="").mode is RunMode.DRYRUN
    assert RunMode.DRYRUN.sends_packets is False
    assert RunMode.ATTACK.sends_packets is True
    assert _resolve_mode(types.SimpleNamespace()) is RunMode.DRYRUN            # arg absent
    assert _resolve_mode(types.SimpleNamespace(mode_attack=False)) is RunMode.DRYRUN
    assert _resolve_mode(types.SimpleNamespace(mode_attack=True)) is RunMode.ATTACK


def test_dryrun_dangerous_undoable_arms_nothing_and_sends_nothing(spy_send):
    """A dangerous + undoable plugin in dry-run: no auth needed, NO undo registered, the
    kill-switch is never armed, and zero packets reach the wire. (undo cannot send in
    dry-run because it is never even registered.)"""
    plugin = _DangerousUndoableProactive()
    ks = KillSwitch()
    result = plugin.run(_ctx(mode=RunMode.DRYRUN, killswitch=ks))

    assert result.packets_built == 1 and result.packets_sent == 0
    assert ks._undos == [], "undo must NOT be registered in dry-run"
    assert ks._armed is False, "kill-switch must NOT arm in dry-run"
    assert spy_send.total == 0


def test_dryrun_of_real_reference_plugin_sends_nothing(spy_send):
    """The shipped reference plugin (nd-ra-rogue, dangerous+undoable) previews in dry-run
    with zero sends and an unarmed kill-switch."""
    ks = KillSwitch()
    result = RogueRA().run(_ctx(mode=RunMode.DRYRUN, killswitch=ks))
    assert result.packets_built >= 1 and result.packets_sent == 0
    assert ks._undos == [] and ks._armed is False
    assert spy_send.total == 0
    assert spy_send["getmacbyip6"] == 0, "dry-run must never resolve a peer via ND"


def test_reactive_dangerous_dryrun_previews_without_sending_or_arming(spy_send):
    """Reactive dangerous plugin in dry-run: previews the reply via synthetic_trigger,
    never enters the sniff/send loop, never arms the kill-switch, sends nothing."""
    ks = KillSwitch()
    result = DADDenial().run(_ctx(mode=RunMode.DRYRUN, interface="", killswitch=ks))
    assert result.packets_built == 1, "preview should craft the DAD-defence NA"
    assert result.packets_sent == 0
    assert ks._armed is False
    assert spy_send.total == 0


# ======================================================================= Invariant 2
# ATTACK REQUIRES BOTH --i-am-authorized AND A --target SCOPE, ON EVERY PATH.

def test_attack_without_authorization_raises_before_build(spy_send):
    """Proactive dangerous attack without --i-am-authorized: run() raises BEFORE build/
    send, even though a target scope is present."""
    plugin = _DangerousProactive()
    with pytest.raises(AuthorizationError):
        plugin.run(_ctx(mode=RunMode.ATTACK, authorized=False, targets=["2001:db8::/64"]))
    assert spy_send.total == 0


def test_attack_without_target_scope_raises(spy_send):
    """Proactive dangerous attack with the flag but no --target scope: still refused."""
    plugin = _DangerousProactive()
    with pytest.raises(AuthorizationError):
        plugin.run(_ctx(mode=RunMode.ATTACK, authorized=True, targets=[]))
    assert spy_send.total == 0


def test_continuous_mode_is_still_gated(spy_send):
    """count==0 (continuous) must not slip past the gate: an unauthorized continuous
    attack raises at the top of run(), never reaching the unbounded send loop."""
    plugin = _DangerousProactive()
    with pytest.raises(AuthorizationError):
        plugin.run(_ctx(mode=RunMode.ATTACK, authorized=False,
                        targets=["2001:db8::/64"], count=0))
    assert spy_send.total == 0


def test_reactive_attack_is_gated_through_run(spy_send):
    """The reactive path is gated by the SAME run() check: a reactive dangerous attack
    without authorization raises before any sniff()/send, no matter the caller."""
    with pytest.raises(AuthorizationError):
        DADDenial().run(_ctx(mode=RunMode.ATTACK, authorized=False, targets=["2001:db8::1"]))
    assert spy_send.total == 0


def test_reactive_attack_requires_target_scope(spy_send):
    with pytest.raises(AuthorizationError):
        DADDenial().run(_ctx(mode=RunMode.ATTACK, authorized=True, targets=[]))
    assert spy_send.total == 0


# ======================================================================= Invariant 3
# AUTO-UNDO: ARMED ONLY WHEN SENDING, AND REVERT CAN ONLY REACH THE WIRE VIA THE
# ONE SPYABLE PRIMITIVE (so it can never send in dry-run, and is catchable in tests).

def test_undo_armed_in_attack_and_revert_routes_through_the_one_send_primitive(spy_send):
    """Attack mode on an undoable dangerous plugin: the undo is registered (armed), the
    build is sent via wire.sendp_l2, and firing the kill-switch runs the revert, which
    reaches the wire ONLY through the same wire.sendp_l2 choke point (0 real sends)."""
    plugin = _DangerousUndoableProactive()
    ks = KillSwitch()
    result = plugin.run(_ctx(mode=RunMode.ATTACK, authorized=True,
                             targets=["2001:db8::/64"], count=1, killswitch=ks))

    assert result.packets_sent == 1
    assert spy_send["sendp_l2"] == 1
    assert len(ks._undos) == 1 and ks._armed is True

    ks.fire()
    assert plugin.undo_fired == 1, "revert must run on fire()"
    assert spy_send["sendp_l2"] == 2, "revert reaches the wire only via wire.sendp_l2"
    # No revert ever bypassed the choke point into raw scapy or an ND resolve.
    assert spy_send["sendp"] == 0 and spy_send["send"] == 0 and spy_send["getmacbyip6"] == 0

    ks.fire()  # fire-once
    assert plugin.undo_fired == 1 and spy_send["sendp_l2"] == 2


def test_no_undo_flag_disables_arming_even_when_sending(spy_send):
    """--no-undo (enable_undo=False) means no undo is registered, so Ctrl-C/exit cannot
    revert, the operator opted out explicitly."""
    plugin = _DangerousUndoableProactive()
    ks = KillSwitch()
    plugin.run(_ctx(mode=RunMode.ATTACK, authorized=True, targets=["2001:db8::/64"],
                    count=1, enable_undo=False, killswitch=ks))
    assert ks._undos == [] and ks._armed is False
    assert spy_send["sendp_l2"] == 1   # the attack itself still sent once


# ======================================================================= Fleet-wide confirmations
def test_every_shipped_plugin_is_gated_and_does_not_bypass_run():
    """Safety is a property of the engine's run(): confirm NO shipped module is marked
    non-dangerous (which would send with neither flag nor scope) and NO module overrides
    run()/_execute/_run_reactive to sidestep the authorization gate or send loop."""
    reg = load_registry()
    assert reg.import_errors == []
    plugins = reg.all()
    assert len(plugins) >= 38
    for cls in plugins:
        assert cls.dangerous is True, f"{cls.id} is not dangerous -> would send ungated"
        assert cls.run is AttackPlugin.run, f"{cls.id} overrides run() (bypasses the gate)"
        assert cls._execute is AttackPlugin._execute, f"{cls.id} overrides _execute"
        assert cls._run_reactive is AttackPlugin._run_reactive, f"{cls.id} overrides reactive loop"


# ======================================================================= Registry resilience
def test_broken_import_is_collected_not_fatal(make_plugin_pkg):
    """Baseline resilience that HOLDS: an import-time exception is recorded, siblings
    still discovered."""
    pkg = make_plugin_pkg({
        "good.py": (
            "from ptjanus6.core.plugin import AttackPlugin\n"
            "class G(AttackPlugin):\n"
            "    id='adv-g'; name='G'; category='adv'\n"
            "    def build(self, ctx): return []\n"
        ),
        "boom.py": "raise RuntimeError('import boom')\n",
    })
    reg = Registry().discover(pkg)
    assert reg.get("adv-g") is not None
    assert any(m.endswith(".boom") for m, _ in reg.import_errors)


def test_discovery_survives_plugin_whose_options_raises(make_plugin_pkg):
    # FIXED: registry._register now catches ANY exception from validate()/options(),
    # records the module in import_errors, and keeps discovering the rest.
    pkg = make_plugin_pkg({
        "good.py": (
            "from ptjanus6.core.plugin import AttackPlugin\n"
            "class G(AttackPlugin):\n"
            "    id='adv-g2'; name='G'; category='adv'\n"
            "    def build(self, ctx): return []\n"
        ),
        "optboom.py": (
            "from ptjanus6.core.plugin import AttackPlugin\n"
            "class OptBoom(AttackPlugin):\n"
            "    id='adv-optboom'; name='OptBoom'; category='adv'\n"
            "    def build(self, ctx): return []\n"
            "    def options(self):\n"
            "        raise ValueError('options exploded')\n"
        ),
    })
    reg = Registry().discover(pkg)               # must NOT raise
    assert reg.get("adv-g2") is not None, "a sibling plugin must still be discovered"
    assert any(m.endswith(".optboom") for m, _ in reg.import_errors), (
        "the faulty plugin must be recorded in import_errors, not crash discovery"
    )


def test_discovery_survives_plugin_whose_init_raises(make_plugin_pkg):
    # FIXED: a plugin whose __init__ raises is caught during validate() and recorded,
    # not fatal to discovery.
    pkg = make_plugin_pkg({
        "good.py": (
            "from ptjanus6.core.plugin import AttackPlugin\n"
            "class G(AttackPlugin):\n"
            "    id='adv-g3'; name='G'; category='adv'\n"
            "    def build(self, ctx): return []\n"
        ),
        "initboom.py": (
            "from ptjanus6.core.plugin import AttackPlugin\n"
            "class InitBoom(AttackPlugin):\n"
            "    id='adv-initboom'; name='InitBoom'; category='adv'\n"
            "    def __init__(self):\n"
            "        raise RuntimeError('init exploded')\n"
            "    def build(self, ctx): return []\n"
        ),
    })
    reg = Registry().discover(pkg)               # must NOT raise
    assert reg.get("adv-g3") is not None


# ======================================================================= wire.py artifact fidelity
def test_ether_for_refuses_unresolved_unicast_dst(spy_send):
    """FIXED: ether_for now FAILS CLOSED on an unresolved unicast dst instead of letting
    scapy serialize/send/pcap it as broadcast ff:ff:ff:ff:ff:ff. A caller must resolve the
    MAC via wire.peer_mac(...) first; multicast is still fine (deterministic 33:33 MAC)."""
    from scapy.layers.inet6 import ICMPv6ND_RA

    with pytest.raises(ValueError):
        wire.ether_for("2001:db8::2", "02:00:00:00:00:01")     # unicast, no dst_mac -> refuse
    # multicast still builds (no resolution needed)
    eth = wire.ether_for(wire.ALL_NODES, "02:00:00:00:00:01") / ICMPv6ND_RA()
    assert eth.dst == "33:33:00:00:00:01"
    assert spy_send.total == 0
