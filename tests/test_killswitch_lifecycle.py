"""Regression tests for the kill-switch lifecycle in non-exiting callers.

A one-shot CLI run leans on ``atexit``/signal hooks to fire a module's undo when the
process exits. The MCP service and the campaign runner are *not* one-shot: they run many
modules in one long-lived process, so they must fire-and-disarm each run's kill-switch
themselves. If they do not, injected state (a rogue RA / PREF64) is never reverted per
request and every undoable run leaks a hijacked SIGINT/SIGTERM handler.

These tests pin the observable guarantee - the undo runs *before the call returns* - and
are independent of the process-global hooks (which ``conftest`` neutralises suite-wide).
"""
from __future__ import annotations

from ptjanus6.core.context import AttackContext, RunMode
from ptjanus6.core.safety import KillSwitch
from ptjanus6.campaign.runner import _release_killswitch
from ptjanus6.mcp import service


def test_service_reverts_injected_state_within_request(spy_send):
    """An undoable module run through the service reverts itself before returning.

    ``nd-ra-rogue`` sends one rogue RA (``packets_sent == 1``) and registers a withdraw
    (lifetime-0 RA) undo. With the per-request fire the withdraw is sent inside the call,
    so the wire sees two frames; without it the rogue RA would persist in the daemon.
    """
    out = service.run_module("nd-ra-rogue", target="2001:db8::/64", interface="lo")
    assert out["packets_sent"] == 1
    # attack frame + the undo withdraw frame, both through the single send primitive.
    assert spy_send.total == 2


def test_service_dry_run_registers_no_undo(spy_send):
    out = service.run_module(
        "nd-ra-rogue", target="2001:db8::/64", interface="lo", mode="dry-run"
    )
    assert out["mode"] == "dry-run"
    assert spy_send.total == 0


def test_release_killswitch_fires_then_disarms():
    """The runner helper runs the undo once and resets the switch to a pristine state."""
    fired: list[int] = []
    ctx = AttackContext(interface="lo", mode=RunMode.ATTACK)
    ctx.killswitch.register(lambda: fired.append(1))
    assert ctx.killswitch._armed is True

    _release_killswitch(ctx)

    assert fired == [1]                 # undo ran
    assert ctx.killswitch._armed is False
    # disarm resets the switch so the instance is cleanly reusable.
    assert ctx.killswitch._undos == []
    assert ctx.killswitch._fired is False

    # Idempotent: a lingering atexit entry firing later must not double-revert.
    _release_killswitch(ctx)
    assert fired == [1]


def test_disarmed_switch_is_reusable_without_replaying_old_undos():
    """After fire+disarm, re-registering must NOT replay the previous run's undo.

    A reset that cleared only the fire-once latch (not the undo list) would re-run the old
    undo on the next fire - reverting state a later run never injected. disarm() clears both.
    """
    calls: list[str] = []
    ks = KillSwitch()
    ks.register(lambda: calls.append("first"))
    ks.fire()
    ks.disarm()
    ks.register(lambda: calls.append("second"))
    ks.fire()
    ks.disarm()
    assert calls == ["first", "second"]     # each fired exactly once, no replay


def test_fresh_killswitch_per_release_does_not_accumulate():
    """Releasing one switch must not keep another's undo armed (no cross-run bleed)."""
    seen: list[str] = []
    for name in ("a", "b", "c"):
        ctx = AttackContext(interface="lo", mode=RunMode.ATTACK)
        ctx.killswitch.register(lambda n=name: seen.append(n))
        _release_killswitch(ctx)
    assert seen == ["a", "b", "c"]      # each fired once, in its own run
