"""Reversibility rails for a tool that sends real, disruptive traffic.

Two mechanisms:

* :class:`KillSwitch` - plugins register undo callables; they run on Ctrl-C / exit so
  injected state (rogue routes, poisoned caches, forwarding changes) is reverted. This is
  the kill-switch: whatever a module injects on the wire, it can take back.
* :func:`lab_banner` - a loud, unmissable reminder of what is about to happen before a
  sending run.
"""
from __future__ import annotations

import atexit
import signal
import sys
import threading
from typing import TYPE_CHECKING, Callable

from ptlibs import ptprinthelper

if TYPE_CHECKING:  # pragma: no cover
    from ptjanus6.core.context import AttackContext
    from ptjanus6.core.plugin import AttackPlugin


class KillSwitch:
    """Collects undo callables and runs them exactly once on exit or interrupt."""

    def __init__(self) -> None:
        self._undos: list[Callable[[], None]] = []
        self._armed = False
        self._fired = False
        self._lock = threading.RLock()
        self._prev_sigint = None
        self._prev_sigterm = None

    def register(self, undo: Callable[[], None]) -> None:
        with self._lock:
            self._undos.append(undo)
        self.arm()

    def arm(self) -> None:
        with self._lock:
            if self._armed:
                return
            self._armed = True
        atexit.register(self.fire)
        try:
            self._prev_sigint = signal.getsignal(signal.SIGINT)
            self._prev_sigterm = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGINT, self._on_signal)
            signal.signal(signal.SIGTERM, self._on_signal)
        except ValueError:
            # signal.signal only works in the main thread; a plugin that registers an
            # undo from a background thread still gets atexit coverage.
            pass

    def disarm(self) -> None:
        """Release the atexit hook and restore prior signal handlers.

        A one-shot CLI run needs this (the process exits), but a library or batch caller
        that runs many attacks in one process must call it after each run; otherwise
        kill-switches accumulate atexit handlers and each one keeps hijacking
        SIGINT/SIGTERM (last-armed wins).

        Call it *after* :meth:`fire` (the batch pattern is fire-then-disarm): it resets the
        switch to a pristine, disarmed state - undos cleared and the fire-once latch
        released - so the same instance can be reused for the next run without replaying a
        previous run's undos or silently dropping new ones.
        """
        with self._lock:
            if not self._armed:
                return
            self._armed = False
        try:
            atexit.unregister(self.fire)
        except Exception:  # best-effort; unregister is a no-op if never registered
            pass
        for sig, prev in ((signal.SIGINT, self._prev_sigint),
                          (signal.SIGTERM, self._prev_sigterm)):
            if prev is not None:
                try:
                    signal.signal(sig, prev)
                except (ValueError, TypeError):
                    pass
        with self._lock:
            self._undos = []
            self._fired = False
            self._prev_sigint = None
            self._prev_sigterm = None

    def _on_signal(self, signum, frame):  # pragma: no cover - interactive
        ptprinthelper.ptprint(
            f"Caught signal {signum} - reverting injected state", "WARNING", newline_above=True
        )
        self.fire()
        sys.exit(130)

    def fire(self) -> None:
        with self._lock:
            if self._fired:
                return
            self._fired = True
            undos = list(reversed(self._undos))
        for undo in undos:
            try:
                undo()
            except Exception as exc:  # best-effort cleanup
                ptprinthelper.ptprint(f"Undo step failed: {exc}", "ERROR")


def lab_banner(plugin: "AttackPlugin", ctx: "AttackContext", *, condition: bool = True) -> None:
    """Print a loud, unmissable banner before a sending run."""
    if not condition:
        return
    targets = ", ".join(ctx.targets) if ctx.targets else "(none)"
    line = "=" * 72
    ptprinthelper.ptprint(line, "WARNING", newline_above=True)
    ptprinthelper.ptprint(
        f"  ACTIVE ATTACK  -  mode={ctx.mode.value}  -  module={plugin.id}", "WARNING"
    )
    ptprinthelper.ptprint(f"  interface : {ctx.interface}", "WARNING")
    ptprinthelper.ptprint(f"  target(s) : {targets}", "WARNING")
    ptprinthelper.ptprint(
        "  This sends real, potentially disruptive traffic. Use only on networks you", "WARNING"
    )
    ptprinthelper.ptprint("  are explicitly authorized to test.", "WARNING")
    ptprinthelper.ptprint(line, "WARNING")
