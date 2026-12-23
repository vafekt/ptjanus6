"""Safety rails for a tool that sends real, disruptive traffic.

Three mechanisms:

* :class:`KillSwitch` - plugins register undo callables; they run on Ctrl-C / exit so
  injected state (rogue routes, poisoned caches, forwarding changes) is reverted.
* :func:`enforce_authorization` - attack runs refuse to send without an explicit
  ``--i-am-authorized`` flag *and* a target scope. Called from inside
  ``AttackPlugin.run`` so the rule binds every caller, not just the CLI.
* :func:`packet_in_scope` - the target-scope "safety lock": the engine refuses to put a
  frame on the wire when its destination is a specific host *outside* the declared
  ``--target`` scope. Link-scoped traffic (multicast, link-local, unspecified, loopback)
  cannot reach a host off the local segment, so it always passes; so does any frame with
  no IP layer, and any run with no declared scope (there is nothing to enforce against).
* :func:`lab_banner` - a loud, unmissable reminder of what is about to happen.

The default run mode is ``dry-run`` (no packets on the wire), so the dangerous path
is always opt-in, never the accident.
"""
from __future__ import annotations

import atexit
import ipaddress
import signal
import sys
import threading
from typing import TYPE_CHECKING, Callable

from ptlibs import ptprinthelper

if TYPE_CHECKING:  # pragma: no cover
    from ptjanus6.core.context import AttackContext
    from ptjanus6.core.plugin import AttackPlugin


class AuthorizationError(Exception):
    """Raised when a sending run is attempted without proper authorization/scope."""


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


def enforce_authorization(plugin: "AttackPlugin", ctx: "AttackContext") -> None:
    """Gate a sending run. Raises :class:`AuthorizationError` if it must not proceed.

    Dry-run never sends, so it is always allowed. Sending (attack mode) requires the
    explicit authorization flag and a non-empty target scope for dangerous plugins.
    """
    if not ctx.mode.sends_packets:
        return
    if plugin.dangerous and not ctx.authorized:
        raise AuthorizationError(
            f"module '{plugin.id}' sends disruptive traffic in {ctx.mode.value} mode; "
            "re-run with --i-am-authorized (and a --target scope) to confirm you are "
            "authorized, or drop --attack for a safe, no-send dry-run preview."
        )
    if plugin.dangerous and not ctx.targets:
        raise AuthorizationError(
            f"module '{plugin.id}' requires an explicit --target scope before sending."
        )


def _packet_dst(pkt) -> str | None:
    """The outermost IP destination of a built frame, or None if it has no IP layer.

    The outer header is what actually travels the wire, so for a tunnelled/encapsulated
    frame (IPv6-in-IPv6, IPv6-in-IPv4) this is the outer destination - the host the
    packet is really aimed at on this network.
    """
    try:
        from scapy.layers.inet import IP
        from scapy.layers.inet6 import IPv6
    except Exception:  # pragma: no cover - scapy always present at runtime
        return None
    try:
        if pkt.haslayer(IPv6):
            return str(pkt[IPv6].dst)
        if pkt.haslayer(IP):
            return str(pkt[IP].dst)
    except Exception:
        return None
    return None


def _target_networks(targets: "list[str]") -> list:
    """Parse the declared scope into networks; unparseable entries are dropped."""
    nets = []
    for t in targets or []:
        try:
            nets.append(ipaddress.ip_network(str(t).strip(), strict=False))
        except ValueError:
            continue
    return nets


def address_in_scope(ctx: "AttackContext", addr) -> bool:
    """True if a unicast destination ``addr`` may be probed under the ``--target`` scope.

    This is the same rule :func:`packet_in_scope` applies to a frame's outer destination,
    exposed for a module that needs to know *in advance* whether a given target address
    will actually be put on the wire (rather than silently dropped by the send lock) - so
    it can avoid misreading an unsent probe as a result. Returns True when the address is
    link-scoped, unparseable, or when no usable ``--target`` scope was declared.
    """
    nets = _target_networks(getattr(ctx, "targets", []) or [])
    if not nets:
        return True
    try:
        ip = ipaddress.ip_address(str(addr))
    except ValueError:
        return True
    if ip.is_multicast or ip.is_link_local or ip.is_unspecified or ip.is_loopback:
        return True
    return any(ip.version == net.version and ip in net for net in nets)


def packet_in_scope(ctx: "AttackContext", pkt) -> bool:
    """The target-scope safety lock: may this frame be put on the wire?

    Returns True (allowed) when the frame is link-scoped (multicast, link-local,
    unspecified or loopback destination - it cannot reach a specific host off the local
    segment), when it carries no IP layer, or when no usable ``--target`` scope was
    declared (nothing to enforce against). A global/ULA unicast destination is allowed
    only when it falls inside one of the declared targets; otherwise it is blocked, so the
    engine never attacks a specific host the operator did not put in scope.
    """
    dst = _packet_dst(pkt)
    if dst is None:
        return True
    return address_in_scope(ctx, dst)
