"""The plugin contract - the single discipline that keeps "broad" from meaning "shallow".

A ptjanus6 attack is one subclass of :class:`AttackPlugin`. There are two shapes, both
served first-class by the engine so authors write intent, not plumbing:

* **Proactive** - override :meth:`build` to return the attack packets (full L2 frames).
  The engine sends them, honouring rate / count / continuous and clean interruption.
* **Reactive** - set ``reactive = True`` and override :meth:`sniff_filter` (a BPF) and
  :meth:`respond` (reply to each captured trigger). The engine owns the receive loop.
  Provide :meth:`synthetic_trigger` so a dry-run can still preview + pcap the replies.

Safety is a property of the contract, not of the CLI: :meth:`run` itself enforces
authorization and arms the kill-switch before anything touches the wire, so any
caller (CLI, library, batch runner, test) is held to the same rule. The default mode
is ``dry-run`` - build/preview packets, send nothing.

``__init__`` and :meth:`options` MUST be pure and cheap (no I/O, no interface access):
the registry instantiates every plugin to build the CLI and coverage matrix.
"""
from __future__ import annotations

import time
from abc import ABC
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ptjanus6.core.context import AttackContext


class RunMode(str, Enum):
    """How a plugin is being run. ``DRYRUN`` is the safe default (no packets sent)."""

    DRYRUN = "dry-run"
    ATTACK = "attack"

    @property
    def sends_packets(self) -> bool:
        return self is RunMode.ATTACK


@dataclass
class PluginOption:
    """A plugin-specific CLI option, surfaced by the registry into argparse."""

    name: str                      # e.g. "prefix"
    help: str
    default: Any = None
    type: Callable[[str], Any] = str
    metavar: str | None = None
    choices: list[str] | None = None
    is_flag: bool = False          # store_true


@dataclass
class AttackResult:
    """What a run produced, for structured (JSON) output and pcap writing."""

    plugin_id: str
    mode: RunMode
    packets: list = field(default_factory=list)   # the ONE authoritative build
    packets_built: int = 0
    packets_sent: int = 0
    packets_blocked: int = 0   # frames the target-scope safety lock refused to send
    pcap_path: str | None = None
    interrupted: bool = False
    notes: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)   # recon/active results to report
    extra: dict[str, Any] = field(default_factory=dict)
    evidence: list = field(default_factory=list)         # packets observed in the verify phase
    evidence_pcap_path: str | None = None                # pcap of the observed effect (not sent)


class AttackPlugin(ABC):
    """Base class for every ptjanus6 attack module."""

    # --- identity / metadata (every row of the survey maps to one of these) ---
    id: str = ""                     # stable id, e.g. "nd-ra-rogue"
    name: str = ""                   # human title
    category: str = ""               # folder/group, e.g. "nd"
    aliases: tuple[str, ...] = ()    # alternate CLI names
    description: str = ""
    survey_ref: str = ""             # e.g. "2.2.1"
    rfc_refs: tuple[str, ...] = ()   # e.g. ("RFC 4861 Sec 11.1", "RFC 6105")
    severity: str = "medium"         # info | low | medium | high | critical
    efficacy: str = ""               # honest note on when this module actually bites (preconditions)

    # --- behaviour flags ---
    reactive: bool = False           # sniff-and-respond instead of build-and-send
    active: bool = False             # send probes AND collect/analyse replies (recon/scan)
    dangerous: bool = True           # sending requires --i-am-authorized
    requires_root: bool = True       # needs raw/L2 socket to send
    undoable: bool = False           # registers an undo with the kill-switch

    # ------------------------------------------------------------------ proactive
    def build(self, ctx: "AttackContext") -> list:
        """Return the attack as a list of scapy packets (full L2 frames). Never sends.

        Required for proactive plugins. Reactive plugins may leave this as-is (the
        engine previews via :meth:`respond` + :meth:`synthetic_trigger` instead).
        """
        return []

    # ------------------------------------------------------------------ reactive
    def sniff_filter(self, ctx: "AttackContext") -> str | None:
        """BPF filter selecting the trigger packets (reactive plugins override)."""
        return None

    def respond(self, ctx: "AttackContext", trigger) -> list:
        """Return the reply packet(s) for one captured trigger (reactive plugins)."""
        return []

    def synthetic_trigger(self, ctx: "AttackContext"):
        """A representative trigger so a reactive attack can be previewed in dry-run."""
        return None

    # ------------------------------------------------------------------ active (recon)
    def analyze(self, ctx: "AttackContext", packets: list) -> list[dict]:
        """Turn the packets captured during an active run into structured findings.

        Active plugins (``active = True``) send the probes returned by :meth:`build`,
        sniff the wire (BPF from :meth:`sniff_filter`) while doing so, and get the captured
        replies here to report as a list of ``{"type": ..., ...}`` dicts. A purely passive
        recon module can return ``build() == []`` and just listen.
        """
        return []

    def cleanup(self, ctx: "AttackContext", result: "AttackResult") -> list:
        """Frames to send AFTER an active run to revert state the probe created (opt-in).

        Base: nothing. An active module may override this to undo a side effect its probe
        left behind - e.g. delete a mapping it opened - so an authorized probe leaves no
        state on the target. Returned frames go through the same scope-locked send choke
        point and are written to the pcap. Only invoked in a sending run.
        """
        return []

    # ------------------------------------------------------------------ verify (attacker-observable effect)
    def verify_filter(self, ctx: "AttackContext") -> str | None:
        """BPF selecting this module's *success signal* - the effect an attacker can see
        from its own vantage (traffic the victim now sends to us, a reply that comes back).

        Return ``None`` (default) to opt out: the engine's verify phase is then skipped
        entirely and the module behaves exactly as before. Only consulted in attack mode.
        """
        return None

    def verify(self, ctx: "AttackContext", observed: list) -> list[dict]:
        """Interpret the packets captured during the verify phase into attacker-observable
        findings. ``observed`` holds whatever matched :meth:`verify_filter` while/after the
        attack ran. Return a list of finding dicts (see output/json schema); empty = no
        observable effect. Default: no-op.
        """
        return []

    # ------------------------------------------------------------------ optional extras
    def options(self) -> list[PluginOption]:
        """Plugin-specific CLI options. Override to add knobs (prefix, dns, ...)."""
        return []

    def remediation(self) -> str:
        """Optional remediation advice for a pentest report. Empty = none."""
        return ""

    def undo(self, ctx: "AttackContext") -> Callable[[], None] | None:
        """Return a callable that reverts injected state, or None. Used when undoable."""
        return None

    # Option names a plugin must not reuse: they collide with the common CLI flags.
    RESERVED_OPTION_NAMES = frozenset({
        "interface", "target", "attack", "i-am-authorized", "authorized", "count",
        "rate", "period", "timeout", "d", "duration", "no-undo", "output", "pcap",
        "j", "json", "v", "vv", "vvv", "verbose", "less", "4", "6", "t", "ts",
        "smac", "sip", "chl",
    })

    # ------------------------------------------------------------------ validation
    @classmethod
    def validate(cls) -> None:
        """Fail fast if the subclass does not satisfy its declared shape."""
        if cls.reactive:
            if cls.respond is AttackPlugin.respond or cls.sniff_filter is AttackPlugin.sniff_filter:
                raise TypeError(
                    f"reactive plugin '{cls.id}' must override sniff_filter() and respond()"
                )
        elif cls.active:
            if cls.analyze is AttackPlugin.analyze or cls.sniff_filter is AttackPlugin.sniff_filter:
                raise TypeError(
                    f"active plugin '{cls.id}' must override sniff_filter() and analyze()"
                )
        elif cls.build is AttackPlugin.build:
            raise TypeError(f"proactive plugin '{cls.id}' must override build()")

        seen: set[str] = set()
        for opt in cls().options():   # __init__/options() must be cheap and pure
            if opt.name in cls.RESERVED_OPTION_NAMES:
                raise TypeError(
                    f"plugin '{cls.id}' option '{opt.name}' collides with a common CLI flag"
                )
            if opt.name in seen:
                raise TypeError(f"plugin '{cls.id}' declares option '{opt.name}' twice")
            seen.add(opt.name)

    # ------------------------------------------------------------------ execution
    def run(self, ctx: "AttackContext") -> AttackResult:
        """Mode-aware orchestration shared by every plugin and every caller.

        Enforces authorization and arms the kill-switch *before* anything is sent, so
        "safe by default" is a property of the engine, not of one CLI handler.
        """
        from ptjanus6.core.safety import enforce_authorization

        enforce_authorization(self, ctx)  # defense in depth: holds non-CLI callers too
        result = AttackResult(plugin_id=self.id, mode=ctx.mode)

        if ctx.mode.sends_packets and ctx.enable_undo and self.undoable:
            undo = self.undo(ctx)
            if undo is not None:
                ctx.killswitch.register(undo)

        # Opt-in, attacker-observable verification: a module that defines verify_filter()
        # gets a concurrent observer started here and interpreted after the attack, so the
        # run can report the effect it could actually SEE (traffic the victim now sends us)
        # - not merely that packets went out. A module that does not define verify_filter()
        # is wholly unaffected; active recon modules sniff+analyse themselves and are skipped.
        observer = self._start_observer(ctx, result)
        try:
            if self.reactive:
                self._run_reactive(ctx, result)
            elif self.active:
                self._run_active(ctx, result)
            else:
                result.packets = self.build(ctx)
                result.packets_built = len(result.packets)
                if ctx.mode.sends_packets:
                    self._execute(ctx, result.packets, result)
        finally:
            self._finish_observer(ctx, result, observer)
        if result.packets_blocked:
            result.notes.append(
                f"safety lock: blocked {result.packets_blocked} packet(s) aimed outside the "
                "--target scope (not sent); widen --target or check the module's options"
            )
        return result

    # --- active recon: send probes while sniffing, then analyse the replies
    def _run_active(self, ctx: "AttackContext", result: AttackResult) -> AttackResult:
        probes = self.build(ctx)
        result.packets = probes
        result.packets_built = len(probes)

        if not ctx.mode.sends_packets:
            read_pcap = ctx.opt("read-pcap")
            if read_pcap:
                from scapy.utils import rdpcap

                captured = list(rdpcap(str(read_pcap)))
                result.findings = self.analyze(ctx, captured)
                result.notes.append(
                    f"offline pcap analysis ({read_pcap}): read {len(captured)} packet(s), "
                    f"{len(result.findings)} finding(s) (0 sent)"
                )
                return result
            if ctx.opt("yang-config") or ctx.opt("blocked-icmp6"):
                result.findings = self.analyze(ctx, [])
                result.notes.append(
                    f"offline policy/config audit: {len(result.findings)} finding(s) (0 sent)"
                )
                return result
            result.notes.append(
                "active recon module: run with --attack to send probes and collect live "
                f"replies ({len(probes)} probe(s) previewed; nothing sent)"
            )
            return result

        from scapy.sendrecv import AsyncSniffer

        listen = ctx.timeout if ctx.timeout and ctx.timeout > 0 else 3.0
        sniffer = AsyncSniffer(iface=ctx.interface, filter=self.sniff_filter(ctx), store=True)
        sniffer.start()
        time.sleep(0.3)   # give the sniffer time to attach before we probe

        sent = 0
        try:
            for pkt in probes:               # probes may be empty (purely passive recon)
                if self._emit(ctx, pkt, result):
                    sent += 1
                    result.packets_sent = sent
            time.sleep(listen)
        except KeyboardInterrupt:
            result.interrupted = True
            result.notes.append(f"interrupted after {sent} probe(s)")

        captured = sniffer.stop() or []
        result.findings = self.analyze(ctx, list(captured))
        result.notes.append(
            f"listened {listen:g}s, captured {len(captured)} packet(s), "
            f"{len(result.findings)} finding(s)"
        )
        self._run_cleanup(ctx, result)
        return result

    # --- attacker-observable verify phase (opt-in; see verify_filter/verify)
    def _start_observer(self, ctx: "AttackContext", result: AttackResult):
        """Start a concurrent sniffer for the module's success signal, or return None."""
        if self.active or not ctx.mode.sends_packets:
            return None
        window = getattr(ctx, "verify_window", 0.0) or 0.0
        if window <= 0:
            return None
        try:
            bpf = self.verify_filter(ctx)
        except Exception:
            bpf = None
        if not bpf:
            return None
        try:
            from scapy.sendrecv import AsyncSniffer

            sniffer = AsyncSniffer(iface=ctx.interface, filter=bpf, store=True)
            sniffer.start()
            time.sleep(0.3)   # let the observer attach before the attack begins
            return sniffer
        except Exception as exc:
            result.notes.append(f"verify: could not start observer ({exc})")
            return None

    def _finish_observer(self, ctx: "AttackContext", result: AttackResult, sniffer) -> None:
        """Stop the observer, capture evidence, and turn it into findings."""
        if sniffer is None:
            return
        window = getattr(ctx, "verify_window", 0.0) or 0.0
        if window > 0 and not result.interrupted:
            time.sleep(window)   # give a late effect (victim re-homing) time to show up
        try:
            observed = list(sniffer.stop() or [])
        except Exception:
            observed = []
        result.evidence = observed
        try:
            found = self.verify(ctx, observed)
        except Exception as exc:
            found = []
            result.notes.append(f"verify: analysis error ({exc})")
        if found:
            result.findings.extend(found)
        result.notes.append(
            f"verify: observed {len(observed)} packet(s), {len(found)} finding(s) "
            f"over ~{window:g}s"
        )

    # --- single wire choke point with the target-scope safety lock
    def _emit(self, ctx: "AttackContext", pkt, result: AttackResult) -> bool:
        """Put one frame on the wire through the single send primitive, after the
        target-scope safety lock. A frame aimed at a specific host outside the declared
        --target scope is blocked (never sent) and counted, so the engine cannot reach a
        host the operator did not authorize. Returns True iff the frame was actually sent.
        """
        from ptjanus6.core.safety import packet_in_scope
        from ptjanus6.core.wire import sendp_l2

        if not packet_in_scope(ctx, pkt):
            result.packets_blocked += 1
            return False
        sendp_l2(pkt, ctx.interface, verbose=ctx.verbose)
        return True

    def _run_cleanup(self, ctx: "AttackContext", result: AttackResult) -> None:
        """Send any post-run cleanup frames the module provides (opt-in; active recon).

        Cleanup frames revert state the probe created; they go through the scope-locked
        choke point, are counted in packets_sent, and are appended to result.packets so
        they appear in the pcap. Never sends in a non-sending mode.
        """
        if not ctx.mode.sends_packets:
            return
        try:
            pkts = self.cleanup(ctx, result)
        except Exception as exc:
            result.notes.append(f"cleanup: skipped ({exc})")
            return
        if not pkts:
            return
        done = 0
        for pkt in pkts:
            result.packets.append(pkt)       # so cleanup frames land in the pcap too
            if self._emit(ctx, pkt, result):
                result.packets_sent += 1
                done += 1
        result.notes.append(f"cleanup: sent {done} packet(s) to revert the probe's state")

    # --- proactive send loop: rate-limited, continuous-capable, cleanly interruptible
    def _execute(self, ctx: "AttackContext", packets: list, result: AttackResult) -> int:
        if ctx.rate and ctx.rate > 0:
            delay = 1.0 / ctx.rate
        elif ctx.period and ctx.period > 0:
            delay = float(ctx.period)
        else:
            delay = 0.0
        sent = 0
        try:
            iteration = 0
            while ctx.count == 0 or iteration < ctx.count:   # count == 0 => continuous
                for pkt in packets:
                    if self._emit(ctx, pkt, result):
                        sent += 1
                        result.packets_sent = sent
                    if delay:
                        time.sleep(delay)
                iteration += 1
        except KeyboardInterrupt:
            result.interrupted = True
            result.notes.append(f"interrupted after {sent} packet(s)")
        return sent

    # --- reactive sniff/respond loop (engine-owned)
    def _run_reactive(self, ctx: "AttackContext", result: AttackResult) -> AttackResult:
        if not ctx.mode.sends_packets:
            trigger = self.synthetic_trigger(ctx)
            preview = self.respond(ctx, trigger) if trigger is not None else []
            result.packets = preview
            result.packets_built = len(preview)
            if trigger is None:
                result.notes.append(
                    "reactive module: provide synthetic_trigger() for a richer dry-run preview"
                )
            return result

        from scapy.sendrecv import sniff

        bpf = self.sniff_filter(ctx)
        sent = 0

        def _handle(pkt):
            nonlocal sent
            for reply in self.respond(ctx, pkt):
                if self._emit(ctx, reply, result):
                    sent += 1
                    result.packets_sent = sent

        try:
            sniff(
                iface=ctx.interface,
                filter=bpf,
                prn=_handle,
                store=False,
                timeout=ctx.timeout if ctx.timeout and ctx.timeout > 0 else None,
                count=ctx.count if ctx.count and ctx.count > 0 else 0,
            )
        except KeyboardInterrupt:
            result.interrupted = True
            result.notes.append(f"interrupted after {sent} repl(y/ies)")
        return result
