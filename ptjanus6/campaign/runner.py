"""Drive one campaign end to end by reusing the engine, never bypassing it.

``run_campaign`` runs the recon phase, detects the mechanisms present, selects the
modules those mechanisms unlock, and runs each selected module through the ordinary
:meth:`AttackPlugin.run` - so every property already proven for a single module
(the kill-switch undo, the verify phase) holds for a campaign unchanged. The runner adds
orchestration, not a second wire path.

An attack-mode campaign runs the selected modules for real; a dry-run campaign previews
every selected module and sends nothing. Recon that finds nothing (a dry-run with no
capture to analyse) simply yields no detections and says so - the campaign degrades
honestly rather than inventing targets.
"""
from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Callable

from ptjanus6.campaign.detect import detect_mechanisms
from ptjanus6.campaign.model import CampaignResult, ModuleOutcome
from ptjanus6.campaign.select import MECHANISM_MODULES, select_modules
from ptjanus6.core.safety import KillSwitch

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ptjanus6.core.context import AttackContext
    from ptjanus6.core.plugin import AttackPlugin, AttackResult
    from ptjanus6.core.registry import Registry

# The recon the campaign runs by default: active discovery (routers / prefixes / PREF64
# / hosts) plus the passive monitor (DHCPv6 transition options, tunnels, DNS64). Together
# they feed detection the full evidence set.
DEFAULT_RECON_IDS: tuple[str, ...] = ("recon-discover", "recon-monitor")

# module id -> the mechanism that selected it (reverse of the selection table).
_MODULE_MECHANISM: dict[str, str] = {
    module_id: mechanism
    for mechanism, ids in MECHANISM_MODULES.items()
    for module_id in ids
}

ModuleRunner = Callable[["AttackPlugin", "AttackContext"], "AttackResult"]


def _default_runner(plugin: "AttackPlugin", ctx: "AttackContext") -> "AttackResult":
    return plugin.run(ctx)


def _release_killswitch(ctx: "AttackContext") -> None:
    """Revert a module's injected state and release its kill-switch, now.

    A campaign runs many modules in one process, so it cannot lean on the per-process
    atexit/signal hooks a one-shot CLI relies on: that would defer every module's undo to
    the end and leak one hijacked-signal handler per undoable module (last-armed wins).
    Firing then disarming here reverts each module right after it runs - the same net
    effect as a single-module CLI run, which also undoes when its process exits - and
    keeps one module's undo state out of the next. In dry-run no undo is registered, so
    fire() sends nothing.
    """
    ctx.killswitch.fire()
    ctx.killswitch.disarm()


def _module_context(base_ctx: "AttackContext", plugin: "AttackPlugin") -> "AttackContext":
    """A per-module context: the campaign's run shape, the module's own options.

    Each module gets the base context (interface / mode / targets / identity / run shape)
    with its ``opts`` set to its declared defaults, overlaid with any matching value the
    caller put in the shared campaign ``opts`` pool. A fresh :class:`KillSwitch` per module
    keeps one module's undo state out of the next.
    """
    shared = base_ctx.opts or {}
    opts = {opt.name: shared.get(opt.name, opt.default) for opt in plugin.options()}
    return dataclasses.replace(base_ctx, opts=opts, killswitch=KillSwitch())


def gather_recon(
    base_ctx: "AttackContext",
    registry: "Registry",
    recon_ids: tuple[str, ...],
    runner: ModuleRunner,
) -> tuple[list[dict], list[str]]:
    """Run the recon modules and return ``(findings, notes)``.

    A missing or failing recon module is recorded as a note and skipped - recon must
    never abort the campaign.
    """
    findings: list[dict] = []
    notes: list[str] = []
    for recon_id in recon_ids:
        cls = registry.get(recon_id)
        if cls is None:
            notes.append(f"recon module '{recon_id}' not found; skipped")
            continue
        plugin = cls()
        ctx = _module_context(base_ctx, plugin)
        try:
            result = runner(plugin, ctx)
        except Exception as exc:
            notes.append(f"recon '{recon_id}' failed: {exc}")
            continue
        finally:
            _release_killswitch(ctx)
        findings.extend(result.findings or [])
        notes.extend(f"[{recon_id}] {note}" for note in (result.notes or []))
    return findings, notes


def run_campaign(
    base_ctx: "AttackContext",
    *,
    registry: "Registry | None" = None,
    recon_ids: tuple[str, ...] = DEFAULT_RECON_IDS,
    recon_findings: list[dict] | None = None,
    runner: ModuleRunner | None = None,
) -> CampaignResult:
    """Recon -> detect -> select -> run, as one :class:`CampaignResult`.

    ``recon_findings`` lets a caller supply findings (e.g. from an earlier recon run or a
    capture) and skip the recon phase. ``runner`` is the per-module executor and defaults
    to :meth:`AttackPlugin.run`; a test can inject one to exercise orchestration without
    touching the wire. Selection is filtered to the ids the registry actually holds.
    """
    if registry is None:
        from ptjanus6.core.registry import load_registry

        registry = load_registry()
    runner = runner or _default_runner

    notes: list[str] = []
    if recon_findings is None:
        recon_findings, recon_notes = gather_recon(base_ctx, registry, recon_ids, runner)
        notes.extend(recon_notes)
    else:
        recon_findings = list(recon_findings)
        notes.append(
            f"recon findings supplied ({len(recon_findings)}); recon phase skipped"
        )

    detections = detect_mechanisms(recon_findings)
    available = {plugin.id for plugin in registry.all()}
    selected = select_modules(detections, available=available)

    outcomes: list[ModuleOutcome] = []
    for module_id in selected:
        cls = registry.get(module_id)
        if cls is None:  # pragma: no cover - select already filtered to available
            continue
        mechanism = _MODULE_MECHANISM.get(module_id, "")
        plugin = cls()
        ctx = _module_context(base_ctx, plugin)
        try:
            result = runner(plugin, ctx)
            outcomes.append(
                ModuleOutcome(module_id, mechanism, ran=True, result=result)
            )
        except Exception as exc:  # one module's failure must not sink the campaign
            outcomes.append(
                ModuleOutcome(module_id, mechanism, ran=False, error=str(exc))
            )
        finally:
            _release_killswitch(ctx)

    if not recon_findings:
        notes.append(
            "no recon findings: run live (omit --dry-run) to probe, or supply a capture, so "
            "the campaign can detect mechanisms rather than assume them"
        )

    return CampaignResult(
        interface=base_ctx.interface,
        mode=base_ctx.mode,
        targets=list(base_ctx.targets or []),
        recon_findings=recon_findings,
        detections=detections,
        selected_modules=selected,
        outcomes=outcomes,
        notes=notes,
    )
