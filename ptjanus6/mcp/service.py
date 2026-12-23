"""Transport-agnostic ptjanus6 service: plain functions returning JSON-able data.

This layer is the single source of truth behind every machine-driven caller - the MCP
server (:mod:`ptjanus6.mcp.server`) and the autonomous LLM agent
(:mod:`ptjanus6.agent`) both call these functions and never reach into the engine
directly. Keeping it transport-agnostic means a function returns ordinary dicts/lists,
raises nothing a caller must handle, and performs no I/O beyond what a module's own
``run`` does.

ptjanus6 has no authorization concept: there is no gate, no scope lock, no
``enforce_authorization``. The guards below are *usability* guards (unknown module,
bad mode, no interface to send on) - never safety gates. ``attack`` is the default mode,
matching the engine; pass ``mode="dry-run"`` to build/preview without sending.
"""
from __future__ import annotations

from typing import Any

# The registry is built once and reused: discovery walks every plugin module and is the
# one expensive step. Caching it here keeps repeated tool calls cheap. (The send
# primitives a plugin uses are imported at call time, so a monkeypatched test send choke
# point is still honoured through the cached plugin classes.)
_REGISTRY = None


def _registry():
    global _REGISTRY
    if _REGISTRY is None:
        from ptjanus6.core.registry import load_registry

        _REGISTRY = load_registry()
    return _REGISTRY


def _shape(cls) -> str:
    """Map a plugin's behaviour flags to a one-word shape for a capability catalogue."""
    if cls.reactive:
        return "reactive"
    if cls.active:
        return "active-recon"
    return "proactive"


def _summary(cls) -> dict:
    """The metadata common to the capability list and a single-module description."""
    return {
        "id": cls.id,
        "name": cls.name,
        "category": cls.category,
        "shape": _shape(cls),
        "aliases": list(cls.aliases),
        "description": cls.description,
        "survey_ref": cls.survey_ref,
        "rfc_refs": list(cls.rfc_refs),
        "severity": cls.severity,
        "efficacy": cls.efficacy,
        "active": bool(cls.active),
        "reactive": bool(cls.reactive),
        "dangerous": bool(cls.dangerous),
        "requires_root": bool(cls.requires_root),
    }


def list_capabilities() -> list[dict]:
    """Every module ptjanus6 can run, as a JSON-able capability catalogue."""
    return [_summary(cls) for cls in _registry().all()]


def _option_dict(opt) -> dict:
    return {
        "name": opt.name,
        "help": opt.help,
        "default": opt.default,
        "type": "flag" if opt.is_flag else getattr(opt.type, "__name__", str(opt.type)),
        "choices": list(opt.choices) if opt.choices else None,
        "is_flag": bool(opt.is_flag),
    }


def describe_module(module_id: str) -> dict:
    """One module in detail: its summary, its options, and any remediation advice."""
    cls = _registry().get(module_id)
    if cls is None:
        return {"error": "unknown_module", "module_id": module_id}
    plugin = cls()
    try:
        remediation = plugin.remediation() or ""
    except Exception:
        remediation = ""
    summary = _summary(cls)
    summary["options"] = [_option_dict(o) for o in plugin.options()]
    summary["remediation"] = remediation
    return summary


def _resolve_identity(ctx) -> None:
    """Resolve source MAC/IP from the interface, falling back to safe placeholders.

    Mirrors the CLI's ``_resolve_identity``: with an interface we read the real MAC and
    link-local; with none (or on any failure) we use the obvious placeholders so a
    dry-run preview still builds complete frames.
    """
    from ptjanus6.core import wire

    if ctx.interface:
        if ctx.src_mac is None:
            try:
                ctx.src_mac = wire.get_src_mac(ctx.interface)
            except Exception:
                ctx.src_mac = None
        if ctx.src_ip is None:
            ctx.src_ip = wire.get_link_local(ctx.interface)
    ctx.src_mac = ctx.src_mac or wire.PLACEHOLDER_MAC
    ctx.src_ip = ctx.src_ip or "fe80::1"


def _coerce_mode(mode: str):
    """Return the :class:`RunMode` for ``mode`` or ``None`` if it is not a valid mode."""
    from ptjanus6.core.plugin import RunMode

    try:
        return RunMode(mode)
    except ValueError:
        return None


def run_module(
    module_id: str,
    options: dict | None = None,
    *,
    mode: str = "attack",
    target: str | None = None,
    interface: str | None = None,
    timeout: float = 0.0,
    count: int = 1,
) -> dict:
    """Build and run one module, returning a JSON-able view of its :class:`AttackResult`.

    ``attack`` (the default) sends; ``dry-run`` builds/previews and sends nothing. The
    guards are usability checks, not safety gates: a bad id, a bad mode, a non-positive
    count, or a sending run with no interface to send on. Agent-supplied ``options`` are
    merged over the module's own option defaults; unknown keys are ignored.
    """
    cls = _registry().get(module_id)
    if cls is None:
        return {"error": "unknown_module", "module_id": module_id}
    run_mode = _coerce_mode(mode)
    if run_mode is None:
        return {"error": "invalid_mode", "mode": mode}
    if count < 1:
        return {"error": "invalid_count", "count": count}
    if run_mode.sends_packets and not interface:
        return {"error": "interface_required"}

    plugin = cls()
    opts = {opt.name: opt.default for opt in plugin.options()}
    for key, value in (options or {}).items():
        if key in opts:                       # ignore unknown keys (usability, not safety)
            opts[key] = value

    from ptjanus6.core.context import AttackContext

    ctx = AttackContext(
        interface=interface or "",
        mode=run_mode,
        targets=[target] if target else [],
        count=count,
        timeout=timeout,
        opts=opts,
    )
    _resolve_identity(ctx)

    try:
        result = plugin.run(ctx)
    except Exception as exc:                  # a module bug must not crash the caller
        return {"error": "run_failed", "detail": str(exc)}
    finally:
        # This service backs a persistent daemon, not a one-shot process, so the
        # kill-switch's atexit/signal hooks will not fire on their own. Revert this
        # run's injected state and release the hooks now; otherwise every undoable
        # run leaks an atexit handler and re-hijacks SIGINT/SIGTERM (see
        # core.safety.KillSwitch.disarm). In dry-run no undo is ever registered, so
        # fire() is a no-op and nothing goes on the wire.
        ctx.killswitch.fire()
        ctx.killswitch.disarm()

    return {
        "module_id": module_id,
        "mode": run_mode.value,
        "packets_built": result.packets_built,
        "packets_sent": result.packets_sent,
        "interrupted": result.interrupted,
        "findings": list(result.findings or []),
        "notes": list(result.notes or []),
        "evidence_count": len(result.evidence or []),
        "pcap_path": result.pcap_path,
    }


def detect(findings: list[dict]) -> list[dict]:
    """Infer the transition mechanisms implied by a set of recon findings."""
    from ptjanus6.campaign.detect import detect_mechanisms

    return [
        {
            "mechanism": d.mechanism,
            "name": d.name,
            "confidence": d.confidence,
            "reasons": list(d.reasons),
        }
        for d in detect_mechanisms(list(findings or []))
    ]


def run_campaign(
    *,
    target: str | None = None,
    mode: str = "attack",
    interface: str | None = None,
    recon_findings: list[dict] | None = None,
    options: dict | None = None,
) -> dict:
    """Run a full campaign (recon -> detect -> select -> run) as a JSON-able dict.

    ``recon_findings`` lets a caller supply findings and skip the live recon phase. The
    result is :meth:`CampaignResult.to_dict` plus a flat ``all_findings`` list.
    """
    run_mode = _coerce_mode(mode)
    if run_mode is None:
        return {"error": "invalid_mode", "mode": mode}
    if run_mode.sends_packets and not interface:
        return {"error": "interface_required"}

    from ptjanus6.campaign.runner import run_campaign as _run_campaign
    from ptjanus6.core.context import AttackContext

    ctx = AttackContext(
        interface=interface or "",
        mode=run_mode,
        targets=[target] if target else [],
        opts=dict(options or {}),
    )
    _resolve_identity(ctx)

    result = _run_campaign(
        ctx, registry=_registry(), recon_findings=recon_findings
    )
    payload: dict[str, Any] = result.to_dict()
    payload["all_findings"] = result.all_findings
    return payload
