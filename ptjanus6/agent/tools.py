"""The bridge between an LLM's tool calls and the ptjanus6 service.

:data:`TOOL_SPECS` is the neutral tool catalogue the model sees; :func:`dispatch` routes a
requested call to :mod:`ptjanus6.mcp.service`. The engagement's ``target`` and
``interface`` are deliberately NOT model-settable - the operator fixes them once per
engagement and :func:`dispatch` injects them - so the model cannot wander off the agreed
target. The model may still request a dry-run preview of a specific ``run_module`` /
``run_campaign`` call by passing ``"mode": "dry-run"``.
"""
from __future__ import annotations

from ptjanus6.mcp import service

# Neutral tool specs (JSON-schema ``parameters``). No ``target``/``interface``: those are
# engagement-fixed and injected by :func:`dispatch`.
TOOL_SPECS: list[dict] = [
    {
        "name": "list_capabilities",
        "description": (
            "List every ptjanus6 module available: id, category, shape "
            "(proactive/reactive/active-recon), severity, RFC references and behaviour "
            "flags. Call this first to see what can be run."
        ),
        "parameters": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "describe_module",
        "description": (
            "Describe one module in detail: its options (name/type/default), remediation "
            "advice and metadata. Use before running a module you are unsure about."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "module_id": {
                    "type": "string",
                    "description": "The module id or alias, e.g. 'nd-ra-rogue' or 'ra-rogue'.",
                }
            },
            "required": ["module_id"],
        },
    },
    {
        "name": "run_module",
        "description": (
            "Run one module against the fixed engagement target on the fixed interface. "
            "Returns packets built/sent, findings and notes. Pass 'mode':'dry-run' to "
            "preview (build without sending) a single call; otherwise the engagement mode "
            "is used."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "module_id": {
                    "type": "string",
                    "description": "The module id or alias to run.",
                },
                "options": {
                    "type": "object",
                    "description": (
                        "Module-specific options (see describe_module); unknown keys are "
                        "ignored."
                    ),
                },
                "mode": {
                    "type": "string",
                    "enum": ["attack", "dry-run"],
                    "description": "Override the engagement mode for this one call.",
                },
            },
            "required": ["module_id"],
        },
    },
    {
        "name": "run_campaign",
        "description": (
            "Run a full campaign against the fixed engagement target: recon, detect the "
            "transition mechanisms present, select the relevant modules and run them. "
            "Pass 'mode':'dry-run' to preview without sending."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["attack", "dry-run"],
                    "description": "Override the engagement mode for this campaign.",
                }
            },
            "required": [],
        },
    },
    {
        "name": "detect_mechanisms",
        "description": (
            "Infer the IPv6-transition mechanisms present from a list of recon finding "
            "dicts (e.g. from an earlier run_module recon or run_campaign result)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "findings": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Recon finding dicts to classify.",
                }
            },
            "required": ["findings"],
        },
    },
]


def dispatch(name: str, arguments: dict, *, target, interface, mode) -> dict:
    """Route one tool call to the service, injecting the engagement target/interface/mode.

    Never raises: an unknown tool returns ``{"error": "unknown_tool", ...}`` and any
    unexpected failure returns ``{"error": "dispatch_failed", ...}``. The per-call ``mode``
    argument (if the model supplied one) overrides the engagement ``mode``.
    """
    args = dict(arguments or {})
    try:
        if name == "list_capabilities":
            return {"capabilities": service.list_capabilities()}
        if name == "describe_module":
            return service.describe_module(args.get("module_id"))
        if name == "run_module":
            return service.run_module(
                args.get("module_id"),
                args.get("options"),
                mode=args.get("mode") or mode,
                target=target,
                interface=interface,
            )
        if name == "run_campaign":
            return service.run_campaign(
                target=target,
                mode=args.get("mode") or mode,
                interface=interface,
                recon_findings=args.get("recon_findings"),
                options=args.get("options"),
            )
        if name == "detect_mechanisms":
            return {"detections": service.detect(args.get("findings") or [])}
        return {"error": "unknown_tool", "name": name}
    except Exception as exc:  # the dispatch layer must never crash the agent loop
        return {"error": "dispatch_failed", "name": name, "detail": str(exc)}
