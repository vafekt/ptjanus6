"""The autonomous-pentester loop: an LLM drives ptjanus6 toward an objective.

:func:`run_agent` wires a provider (:mod:`ptjanus6.agent.providers`) to the tool bridge
(:mod:`ptjanus6.agent.tools`). The operator fixes the engagement - target, interface and
run mode - and the model is told it cannot change them; it enumerates capabilities,
detects the mechanisms present, runs the relevant modules or a full campaign, reads the
structured findings each tool returns, and finally writes a concise report. The loop is
bounded by ``max_steps`` tool-use rounds and degrades cleanly: a provider failure ends the
run with ``stopped_reason="error"`` rather than a traceback, and the tool bridge never
raises.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from ptjanus6.agent import tools
from ptjanus6.agent.providers import LLMProvider, make_provider

_DEFAULT_OBJECTIVE = (
    "Assess the target for IPv6 and IPv6-transition weaknesses and report findings with "
    "evidence."
)


@dataclass
class AgentConfig:
    """How to build the provider and run the engagement."""

    provider: str
    model: str
    api_key: str | None = None
    base_url: str | None = None
    target: str | None = None
    interface: str | None = None
    mode: str = "attack"
    objective: str = _DEFAULT_OBJECTIVE
    max_steps: int = 12


@dataclass
class AgentResult:
    """The whole run: the tool transcript, aggregated findings, report and why it stopped."""

    steps: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    report: str = ""
    stopped_reason: str = ""   # "completed" | "max_steps" | "error"


def _system_prompt(config: AgentConfig) -> str:
    return (
        "You are an autonomous IPv6 and IPv6-transition penetration tester driving the "
        "ptjanus6 toolkit through the provided tools. The engagement target and interface "
        f"are FIXED by the operator (target={config.target or 'unset'}, "
        f"interface={config.interface or 'unset'}, run mode={config.mode}); you cannot "
        "change them and every tool is already aimed at them. Work the engagement "
        "methodically: enumerate the available modules with list_capabilities, detect the "
        "transition mechanisms present with detect_mechanisms (using recon findings a "
        "module or campaign returned), run the relevant modules or a full campaign, read "
        "the structured findings each tool returns, and follow the evidence. When you are "
        "finished, reply with a concise final report of what you found and sent - and no "
        f"tool call. You have at most {config.max_steps} tool-use rounds."
    )


def _seed_message(config: AgentConfig) -> dict:
    return {
        "role": "user",
        "content": (
            f"Objective: {config.objective}\n"
            f"Target: {config.target or 'unset'}\n"
            f"Interface: {config.interface or 'unset'}\n"
            f"Run mode: {config.mode}\n"
            "Begin by enumerating capabilities, then proceed."
        ),
    }


def _harvest_findings(result) -> list[dict]:
    """Pull finding dicts out of a tool result that carried ``findings``/``all_findings``."""
    found: list[dict] = []
    if isinstance(result, dict):
        for key in ("all_findings", "findings"):
            value = result.get(key)
            if isinstance(value, list):
                found.extend(f for f in value if isinstance(f, dict))
    return found


def run_agent(config: AgentConfig, *, provider: LLMProvider | None = None) -> AgentResult:
    """Run the agent loop and return an :class:`AgentResult`.

    ``provider`` may be injected (a test fake, a pre-built client); otherwise it is built
    from ``config`` via :func:`make_provider`.
    """
    if provider is None:
        provider = make_provider(
            config.provider,
            model=config.model,
            api_key=config.api_key,
            base_url=config.base_url,
        )

    system = _system_prompt(config)
    messages: list[dict] = [_seed_message(config)]
    steps: list[dict] = []
    findings: list[dict] = []

    for _ in range(config.max_steps):
        try:
            resp = provider.complete(system=system, messages=messages, tools=tools.TOOL_SPECS)
        except Exception as exc:  # provider / network failure: stop cleanly
            steps.append({"error": "provider_failed", "detail": str(exc)})
            return AgentResult(
                steps=steps, findings=findings, report="", stopped_reason="error"
            )

        if not resp.tool_calls:   # a final answer: the model is done
            report = resp.text or ""
            messages.append({"role": "assistant", "content": report})
            return AgentResult(
                steps=steps, findings=findings, report=report, stopped_reason="completed"
            )

        messages.append(
            {"role": "assistant", "content": resp.text or "", "tool_calls": resp.tool_calls}
        )
        for tc in resp.tool_calls:
            result = tools.dispatch(
                tc.name,
                tc.arguments,
                target=config.target,
                interface=config.interface,
                mode=config.mode,
            )
            steps.append({"tool": tc.name, "arguments": tc.arguments, "result": result})
            findings.extend(_harvest_findings(result))
            messages.append(
                {
                    "role": "tool",
                    "content": json.dumps(result, default=str),
                    "tool_call_id": tc.id,
                    "name": tc.name,
                }
            )

    return AgentResult(
        steps=steps, findings=findings, report="", stopped_reason="max_steps"
    )
