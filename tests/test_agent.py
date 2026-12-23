"""The autonomous agent: loop, providers, and the tool bridge.

All tests run with NO LLM SDK installed. The provider is a scripted :class:`FakeProvider`
so the loop is exercised against the REAL service (through ``tools.dispatch``) without any
network call; ``spy_send`` proves no frame left the (monkeypatched) wire when every call
is a dry-run. The real providers are only tested for their lazy-import behaviour.
"""
from __future__ import annotations

import importlib.util

import pytest

from ptjanus6.agent import tools
from ptjanus6.agent.providers import (
    LLMProvider,
    ProviderResponse,
    ToolCall,
    make_provider,
)
from ptjanus6.agent.runner import AgentConfig, run_agent

AFTR_FINDING = {
    "type": "dhcp6-server",
    "address": "fe80::dead",
    "transition": ["aftr-name"],
    "severity": "high",
}


class FakeProvider(LLMProvider):
    """Replays a scripted queue of :class:`ProviderResponse` objects, one per round."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.seen = []

    def complete(self, *, system, messages, tools):
        self.seen.append({"system": system, "messages": list(messages), "tools": tools})
        if self._responses:
            return self._responses.pop(0)
        return ProviderResponse(text="(exhausted)", tool_calls=[])


class AlwaysToolProvider(LLMProvider):
    """Always asks for one tool call, so the loop can only end at max_steps."""

    def __init__(self):
        self.n = 0

    def complete(self, *, system, messages, tools):
        self.n += 1
        return ProviderResponse(
            text=None,
            tool_calls=[ToolCall(id=f"c{self.n}", name="list_capabilities", arguments={})],
        )


def _cfg(**over):
    base = dict(
        provider="fake", model="x", target="2001:db8::1", interface=None, mode="attack"
    )
    base.update(over)
    return AgentConfig(**base)


# ------------------------------------------------------------------------- the loop


def test_run_agent_completes_and_sends_nothing(spy_send):
    provider = FakeProvider(
        [
            ProviderResponse(
                tool_calls=[ToolCall(id="c1", name="list_capabilities", arguments={})]
            ),
            ProviderResponse(
                tool_calls=[
                    ToolCall(
                        id="c2",
                        name="run_module",
                        arguments={"module_id": "exthdr-srh-inject", "mode": "dry-run"},
                    )
                ]
            ),
            ProviderResponse(text="<final report>", tool_calls=[]),
        ]
    )
    result = run_agent(_cfg(), provider=provider)

    assert result.stopped_reason == "completed"
    assert result.report == "<final report>"
    assert spy_send.total == 0                      # every call was list / dry-run
    assert [s["tool"] for s in result.steps] == ["list_capabilities", "run_module"]
    # the dry-run run_module actually reached the real service and built a packet
    assert result.steps[1]["result"]["packets_built"] >= 1
    assert isinstance(result.findings, list)


def test_run_agent_aggregates_findings(spy_send):
    provider = FakeProvider(
        [
            ProviderResponse(
                tool_calls=[
                    ToolCall(
                        id="c1",
                        name="run_campaign",
                        arguments={"mode": "dry-run", "recon_findings": [AFTR_FINDING]},
                    )
                ]
            ),
            ProviderResponse(text="done", tool_calls=[]),
        ]
    )
    result = run_agent(_cfg(), provider=provider)

    assert result.stopped_reason == "completed"
    assert spy_send.total == 0
    assert any(f.get("type") == "dhcp6-server" for f in result.findings)


def test_run_agent_hits_max_steps():
    result = run_agent(_cfg(max_steps=3), provider=AlwaysToolProvider())
    assert result.stopped_reason == "max_steps"
    assert len(result.steps) == 3


def test_run_agent_provider_error_is_caught():
    class Boom(LLMProvider):
        def complete(self, *, system, messages, tools):
            raise RuntimeError("no network")

    result = run_agent(_cfg(), provider=Boom())
    assert result.stopped_reason == "error"
    assert result.steps and "no network" in result.steps[-1]["detail"]


# ------------------------------------------------------------------------- dispatch


def test_dispatch_routes_and_injects_target(spy_send):
    # No interface + dry-run: routes to run_module, injects the engagement target, and the
    # per-call mode override wins over the engagement's "attack".
    out = tools.dispatch(
        "run_module",
        {"module_id": "exthdr-srh-inject", "mode": "dry-run"},
        target="2001:db8:aa::1",
        interface=None,
        mode="attack",
    )
    assert out["module_id"] == "exthdr-srh-inject"
    assert out["mode"] == "dry-run"
    assert out["packets_built"] >= 1
    assert spy_send.total == 0


def test_dispatch_injects_interface_so_attack_sends(spy_send):
    out = tools.dispatch(
        "run_module",
        {"module_id": "nd-ra-rogue"},
        target="2001:db8::/64",
        interface="lo",
        mode="attack",
    )
    assert out["packets_sent"] >= 1
    assert spy_send.total > 0


def test_dispatch_unknown_tool():
    out = tools.dispatch("no-such-tool", {}, target=None, interface=None, mode="attack")
    assert out == {"error": "unknown_tool", "name": "no-such-tool"}


# ------------------------------------------------------------------------- providers


def test_make_provider_unknown_raises():
    with pytest.raises(ValueError) as exc:
        make_provider("nope", model="x")
    msg = str(exc.value)
    for name in ("anthropic", "gemini", "openai"):
        assert name in msg


@pytest.mark.skipif(
    importlib.util.find_spec("anthropic") is not None,
    reason="anthropic SDK is installed; the lazy-import error path is only reachable when absent",
)
def test_make_provider_anthropic_lazy_import_error():
    with pytest.raises(RuntimeError) as exc:
        make_provider("anthropic", model="claude-x")
    assert "ptjanus6[anthropic]" in str(exc.value)


# ----------------------------------------------------------------------- tool specs


def test_tool_specs_are_well_formed():
    names = {t["name"] for t in tools.TOOL_SPECS}
    assert names == {
        "list_capabilities",
        "describe_module",
        "run_module",
        "run_campaign",
        "detect_mechanisms",
    }
    for spec in tools.TOOL_SPECS:
        assert spec["name"] and isinstance(spec["description"], str) and spec["description"]
        params = spec["parameters"]
        assert isinstance(params, dict)
        assert params["type"] == "object"
        assert "properties" in params
        # target/interface are engagement-fixed and must never be model-settable
        assert "target" not in params["properties"]
        assert "interface" not in params["properties"]
