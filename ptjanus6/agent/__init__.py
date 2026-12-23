"""Autonomous-pentester agent: an LLM drives ptjanus6 toward an engagement objective.

The operator plugs in a provider (Claude, Gemini, or any OpenAI-compatible / local
endpoint) and a model; the agent loop enumerates ptjanus6's capabilities, detects the
transition mechanisms present, runs the relevant modules/campaign against the fixed
target, and reports. The LLM SDKs are optional and imported lazily by the providers.
"""
from ptjanus6.agent.providers import make_provider
from ptjanus6.agent.runner import AgentConfig, AgentResult, run_agent

__all__ = ["run_agent", "AgentConfig", "AgentResult", "make_provider"]
