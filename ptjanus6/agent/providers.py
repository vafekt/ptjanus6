"""Pluggable LLM backends behind one neutral interface.

The agent (:mod:`ptjanus6.agent.runner`) speaks one neutral vocabulary - a
:class:`ProviderResponse` with optional text and a list of :class:`ToolCall` - and never
touches a vendor SDK directly. Each :class:`LLMProvider` subclass converts that neutral
form to and from its own API's tool-use / function-calling shape. Every SDK is an
optional dependency imported lazily inside the provider's ``__init__``; a provider for a
missing SDK raises a clear ``RuntimeError`` naming the pip extra to install.

``base_url`` lets a provider target a self-hosted or compatible endpoint - most usefully
an OpenAI-compatible LOCAL server (Ollama / LM Studio / vLLM at e.g.
``http://localhost:11434/v1``) through :class:`OpenAICompatibleProvider`.
"""
from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class ToolCall:
    """One tool invocation the model asked for, normalized across providers."""

    id: str
    name: str
    arguments: dict


@dataclass
class ProviderResponse:
    """One model turn: free text and/or a list of tool calls to run."""

    text: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)


class LLMProvider(ABC):
    """The one interface the agent loop uses.

    ``messages`` is a neutral history; each entry is a dict with ``role`` in
    ``{"user", "assistant", "tool"}`` and a string ``content``. An assistant entry that
    requested tools also carries ``tool_calls`` (a list of :class:`ToolCall`); a tool
    entry carries ``tool_call_id`` and ``name`` identifying the call it answers.
    ``tools`` is the neutral spec list from :data:`ptjanus6.agent.tools.TOOL_SPECS`.
    """

    @abstractmethod
    def complete(
        self, *, system: str, messages: list[dict], tools: list[dict]
    ) -> ProviderResponse:
        ...


# --------------------------------------------------------------------------- Anthropic


class AnthropicProvider(LLMProvider):
    """Claude via the Anthropic Messages API (tool use)."""

    def __init__(self, model: str, api_key: str | None = None, base_url: str | None = None):
        try:
            import anthropic
        except ImportError as exc:
            raise RuntimeError(
                "the Anthropic provider needs the 'anthropic' SDK: "
                "pip install ptjanus6[anthropic]"
            ) from exc
        self.model = model
        kwargs: dict = {}
        if api_key is not None:
            kwargs["api_key"] = api_key
        if base_url is not None:
            kwargs["base_url"] = base_url
        self._client = anthropic.Anthropic(**kwargs)

    @staticmethod
    def _to_messages(messages: list[dict]) -> list[dict]:
        """Neutral history -> Anthropic messages, merging consecutive tool results.

        A tool result is a ``user`` message carrying a ``tool_result`` block; several in a
        row (one assistant turn that called several tools) must share a single user
        message, so they are accumulated and flushed together.
        """
        out: list[dict] = []
        pending: list[dict] = []

        def flush() -> None:
            if pending:
                out.append({"role": "user", "content": list(pending)})
                pending.clear()

        for m in messages:
            role = m["role"]
            if role == "tool":
                pending.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": m.get("tool_call_id"),
                        "content": m.get("content", ""),
                    }
                )
                continue
            flush()
            if role == "user":
                out.append({"role": "user", "content": m.get("content", "")})
            elif role == "assistant":
                blocks: list[dict] = []
                if m.get("content"):
                    blocks.append({"type": "text", "text": m["content"]})
                for tc in m.get("tool_calls") or []:
                    blocks.append(
                        {"type": "tool_use", "id": tc.id, "name": tc.name, "input": tc.arguments}
                    )
                out.append({"role": "assistant", "content": blocks or (m.get("content") or "")})
        flush()
        return out

    def complete(self, *, system, messages, tools) -> ProviderResponse:
        anth_tools = [
            {"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
            for t in tools
        ]
        resp = self._client.messages.create(
            model=self.model,
            max_tokens=4096,
            system=system,
            tools=anth_tools,
            messages=self._to_messages(messages),
        )
        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for block in resp.content:
            btype = getattr(block, "type", None)
            if btype == "text":
                text_parts.append(block.text)
            elif btype == "tool_use":
                tool_calls.append(
                    ToolCall(id=block.id, name=block.name, arguments=dict(block.input or {}))
                )
        return ProviderResponse(text="".join(text_parts) or None, tool_calls=tool_calls)


# ---------------------------------------------------------------------------- Gemini


class GeminiProvider(LLMProvider):
    """Gemini via the google-genai SDK (function calling)."""

    def __init__(self, model: str, api_key: str | None = None, base_url: str | None = None):
        try:
            from google import genai
        except ImportError as exc:
            raise RuntimeError(
                "the Gemini provider needs the 'google-genai' SDK: "
                "pip install ptjanus6[gemini]"
            ) from exc
        self.model = model
        kwargs: dict = {}
        if api_key is not None:
            kwargs["api_key"] = api_key
        if base_url is not None:
            from google.genai import types

            kwargs["http_options"] = types.HttpOptions(base_url=base_url)
        self._client = genai.Client(**kwargs)

    @staticmethod
    def _to_contents(messages: list[dict], types):
        import json

        contents = []
        for m in messages:
            role = m["role"]
            if role == "user":
                contents.append(
                    types.Content(role="user", parts=[types.Part(text=m.get("content", ""))])
                )
            elif role == "assistant":
                parts = []
                if m.get("content"):
                    parts.append(types.Part(text=m["content"]))
                for tc in m.get("tool_calls") or []:
                    parts.append(
                        types.Part(
                            function_call=types.FunctionCall(name=tc.name, args=tc.arguments)
                        )
                    )
                contents.append(types.Content(role="model", parts=parts))
            elif role == "tool":
                raw = m.get("content", "")
                try:
                    data = json.loads(raw)
                except (ValueError, TypeError):
                    data = {"result": raw}
                if not isinstance(data, dict):
                    data = {"result": data}
                contents.append(
                    types.Content(
                        role="user",
                        parts=[
                            types.Part(
                                function_response=types.FunctionResponse(
                                    name=m.get("name", ""), response=data
                                )
                            )
                        ],
                    )
                )
        return contents

    def complete(self, *, system, messages, tools) -> ProviderResponse:
        from google.genai import types

        fdecls = [
            types.FunctionDeclaration(
                name=t["name"], description=t["description"], parameters=t["parameters"]
            )
            for t in tools
        ]
        config = types.GenerateContentConfig(
            system_instruction=system or None,
            tools=[types.Tool(function_declarations=fdecls)] if fdecls else None,
        )
        resp = self._client.models.generate_content(
            model=self.model,
            contents=self._to_contents(messages, types),
            config=config,
        )
        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        candidates = getattr(resp, "candidates", None) or []
        cand = candidates[0] if candidates else None
        content = getattr(cand, "content", None) if cand is not None else None
        parts = getattr(content, "parts", None) or []
        for idx, part in enumerate(parts):
            fc = getattr(part, "function_call", None)
            if fc is not None:
                cid = getattr(fc, "id", None) or f"gemini-call-{idx}"
                tool_calls.append(
                    ToolCall(id=cid, name=fc.name, arguments=dict(fc.args or {}))
                )
            else:
                txt = getattr(part, "text", None)
                if txt:
                    text_parts.append(txt)
        return ProviderResponse(text="".join(text_parts) or None, tool_calls=tool_calls)


# -------------------------------------------------------------------- OpenAI-compatible


class OpenAICompatibleProvider(LLMProvider):
    """OpenAI (or any OpenAI-compatible endpoint) via the openai SDK (function calling).

    ``base_url`` targets a non-OpenAI endpoint, including a LOCAL server such as Ollama
    (``http://localhost:11434/v1``), LM Studio, or vLLM.
    """

    def __init__(self, model: str, api_key: str | None = None, base_url: str | None = None):
        try:
            import openai
        except ImportError as exc:
            raise RuntimeError(
                "the OpenAI-compatible provider needs the 'openai' SDK: "
                "pip install ptjanus6[openai]"
            ) from exc
        self.model = model
        kwargs: dict = {}
        if api_key is not None:
            kwargs["api_key"] = api_key
        if base_url is not None:
            kwargs["base_url"] = base_url
        self._client = openai.OpenAI(**kwargs)

    @staticmethod
    def _to_messages(system: str, messages: list[dict]) -> list[dict]:
        import json

        out: list[dict] = [{"role": "system", "content": system}]
        for m in messages:
            role = m["role"]
            if role == "user":
                out.append({"role": "user", "content": m.get("content", "")})
            elif role == "assistant":
                msg: dict = {"role": "assistant", "content": m.get("content") or None}
                tcs = m.get("tool_calls") or []
                if tcs:
                    msg["tool_calls"] = [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {"name": tc.name, "arguments": json.dumps(tc.arguments)},
                        }
                        for tc in tcs
                    ]
                out.append(msg)
            elif role == "tool":
                out.append(
                    {
                        "role": "tool",
                        "tool_call_id": m.get("tool_call_id"),
                        "content": m.get("content", ""),
                    }
                )
        return out

    def complete(self, *, system, messages, tools) -> ProviderResponse:
        import json

        oai_tools = [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": t["parameters"],
                },
            }
            for t in tools
        ]
        resp = self._client.chat.completions.create(
            model=self.model,
            messages=self._to_messages(system, messages),
            tools=oai_tools or None,
        )
        choice = resp.choices[0].message
        tool_calls: list[ToolCall] = []
        for tc in getattr(choice, "tool_calls", None) or []:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except (ValueError, TypeError):
                args = {}
            tool_calls.append(ToolCall(id=tc.id, name=tc.function.name, arguments=args))
        return ProviderResponse(text=choice.content, tool_calls=tool_calls)


# ------------------------------------------------------------------------- factory

_ANTHROPIC = {"anthropic", "claude"}
_GEMINI = {"gemini", "google"}
_OPENAI = {"openai", "local", "openai-compatible"}


def make_provider(
    provider: str,
    *,
    model: str,
    api_key: str | None = None,
    base_url: str | None = None,
) -> LLMProvider:
    """Build the provider named by ``provider`` (aliases accepted).

    When ``api_key`` is ``None`` it is read from the environment
    (``ANTHROPIC_API_KEY``; ``GEMINI_API_KEY`` or ``GOOGLE_API_KEY``; ``OPENAI_API_KEY``).
    A local OpenAI-compatible endpoint (``base_url`` set) may run without a real key, so a
    dummy is supplied. An unknown provider name raises ``ValueError`` listing the allowed
    names.
    """
    key = (provider or "").strip().lower()
    if key in _ANTHROPIC:
        api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        return AnthropicProvider(model, api_key=api_key, base_url=base_url)
    if key in _GEMINI:
        api_key = api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        return GeminiProvider(model, api_key=api_key, base_url=base_url)
    if key in _OPENAI:
        api_key = api_key or os.environ.get("OPENAI_API_KEY")
        if api_key is None and base_url:   # local endpoint: a dummy key is accepted
            api_key = "ptjanus6-local"
        return OpenAICompatibleProvider(model, api_key=api_key, base_url=base_url)
    allowed = ", ".join(sorted(_ANTHROPIC | _GEMINI | _OPENAI))
    raise ValueError(f"unknown provider {provider!r}; allowed: {allowed}")
