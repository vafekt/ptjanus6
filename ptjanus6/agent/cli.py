"""Command-line entrypoint for the autonomous agent (``ptjanus6-agent``).

Plug in a provider (``claude``/``anthropic``, ``gemini``/``google``, or
``openai``/``local`` for an OpenAI-compatible or local endpoint via ``--base-url``) and a
model, point it at a target/interface, and let the LLM drive ptjanus6. Prints the final
report, or the full :class:`AgentResult` as JSON with ``--json``.
"""
from __future__ import annotations

import argparse
import json
import sys

from ptjanus6.agent.runner import AgentConfig, run_agent


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="ptjanus6-agent",
        description="Let an LLM act as an autonomous pentester driving ptjanus6.",
    )
    parser.add_argument(
        "--provider",
        required=True,
        help="LLM backend: anthropic/claude, gemini/google, or openai/local",
    )
    parser.add_argument("--model", required=True, help="model name for the chosen provider")
    parser.add_argument(
        "--base-url",
        dest="base_url",
        default=None,
        help="override the API base URL (e.g. a local OpenAI-compatible server)",
    )
    parser.add_argument("--target", default=None, help="fixed engagement target (address/prefix)")
    parser.add_argument("--interface", default=None, help="fixed interface to send on")
    parser.add_argument(
        "--mode",
        choices=["attack", "dry-run"],
        default="attack",
        help="engagement run mode (default: attack)",
    )
    parser.add_argument("--objective", default=AgentConfig.objective, help="engagement objective")
    parser.add_argument(
        "--max-steps", dest="max_steps", type=int, default=12, help="max tool-use rounds"
    )
    parser.add_argument(
        "--api-key", dest="api_key", default=None, help="API key (else read from the environment)"
    )
    parser.add_argument(
        "--json", dest="as_json", action="store_true", help="print the full result as JSON"
    )
    args = parser.parse_args()

    config = AgentConfig(
        provider=args.provider,
        model=args.model,
        api_key=args.api_key,
        base_url=args.base_url,
        target=args.target,
        interface=args.interface,
        mode=args.mode,
        objective=args.objective,
        max_steps=args.max_steps,
    )

    try:
        result = run_agent(config)
    except Exception as exc:  # bad provider name, missing SDK, etc.
        print(f"agent failed to start: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(
            json.dumps(
                {
                    "steps": result.steps,
                    "findings": result.findings,
                    "report": result.report,
                    "stopped_reason": result.stopped_reason,
                },
                indent=2,
                default=str,
            )
        )
    else:
        print(result.report)

    return 1 if result.stopped_reason == "error" else 0


if __name__ == "__main__":
    sys.exit(main())
