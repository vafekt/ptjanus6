"""A Model Context Protocol server exposing ptjanus6 as tools over stdio.

An external MCP host (an IDE, an agent runtime, a chat client) connects to this server
and gets five tools that wrap :mod:`ptjanus6.mcp.service`. The ``mcp`` SDK is an optional
dependency: it is imported lazily inside :func:`build_server`, so importing this module
never requires it and the rest of ptjanus6 stays usable without it.

Run it with ``ptjanus6-mcp`` (see ``project.scripts``) or ``python -m ptjanus6.mcp.server``.
"""
from __future__ import annotations

from ptjanus6.mcp import service


def build_server():
    """Construct the FastMCP server with ptjanus6's five tools registered.

    Imports the ``mcp`` SDK lazily; if it is not installed, raises ``SystemExit`` with the
    pip extra to install rather than a bare ``ImportError``.
    """
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:  # optional dependency
        raise SystemExit(
            "the ptjanus6 MCP server needs the 'mcp' SDK: pip install ptjanus6[mcp]"
        ) from exc

    server = FastMCP("ptjanus6")

    @server.tool()
    def list_capabilities() -> list[dict]:
        """List every ptjanus6 module (id, category, shape, severity, flags)."""
        return service.list_capabilities()

    @server.tool()
    def describe_module(module_id: str) -> dict:
        """Describe one module: its options, remediation advice, and metadata."""
        return service.describe_module(module_id)

    @server.tool()
    def run_module(
        module_id: str,
        options: dict | None = None,
        mode: str = "attack",
        target: str | None = None,
        interface: str | None = None,
        timeout: float = 0.0,
        count: int = 1,
    ) -> dict:
        """Build and run one module. 'attack' sends; 'dry-run' previews without sending."""
        return service.run_module(
            module_id,
            options,
            mode=mode,
            target=target,
            interface=interface,
            timeout=timeout,
            count=count,
        )

    @server.tool()
    def run_campaign(
        target: str | None = None,
        mode: str = "attack",
        interface: str | None = None,
        recon_findings: list[dict] | None = None,
        options: dict | None = None,
    ) -> dict:
        """Run a full campaign: recon, detect mechanisms, select and run the modules."""
        return service.run_campaign(
            target=target,
            mode=mode,
            interface=interface,
            recon_findings=recon_findings,
            options=options,
        )

    @server.tool()
    def detect_mechanisms(findings: list[dict]) -> list[dict]:
        """Infer the transition mechanisms present from a set of recon findings."""
        return service.detect(findings)

    return server


def main() -> None:
    build_server().run()


if __name__ == "__main__":
    main()
