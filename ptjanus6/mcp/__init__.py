"""ptjanus6 as callable tools, for machine-driven callers.

:mod:`ptjanus6.mcp.service` is the transport-agnostic surface - plain functions that
return JSON-able data - shared by the MCP server and other machine-driven callers. The server
(:mod:`ptjanus6.mcp.server`) is NOT imported here on purpose: it needs the optional
``mcp`` SDK, and this package must import cleanly without it.
"""
from ptjanus6.mcp.service import (
    describe_module,
    detect,
    list_capabilities,
    run_campaign,
    run_module,
)

__all__ = [
    "describe_module",
    "detect",
    "list_capabilities",
    "run_campaign",
    "run_module",
]
