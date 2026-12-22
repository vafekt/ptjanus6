"""Normalized Penterep JSON output via ``ptlibs.ptjsonlib.PtJsonLib``.

Each run emits an ``attackModule`` node (with ``parentType="Site"``, ``parent=None``,
and child finding nodes) plus top-level run metadata properties so the Penterep
platform, and downstream tooling, can ingest ``ptjanus6`` output identically to
``ptnetinspector`` v0.2.3.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from ptlibs.ptjsonlib import PtJsonLib

from ptjanus6.core.plugin import AttackPlugin, AttackResult

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ptjanus6.core.context import AttackContext

_FINDING_NODE_TYPE = {
    "router": "Router",
    "host": "Host",
    "snmp-agent": "SNMPAgent",
    "mib-object": "MIBObject",
    "snmp-set-result": "SNMPSetResult",
    "dhcp6-server": "DHCPv6Server",
    "dhcp6-client": "DHCPv6Client",
    "transition-indicator": "TransitionIndicator",
    "config-issue": "ConfigIssue",
    "policy-issue": "PolicyIssue",
}


def add_run_to_json(
    ptjsonlib: PtJsonLib,
    plugin: AttackPlugin,
    result: AttackResult,
    *,
    ctx: AttackContext | None = None,
) -> dict:
    """Append one module run (and child finding nodes) to ``ptjsonlib``."""
    if ctx is not None:
        ip_mode = (
            "IPv4+IPv6" if (ctx.ipv4 and ctx.ipv6)
            else "IPv4" if ctx.ipv4
            else "IPv6"
        )
        ptjsonlib.add_properties({
            "interface": ctx.interface or None,
            "mode": result.mode.value,
            "targets": list(ctx.targets),
            "srcMac": ctx.src_mac,
            "srcIp": ctx.src_ip,
            "ipMode": ip_mode,
        })

    node = ptjsonlib.create_node_object(
        "attackModule",
        parent_type="Site",
        parent=None,
        properties={
            "id": plugin.id,
            "name": plugin.name,
            "category": plugin.category,
            "surveyRef": plugin.survey_ref,
            "rfcRefs": list(plugin.rfc_refs),
            "severity": plugin.severity,
            "mode": result.mode.value,
            "packetsBuilt": result.packets_built,
            "packetsSent": result.packets_sent,
            "pcap": result.pcap_path,
            "remediation": plugin.remediation(),
            "notes": result.notes,
            "findings": result.findings,
        },
    )
    ptjsonlib.add_node(node)

    parent_key = node.get("key") if isinstance(node, dict) else None
    for finding in result.findings:
        if not isinstance(finding, dict):
            continue
        ntype = _FINDING_NODE_TYPE.get(finding.get("type", ""), "Finding")
        fnode = ptjsonlib.create_node_object(
            ntype,
            parent_type="attackModule",
            parent=parent_key,
            properties=dict(finding),
        )
        if isinstance(fnode, dict):
            ptjsonlib.add_node(fnode)

    return node


def finalize_json(ptjsonlib: PtJsonLib) -> str:
    """Mark status finished and serialize ``ptjsonlib``."""
    ptjsonlib.set_status("finished")
    return ptjsonlib.get_result_json()


def build_json(
    ptjsonlib: PtJsonLib,
    plugin: AttackPlugin,
    result: AttackResult,
    *,
    ctx: AttackContext | None = None,
) -> str:
    """Populate ``ptjsonlib`` with one run and return the serialized JSON string."""
    add_run_to_json(ptjsonlib, plugin, result, ctx=ctx)
    return finalize_json(ptjsonlib)
