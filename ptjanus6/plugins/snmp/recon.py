"""SNMP agent discovery + community check against a transition node (recon).

Before the MIBs can be walked you need a working community. This probes an SNMP agent
with a list of candidate communities (GET sysDescr.0 / sysObjectID.0) and reports which
ones answer, with the device's description - so you learn both that SNMP is reachable and
the credential to use with ``snmp-transition-enum``."""
from __future__ import annotations

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, PluginOption
from ptjanus6.plugins.snmp import _snmp


class SNMPRecon(AttackPlugin):
    id = "snmp-recon"
    name = "SNMP agent + community discovery"
    category = "snmp"
    aliases = ("snmp-probe", "community-check")
    description = (
        "Probe an SNMP agent with candidate communities (GET sysDescr/sysObjectID) and "
        "report which answer and what the device is - finds the credential for MIB walks."
    )
    survey_ref = "8"
    rfc_refs = ("RFC 3416", "RFC 3418", "RFC 2863")
    efficacy = (
        "Only where the agent runs SNMP v1/v2c with a community in the probed set; SNMPv3 or "
        "ACL-restricted agents do not answer."
    )
    severity = "medium"
    active = True
    dangerous = True
    requires_root = True

    def options(self) -> list[PluginOption]:
        return [
            PluginOption("agent", "SNMP agent (transition node) IPv6 address",
                         default="2001:db8:a::1"),
            PluginOption("communities", "comma-separated communities to try",
                         default="public,private,cable,cisco"),
            PluginOption("port", "SNMP agent UDP port", default=_snmp.SNMP_PORT, type=int),
            PluginOption("agent-mac", "explicit agent MAC (skips ND resolution)",
                         default=None),
        ]

    def _communities(self, ctx: AttackContext) -> list[str]:
        return [c.strip() for c in str(ctx.opt("communities", "public")).split(",") if c.strip()]

    def build(self, ctx: AttackContext) -> list:
        agent = ctx.opt("agent", "2001:db8:a::1")
        mac = ctx.opt("agent-mac")
        port = int(ctx.opt("port", _snmp.SNMP_PORT))
        return [_snmp.snmp_get(ctx, agent, c, [_snmp.OID_SYSDESCR, _snmp.OID_SYSOBJECTID],
                               mac, port=port)
                for c in self._communities(ctx)]

    def sniff_filter(self, ctx: AttackContext) -> str:
        return f"udp and src port {int(ctx.opt('port', _snmp.SNMP_PORT))}"

    def analyze(self, ctx: AttackContext, packets: list) -> list[dict]:
        seen: dict[str, dict] = {}
        for pkt in packets:
            community = _snmp.response_community(pkt)
            if community is None:
                continue
            vbs = dict(_snmp.response_varbinds(pkt))
            desc = vbs.get(_snmp.OID_SYSDESCR)
            f = seen.setdefault(community, {"type": "snmp-agent",
                                            "address": ctx.opt("agent", "?"),
                                            "community": community, "sysDescr": desc,
                                            "sysObjectID": vbs.get(_snmp.OID_SYSOBJECTID)})
            if f.get("sysDescr") is None and desc is not None:
                f["sysDescr"] = desc
        return list(seen.values())

    def remediation(self) -> str:
        return (
            "Do not expose SNMP to the access/subscriber network; bind the agent to a "
            "management VRF/ACL. Retire SNMPv1/v2c community strings for SNMPv3 with "
            "authPriv. Never ship default communities (public/private)."
        )
