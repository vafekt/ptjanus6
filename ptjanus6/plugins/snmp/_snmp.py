"""Shared SNMP helpers for the management-plane modules.

Kept separate from the plugins so the OID map and the frame builder are in one place and
unit-testable without an interface. SNMP is carried over IPv6/UDP 161; we build full L2
frames (resolving the agent's MAC via real ND in attack mode, a placeholder in dry-run)
so the modules slot straight into the engine's ``active`` send-and-collect loop."""
from __future__ import annotations

from scapy.asn1.asn1 import ASN1_OID
from scapy.layers.inet6 import IPv6
from scapy.layers.inet import UDP
from scapy.layers.snmp import SNMP, SNMPbulk, SNMPget, SNMPset, SNMPvarbind

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext

SNMP_PORT = 161
CLIENT_PORT = 0xA161          # fixed client port so the sniff filter can match the reply
SNMP_V2C = 1                  # SNMP(version=1) == v2c; GETBULK requires v2c

# Transition-technology MIB roots (see module docstring for RFC provenance).
OID_SYSDESCR = "1.3.6.1.2.1.1.1.0"
OID_SYSOBJECTID = "1.3.6.1.2.1.1.2.0"
DSLITE_MIB = "1.3.6.1.2.1.240"            # RFC 7870 dsliteMIB
DSLITE_OBJECTS = "1.3.6.1.2.1.240.1"      # dsliteMIBObjects (tunnel/NAT/info)
DSLITE_NAT = "1.3.6.1.2.1.240.1.2"        # per-subscriber NAT bind table
NAT_MIB = "1.3.6.1.2.1.123"               # RFC 4008 NAT-MIB
NAT_SESSION_TABLE = "1.3.6.1.2.1.123.1.9" # natSessionTable
NATV2_MIB = "1.3.6.1.2.1.234"             # RFC 7659 NATV2-MIB
NATV2_OBJECTS = "1.3.6.1.2.1.234.1"       # natv2MIBObjects

MIB_ROOTS = {
    "dslite": [DSLITE_OBJECTS],
    "nat": [NAT_SESSION_TABLE],
    "natv2": [NATV2_OBJECTS],
    "both": [DSLITE_OBJECTS, NAT_SESSION_TABLE],
    "all": [DSLITE_OBJECTS, NAT_SESSION_TABLE, NATV2_OBJECTS],
}


def _l2(ctx: AttackContext, agent: str, agent_mac: str | None, port: int = SNMP_PORT):
    """Full L2/IPv6/UDP wrapper to the SNMP agent (real ND when sending)."""
    mac = wire.peer_mac(agent, ctx.interface, sending=ctx.mode.sends_packets,
                        explicit=agent_mac)
    eth = wire.ether_for(agent, ctx.src_mac, dst_mac=mac)
    return (eth / IPv6(src=ctx.src_ip, dst=agent)
            / UDP(sport=CLIENT_PORT, dport=int(port)))


def snmp_get(ctx, agent, community, oids, agent_mac=None, port: int = SNMP_PORT):
    vbl = [SNMPvarbind(oid=ASN1_OID(o)) for o in oids]
    pdu = SNMP(version=SNMP_V2C, community=community, PDU=SNMPget(varbindlist=vbl))
    return _l2(ctx, agent, agent_mac, port=port) / pdu


def snmp_getbulk(ctx, agent, community, roots, max_rows, agent_mac=None, port: int = SNMP_PORT):
    vbl = [SNMPvarbind(oid=ASN1_OID(r)) for r in roots]
    pdu = SNMP(version=SNMP_V2C, community=community,
               PDU=SNMPbulk(max_repetitions=int(max_rows), varbindlist=vbl))
    return _l2(ctx, agent, agent_mac, port=port) / pdu


def snmp_set(ctx, agent, community, oid, value, agent_mac=None, port: int = SNMP_PORT):
    pdu = SNMP(version=SNMP_V2C, community=community,
               PDU=SNMPset(varbindlist=[SNMPvarbind(oid=ASN1_OID(oid), value=value)]))
    return _l2(ctx, agent, agent_mac, port=port) / pdu


def oid_in_subtree(oid: str, root: str) -> bool:
    """True if ``oid`` equals ``root`` or sits under it, matched on OID **arc boundaries**
    (X.660 / RFC 2578), not raw decimal-string prefix - so root ``...240.1`` does not
    wrongly swallow a sibling arc like ``...240.11``."""
    return oid == root or oid.startswith(root + ".")


def response_varbinds(pkt):
    """Yield ``(oid_str, value)`` for each varbind in an SNMP response packet, or nothing
    if ``pkt`` is not an SNMP response we can read."""
    if not pkt.haslayer(SNMP):
        return
    pdu = pkt[SNMP].PDU
    for vb in getattr(pdu, "varbindlist", []) or []:
        oid = vb.oid.val if hasattr(vb.oid, "val") else str(vb.oid)
        val = getattr(vb.value, "val", vb.value)
        if isinstance(val, bytes):
            try:
                val = val.decode("utf-8", "replace")
            except Exception:
                val = val.hex()
        yield str(oid), val


def response_error(pkt):
    """The SNMP response's error-status (0 == noError), or None if unreadable."""
    if not pkt.haslayer(SNMP):
        return None
    pdu = pkt[SNMP].PDU
    es = getattr(pdu, "error", None)
    return es.val if hasattr(es, "val") else es


def response_community(pkt):
    if not pkt.haslayer(SNMP):
        return None
    c = pkt[SNMP].community
    v = c.val if hasattr(c, "val") else c
    return v.decode() if isinstance(v, bytes) else v
