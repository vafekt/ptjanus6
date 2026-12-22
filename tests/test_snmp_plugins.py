"""Layer-1 tests for the ``snmp`` management-plane / transition-MIB modules.

Construction + analysis only: no interface is touched and nothing is sent (the active
send/sniff loop is exercised live in labs, not here). Synthetic SNMP responses are built
with scapy and round-tripped through ``Ether(bytes(pkt))`` so the parsers see the same
wire bytes an agent would emit."""
from __future__ import annotations

from scapy.asn1.asn1 import ASN1_INTEGER, ASN1_OID, ASN1_STRING
from scapy.layers.inet import UDP
from scapy.layers.inet6 import ICMPv6EchoReply, IPv6
from scapy.layers.l2 import Ether
from scapy.layers.snmp import (
    SNMP,
    SNMPbulk,
    SNMPget,
    SNMPresponse,
    SNMPset,
    SNMPvarbind,
)

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
from ptjanus6.plugins.snmp import _snmp
from ptjanus6.plugins.snmp.enumerate import SNMPTransitionEnum
from ptjanus6.plugins.snmp.recon import SNMPRecon
from ptjanus6.plugins.snmp.set_abuse import SNMPSetAbuse

SRC_MAC = "02:11:22:33:44:55"
SRC_IP = "fe80::1"
AGENT_IP = "2001:db8:a::1"
AGENT_MAC = "aa:bb:cc:dd:ee:ff"

# OIDs used in synthetic responses (dotted strings, as scapy returns them).
OID_DSLITE_BIND = _snmp.DSLITE_NAT + ".1.4.10.0.0.1"   # under dsliteMIBObjects.2
OID_NAT_SESSION = _snmp.NAT_SESSION_TABLE + ".1.1.7"    # under natSessionTable


def _ctx(plugin, run_mode=RunMode.DRYRUN, **over):
    opts = {o.name: o.default for o in plugin.options()}
    opts.update(over)
    return AttackContext(mode=run_mode, opts=opts, interface="lo",
                         src_mac=SRC_MAC, src_ip=SRC_IP)


def _response(varbinds, *, community="public", error=0, sport=_snmp.SNMP_PORT):
    """A full L2 SNMP response frame, round-tripped so the parsers read real bytes.

    ``varbinds`` is a list of ``(oid_str, ASN1 value)`` pairs.
    """
    vbl = [SNMPvarbind(oid=ASN1_OID(o), value=v) for o, v in varbinds]
    pkt = (Ether(src=AGENT_MAC, dst=SRC_MAC)
           / IPv6(src=AGENT_IP, dst=SRC_IP)
           / UDP(sport=sport, dport=_snmp.CLIENT_PORT)
           / SNMP(version=_snmp.SNMP_V2C, community=community,
                  PDU=SNMPresponse(error=error, varbindlist=vbl)))
    return Ether(bytes(pkt))


def _non_snmp():
    """A packet with no SNMP layer the analyzers must ignore without raising."""
    return Ether(bytes(Ether(src=AGENT_MAC, dst=SRC_MAC)
                       / IPv6(src=AGENT_IP, dst=SRC_IP)
                       / ICMPv6EchoReply(id=1, seq=1)))


# ============================================================ builders (_snmp helpers)
def test_snmp_get_builds_v2c_get_over_udp161_with_community_and_oids():
    p = SNMPRecon()
    pkt = _snmp.snmp_get(_ctx(p), AGENT_IP, "public",
                         [_snmp.OID_SYSDESCR, _snmp.OID_SYSOBJECTID], AGENT_MAC)
    r = Ether(bytes(pkt))
    # full L2 frame
    assert r.haslayer(Ether) and r.haslayer(IPv6) and r.haslayer(UDP) and r.haslayer(SNMP)
    assert r[IPv6].dst == AGENT_IP and r[UDP].dport == _snmp.SNMP_PORT
    assert r[SNMP].version.val == 1           # SNMP v2c
    assert r[SNMP].community.val == b"public"
    assert isinstance(r[SNMP].PDU, SNMPget)
    oids = [vb.oid.val for vb in r[SNMP].PDU.varbindlist]
    assert oids == ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0"]


def test_snmp_getbulk_is_getbulk_v2c_with_max_repetitions():
    p = SNMPTransitionEnum()
    pkt = _snmp.snmp_getbulk(_ctx(p), AGENT_IP, "public",
                             [_snmp.DSLITE_OBJECTS], 40, AGENT_MAC)
    r = Ether(bytes(pkt))
    assert r.haslayer(Ether) and r.haslayer(IPv6) and r.haslayer(UDP) and r.haslayer(SNMP)
    assert r[UDP].dport == _snmp.SNMP_PORT
    assert r[SNMP].version.val == 1           # GETBULK requires v2c
    assert isinstance(r[SNMP].PDU, SNMPbulk)  # not a plain GET
    assert r[SNMP].PDU.max_repetitions.val == 40
    assert r[SNMP].PDU.varbindlist[0].oid.val == _snmp.DSLITE_OBJECTS


def test_snmp_set_carries_integer_varbind():
    p = SNMPSetAbuse()
    pkt = _snmp.snmp_set(_ctx(p), AGENT_IP, "private",
                         "1.3.6.1.2.1.2.2.1.7.2", ASN1_INTEGER(2), AGENT_MAC)
    r = Ether(bytes(pkt))
    assert r.haslayer(SNMP) and isinstance(r[SNMP].PDU, SNMPset)
    vb = r[SNMP].PDU.varbindlist[0]
    assert vb.oid.val == "1.3.6.1.2.1.2.2.1.7.2"
    assert isinstance(vb.value, ASN1_INTEGER) and vb.value.val == 2


def test_snmp_set_carries_string_varbind():
    p = SNMPSetAbuse()
    pkt = _snmp.snmp_set(_ctx(p), AGENT_IP, "private",
                         "1.3.6.1.2.1.1.5.0", ASN1_STRING(b"pwned"), AGENT_MAC)
    r = Ether(bytes(pkt))
    vb = r[SNMP].PDU.varbindlist[0]
    assert isinstance(vb.value, ASN1_STRING) and vb.value.val == b"pwned"


def test_set_abuse_value_typing_follows_vtype():
    """``_value`` maps vtype int->ASN1_INTEGER and str->ASN1_STRING."""
    p = SNMPSetAbuse()
    v_int = p._value(_ctx(p, value="2", vtype="int"))
    assert isinstance(v_int, ASN1_INTEGER) and v_int.val == 2
    v_str = p._value(_ctx(p, value="down", vtype="str"))
    assert isinstance(v_str, ASN1_STRING) and v_str.val == b"down"


def test_builders_send_nothing_in_dryrun(spy_send):
    """Every module builds its probes in dry-run with no send and no ND resolution."""
    for cls in (SNMPRecon, SNMPTransitionEnum, SNMPSetAbuse):
        p = cls()
        probes = p.build(_ctx(p))
        assert probes and all(pk.haslayer(SNMP) for pk in probes)
    assert spy_send.total == 0


def test_dryrun_run_previews_probes_and_sends_nothing(spy_send):
    p = SNMPRecon()
    result = p.run(_ctx(p))                      # dry-run default
    assert result.packets_built == 4 and result.packets_sent == 0   # 4 communities
    assert spy_send.total == 0
    assert any("nothing sent" in n for n in result.notes)


# ============================================================ parsers (_snmp helpers)
def test_response_varbinds_yields_oid_value_and_decodes_bytes():
    pkt = _response([(_snmp.OID_SYSDESCR, ASN1_STRING(b"RouterOS 7.1")),
                     (_snmp.OID_SYSOBJECTID, ASN1_OID("1.3.6.1.4.1.9.1.1"))])
    vbs = dict(_snmp.response_varbinds(pkt))
    assert vbs[_snmp.OID_SYSDESCR] == "RouterOS 7.1"     # bytes -> str
    assert isinstance(vbs[_snmp.OID_SYSDESCR], str)
    assert vbs[_snmp.OID_SYSOBJECTID] == "1.3.6.1.4.1.9.1.1"


def test_response_varbinds_empty_on_non_snmp():
    assert list(_snmp.response_varbinds(_non_snmp())) == []


def test_response_error_reads_error_status():
    assert _snmp.response_error(_response([], error=0)) == 0     # noError
    assert _snmp.response_error(_response([], error=5)) == 5     # genErr-ish
    assert _snmp.response_error(_non_snmp()) is None


def test_response_community_reads_community_string():
    pkt = _response([(_snmp.OID_SYSDESCR, ASN1_STRING(b"x"))], community="private")
    assert _snmp.response_community(pkt) == "private"
    assert _snmp.response_community(_non_snmp()) is None


# ============================================================ snmp-recon.analyze
def test_recon_analyze_reports_agent_for_answering_community():
    p = SNMPRecon()
    pkt = _response([(_snmp.OID_SYSDESCR, ASN1_STRING(b"AcmeCGN v2")),
                     (_snmp.OID_SYSOBJECTID, ASN1_OID("1.3.6.1.4.1.1.2.3"))],
                    community="public")
    findings = p.analyze(_ctx(p, agent=AGENT_IP), [pkt])
    agents = [f for f in findings if f["type"] == "snmp-agent"]
    assert len(agents) == 1
    f = agents[0]
    assert f["community"] == "public"
    assert f["address"] == AGENT_IP
    assert f["sysDescr"] == "AcmeCGN v2"
    assert f["sysObjectID"] == "1.3.6.1.4.1.1.2.3"


def test_recon_analyze_ignores_non_snmp_packets():
    p = SNMPRecon()
    assert p.analyze(_ctx(p), [_non_snmp()]) == []


# ============================================================ snmp-transition-enum.analyze
def test_enum_analyze_classifies_dslite_and_nat_rows():
    p = SNMPTransitionEnum()
    pkt = _response([(OID_DSLITE_BIND, ASN1_STRING(b"10.0.0.1")),
                     (OID_NAT_SESSION, ASN1_INTEGER(7))])
    findings = p.analyze(_ctx(p, mib="both"), [pkt])
    assert len(findings) == 2
    by_oid = {f["oid"]: f for f in findings}
    assert by_oid[OID_DSLITE_BIND]["mib"] == "dslite"
    assert by_oid[OID_NAT_SESSION]["mib"] == "nat"
    assert all(f["type"] == "mib-object" for f in findings)


def test_enum_analyze_drops_rows_outside_the_walked_subtree():
    """GETBULK can run past the end of a subtree; those rows must be filtered by _roots."""
    p = SNMPTransitionEnum()
    pkt = _response([(OID_DSLITE_BIND, ASN1_STRING(b"10.0.0.1")),
                     (_snmp.OID_SYSDESCR, ASN1_STRING(b"out-of-scope"))])
    findings = p.analyze(_ctx(p, mib="both"), [pkt])
    assert len(findings) == 1
    assert findings[0]["oid"] == OID_DSLITE_BIND


def test_enum_base_oid_override_walks_only_that_subtree():
    p = SNMPTransitionEnum()
    pkt = _response([(OID_DSLITE_BIND, ASN1_STRING(b"10.0.0.1")),
                     (OID_NAT_SESSION, ASN1_INTEGER(7))])
    findings = p.analyze(_ctx(p, **{"base-oid": _snmp.DSLITE_NAT}), [pkt])
    assert len(findings) == 1
    assert findings[0]["oid"] == OID_DSLITE_BIND and findings[0]["mib"] == "dslite"


def test_enum_mib_dslite_builds_single_getbulk():
    p = SNMPTransitionEnum()
    probes = p.build(_ctx(p, mib="dslite"))
    assert len(probes) == 1
    r = Ether(bytes(probes[0]))
    assert isinstance(r[SNMP].PDU, SNMPbulk)
    assert r[SNMP].PDU.varbindlist[0].oid.val == _snmp.DSLITE_OBJECTS


def test_enum_mib_natv2_and_all_build_expected_getbulks():
    p = SNMPTransitionEnum()
    natv2_probes = p.build(_ctx(p, mib="natv2"))
    assert len(natv2_probes) == 1
    r = Ether(bytes(natv2_probes[0]))
    assert r[SNMP].PDU.varbindlist[0].oid.val == _snmp.NATV2_OBJECTS

    all_probes = p.build(_ctx(p, mib="all"))
    oids = [Ether(bytes(pk))[SNMP].PDU.varbindlist[0].oid.val for pk in all_probes]
    assert oids == [_snmp.DSLITE_OBJECTS, _snmp.NAT_SESSION_TABLE, _snmp.NATV2_OBJECTS]


def test_enum_analyze_classifies_natv2_and_respects_arc_boundary():
    p = SNMPTransitionEnum()
    oid_natv2 = _snmp.NATV2_OBJECTS + ".4.1.1"
    oid_sibling = _snmp.NATV2_MIB + ".11.1"        # 1.3.6.1.2.1.234.11.1 (sibling of .234.1)
    pkt = _response([(oid_natv2, ASN1_STRING(b"198.51.100.5")),
                     (oid_sibling, ASN1_STRING(b"wrong-subtree"))])
    findings = p.analyze(_ctx(p, mib="natv2"), [pkt])
    assert len(findings) == 1
    assert findings[0]["oid"] == oid_natv2
    assert findings[0]["mib"] == "natv2"


# ============================================================ snmp-set-abuse.analyze
def test_set_abuse_analyze_accepted_on_noerror():
    p = SNMPSetAbuse()
    findings = p.analyze(_ctx(p), [_response([], error=0)])
    assert len(findings) == 1
    f = findings[0]
    assert f["type"] == "snmp-set-result"
    assert f["accepted"] is True and f["errorStatus"] == 0
    # Calibrated wording: report the attacker-observable fact (agent accepted the SET),
    # not an unverified operational effect.
    assert "ACCEPTED" in f["detail"] and "follow-up" in f["detail"]


def test_set_abuse_analyze_refused_on_error_status():
    p = SNMPSetAbuse()
    findings = p.analyze(_ctx(p), [_response([], error=6)])   # 6 == noAccess
    assert len(findings) == 1
    f = findings[0]
    assert f["accepted"] is False and f["errorStatus"] == 6
    assert "refused" in f["detail"]


def test_set_abuse_analyze_ignores_unreadable_packet():
    p = SNMPSetAbuse()
    assert p.analyze(_ctx(p), [_non_snmp()]) == []
