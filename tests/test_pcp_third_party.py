"""Unit tests for pcp-third-party-probe (RFC 6887 THIRD_PARTY option). No packets are sent."""
from __future__ import annotations

import ipaddress

from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackResult, RunMode
from ptjanus6.plugins.pcp.third_party_probe import (
    OPCODE_MAP,
    OPT_THIRD_PARTY,
    PCP_PORT,
    PCP_VERSION,
    PCPThirdPartyProbe,
    build_map_third_party,
    parse_pcp_response,
)


def _ctx(opts=None):
    # The no-send helper: these unit tests exercise analyze()/build() without sending,
    # so pin dry-run (the sending path has its own _attack_ctx below).
    return AttackContext(interface="eth1", src_mac="02:00:00:00:00:01",
                         src_ip="2001:db8:a::99", mode=RunMode.DRYRUN, opts=dict(opts or {}))


def _resp(result: int, *, opcode: int = OPCODE_MAP, version: int = PCP_VERSION) -> bytes:
    # 24-octet PCP response: version, R(1)|opcode, reserved, result, then padding.
    return bytes([version, 0x80 | opcode, 0, result]) + b"\x00" * 20


def _resp_pkt(result: int, server: str = "2001:db8:a::1"):
    return (Ether() / IPv6(src=server, dst="2001:db8:a::99")
            / UDP(sport=PCP_PORT, dport=0xA351) / Raw(load=_resp(result)))


# ---------------------------------------------------------------- wire format

def test_build_is_80_octets_multiple_of_4():
    pcp = build_map_third_party("2001:db8:a::99", "2001:db8:a::2",
                                lifetime=3600, protocol=6, internal_port=0)
    assert len(pcp) == 80 and len(pcp) % 4 == 0


def test_build_header_and_third_party_option():
    pcp = build_map_third_party("2001:db8:a::99", "2001:db8:a::2",
                                lifetime=3600, protocol=6, internal_port=443,
                                nonce=b"\x11" * 12)
    assert pcp[0] == PCP_VERSION                       # Version = 2
    assert pcp[1] == OPCODE_MAP                        # R=0 | MAP opcode
    assert pcp[8:24] == ipaddress.ip_address("2001:db8:a::99").packed   # header client IP
    # THIRD_PARTY option at offset 60 (24 header + 36 MAP): code=1, reserved=0, length=16
    assert pcp[60] == OPT_THIRD_PARTY
    assert pcp[62:64] == (16).to_bytes(2, "big")
    assert pcp[64:80] == ipaddress.ip_address("2001:db8:a::2").packed   # victim


def test_build_ipv4_victim_is_v4mapped():
    pcp = build_map_third_party("2001:db8:a::99", "192.0.2.7",
                                lifetime=60, protocol=6, internal_port=0)
    assert pcp[64:80] == b"\x00" * 10 + b"\xff\xff" + bytes([192, 0, 2, 7])


def test_parse_response():
    assert parse_pcp_response(_resp(0)) == {
        "is_response": True, "opcode": OPCODE_MAP, "result": 0}
    assert parse_pcp_response(b"\x02") is None         # too short


# ---------------------------------------------------------------- build (dry) + sniff filter

def test_build_probe_packet():
    p = PCPThirdPartyProbe()
    pkts = p.build(_ctx({"server": "2001:db8:a::1", "victim": "2001:db8:a::2"}))
    assert len(pkts) == 1
    pkt = pkts[0]
    assert pkt.haslayer(UDP) and int(pkt[UDP].dport) == PCP_PORT
    assert len(bytes(pkt[UDP].payload)) == 80
    assert p.sniff_filter(_ctx()) == f"udp and src port {PCP_PORT}"


# ---------------------------------------------------------------- analyze

def test_analyze_success_is_high():
    p = PCPThirdPartyProbe()
    f = p.analyze(_ctx({"server": "2001:db8:a::1", "victim": "2001:db8:a::2"}), [_resp_pkt(0)])
    assert len(f) == 1 and f[0]["severity"] == "high" and f[0]["vantage"] == "observable"
    assert f[0]["type"] == "pcp-third-party-accepted"
    assert "2001:db8:a::2" in f[0]["detail"]


def test_analyze_refused_is_info():
    p = PCPThirdPartyProbe()
    for code in (2, 5):            # NOT_AUTHORIZED, UNSUPP_OPTION
        f = p.analyze(_ctx(), [_resp_pkt(code)])
        assert len(f) == 1 and f[0]["severity"] == "info"
        assert f[0]["type"] == "pcp-third-party-refused"


def test_analyze_other_code_is_low():
    p = PCPThirdPartyProbe()
    f = p.analyze(_ctx(), [_resp_pkt(8)])              # NO_RESOURCES
    assert len(f) == 1 and f[0]["severity"] == "low"


def test_analyze_ignores_requests_and_non_pcp():
    p = PCPThirdPartyProbe()
    req = (Ether() / IPv6(src="2001:db8:a::1", dst="2001:db8:a::99")
           / UDP(sport=PCP_PORT, dport=0xA351) / Raw(load=bytes([2, 1, 0, 0]) + b"\x00" * 20))
    other = Ether() / IPv6(src="2001:db8:a::1") / UDP(sport=53, dport=0xA351) / Raw(load=b"x")
    assert p.analyze(_ctx(), [req, other]) == []


def test_analyze_empty():
    assert PCPThirdPartyProbe().analyze(_ctx(), []) == []


def test_analyze_dedupes_by_server_and_code():
    p = PCPThirdPartyProbe()
    assert len(p.analyze(_ctx(), [_resp_pkt(0), _resp_pkt(0)])) == 1


def _attack_ctx(opts=None):
    return AttackContext(interface="eth1", src_mac="02:00:00:00:00:01",
                         src_ip="2001:db8:a::99", mode=RunMode.ATTACK, opts=dict(opts or {}))


def _result(findings):
    r = AttackResult(plugin_id="pcp-third-party-probe", mode=RunMode.ATTACK)
    r.findings = list(findings)
    return r


def test_no_response_finding_when_attacking_and_silent():
    # Sent a probe (attack mode) but captured nothing -> explicit, honest "no response".
    p = PCPThirdPartyProbe()
    f = p.analyze(_attack_ctx({"server": "2001:db8:a::1", "victim": "2001:db8:a::2"}), [])
    assert len(f) == 1
    assert f[0]["type"] == "pcp-no-response"
    assert f[0]["severity"] == "info" and f[0]["vantage"] == "inferred"
    assert "2001:db8:a::1" in f[0]["detail"]


def test_no_response_silent_in_dryrun():
    # Dry-run / offline: nothing was sent, so analyze([]) must stay empty (no false signal).
    assert PCPThirdPartyProbe().analyze(_ctx(), []) == []


def test_no_response_not_added_when_a_real_response_arrived():
    p = PCPThirdPartyProbe()
    f = p.analyze(_attack_ctx(), [_resp_pkt(2)])          # NOT_AUTHORIZED
    assert len(f) == 1 and f[0]["type"] == "pcp-third-party-refused"
    assert all(x["type"] != "pcp-no-response" for x in f)


# ---------------------------------------------------------------- cleanup (opt-in, RFC 6887 Sec 15)

def test_cleanup_off_by_default_returns_nothing():
    p = PCPThirdPartyProbe()
    # SUCCESS present, but --cleanup not set -> single-shot, no delete.
    assert p.cleanup(_attack_ctx(), _result([{"type": "pcp-third-party-accepted"}])) == []


def test_cleanup_noop_without_success_even_when_enabled():
    p = PCPThirdPartyProbe()
    r = _result([{"type": "pcp-third-party-refused"}])
    assert p.cleanup(_attack_ctx({"cleanup": True}), r) == []


def test_cleanup_builds_lifetime0_delete_after_success():
    p = PCPThirdPartyProbe()
    r = _result([{"type": "pcp-third-party-accepted"}])
    frames = p.cleanup(_attack_ctx({"cleanup": True, "server": "2001:db8:a::1",
                                    "victim": "2001:db8:a::2",
                                    "server-mac": "aa:bb:cc:dd:ee:ff"}), r)
    assert len(frames) == 1
    pkt = frames[0]
    assert pkt[IPv6].dst == "2001:db8:a::1" and int(pkt[UDP].dport) == PCP_PORT
    payload = bytes(pkt[UDP].payload)
    assert len(payload) == 80
    assert payload[4:8] == b"\x00\x00\x00\x00"                    # Lifetime 0 == delete
    assert payload[64:80] == ipaddress.ip_address("2001:db8:a::2").packed   # same victim


def test_cleanup_sent_counted_and_pcapd_through_active_run(monkeypatch, spy_send):
    import scapy.sendrecv as sr

    from ptjanus6.core import plugin as plugin_mod
    monkeypatch.setattr(plugin_mod.time, "sleep", lambda _d: None)

    class FakeSniffer:
        def __init__(self, **kw):
            pass

        def start(self):
            pass

        def stop(self):
            return [_resp_pkt(0)]            # server answers SUCCESS

    monkeypatch.setattr(sr, "AsyncSniffer", FakeSniffer)

    ctx = AttackContext(interface="eth0", src_mac="02:00:00:00:00:01", src_ip="2001:db8:a::99",
                        mode=RunMode.ATTACK, authorized=True, targets=["2001:db8:a::/64"],
                        timeout=0.1,
                        opts={"server": "2001:db8:a::1", "victim": "2001:db8:a::2",
                              "server-mac": "aa:bb:cc:dd:ee:ff", "cleanup": True})
    res = PCPThirdPartyProbe().run(ctx)

    assert any(f["type"] == "pcp-third-party-accepted" for f in res.findings)
    assert res.packets_sent == 2                       # probe + lifetime-0 delete
    assert res.packets_blocked == 0
    assert len(res.packets) == 2                        # both land in the pcap
    assert any("cleanup: sent 1" in n for n in res.notes)


# ---------------------------------------------------------------- registry

def test_registered_and_discovered():
    from ptjanus6.core.registry import load_registry
    reg = load_registry()
    cls = reg.get("pcp-third-party-probe")
    assert cls is not None and cls.category == "pcp"
    assert not any("third_party" in mod for mod, _ in reg.import_errors)
    assert reg.get("pcp-third-party") is cls
