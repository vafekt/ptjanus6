"""Correctness + safety tests for the nat64 coverage-gap module (DNS64/DNSSEC probe).

Active-recon module: build() emits AAAA queries (with the DNSSEC-OK bit), analyze()
interprets responses. Every run here is dry-run (``spy_send`` proves ``.total == 0``).
Locks in: the RFC 7050 ipv4only.arpa AAAA query with the EDNS0 DO bit; Pref64 (/96)
extraction per RFC 6052; and the DNSSEC-downgrade signal = a synthesized AAAA returned
without a covering RRSIG (RFC 6147 Sec 5.5).
"""
from __future__ import annotations

from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.layers.dns import DNS, DNSQR, DNSRR, DNSRROPT

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
from ptjanus6.plugins.nat64.dns64_dnssec import DNS64DNSSECProbe

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "2001:db8:64::9"
SERVER = "2001:db8:64::53"
TYPE_AAAA = 28
TYPE_RRSIG = 46


def _opts(plugin, **over):
    o = {x.name: x.default for x in plugin.options()}
    o.update(over)
    return o


def _ctx(plugin=None, *, mode=RunMode.DRYRUN, opts=None, **kw):
    kw.setdefault("interface", "lo")
    kw.setdefault("src_mac", SRC_MAC)
    kw.setdefault("src_ip", SRC_IP)
    if opts is None:
        opts = _opts(plugin) if plugin is not None else {}
    return AttackContext(mode=mode, opts=opts, **kw)


def _wire(pkt):
    return Ether(bytes(pkt))


def _response(qname, answers, src=SERVER, dst=SRC_IP):
    """A DNS response frame (qr=1) with the given answer RRs, as a sniffer would see it."""
    return _wire(Ether() / IPv6(src=src, dst=dst) / UDP(sport=53, dport=40000)
                 / DNS(id=0x7A00, qr=1, ancount=len(answers),
                       qd=DNSQR(qname=qname, qtype="AAAA"), an=answers))


# ============================================================= build (the probe)

def test_dns64_builds_aaaa_query_for_ipv4only_with_do_bit():
    plugin = DNS64DNSSECProbe()
    frame = _wire(plugin.build(_ctx(plugin))[0])
    dns = frame[DNS]
    assert dns.qd[0].qname == b"ipv4only.arpa."
    assert dns.qd[0].qtype == TYPE_AAAA
    assert frame[IPv6].dst == SERVER and frame[UDP].dport == 53
    # EDNS0 OPT present with the DNSSEC-OK (DO) bit set
    opt = dns.ar[0] if isinstance(dns.ar, (list, tuple)) and dns.ar else dns.ar
    assert isinstance(opt, DNSRROPT)
    assert opt.z & 0x8000                                    # DO bit


def test_dns64_no_do_omits_edns_do():
    plugin = DNS64DNSSECProbe()
    frame = _wire(plugin.build(_ctx(plugin, opts=_opts(plugin, **{"no-do": True})))[0])
    dns = frame[DNS]
    assert not dns.ar                                        # no EDNS0 OPT => no DO bit


def test_dns64_extra_name_adds_a_second_probe():
    plugin = DNS64DNSSECProbe()
    frames = plugin.build(_ctx(plugin, opts=_opts(plugin, name="www.example.com")))
    names = {_wire(f)[DNS].qd[0].qname for f in frames}
    assert names == {b"ipv4only.arpa.", b"www.example.com."}


# ============================================================= analyze

def test_dns64_detects_presence_pref64_and_downgrade():
    plugin = DNS64DNSSECProbe()
    # synthesized AAAA embedding 192.0.0.170 in 64:ff9b::/96, no RRSIG
    resp = _response("ipv4only.arpa",
                     [DNSRR(rrname="ipv4only.arpa", type="AAAA", rdata="64:ff9b::c000:aa")])
    findings = plugin.analyze(_ctx(plugin), [resp])
    types = {f["type"] for f in findings}
    assert "dns64-present" in types
    assert "dns64-dnssec-downgrade" in types
    present = next(f for f in findings if f["type"] == "dns64-present")
    assert "64:ff9b::/96" in present["detail"]


def test_dns64_signed_answer_is_not_flagged_as_downgrade():
    plugin = DNS64DNSSECProbe()
    # a real signed AAAA (not a WKA embedding) WITH an RRSIG -> no Pref64, no downgrade
    resp = _response("signed.test", [
        DNSRR(rrname="signed.test", type="AAAA", rdata="2001:db8::1"),
        DNSRR(rrname="signed.test", type=TYPE_RRSIG, rdata=b"\x00" * 18),
    ])
    findings = plugin.analyze(_ctx(plugin), [resp])
    assert not any(f["type"] == "dns64-dnssec-downgrade" for f in findings)
    assert not any(f["type"] == "dns64-present" for f in findings)   # no WKA => not DNS64


def test_dns64_unsigned_nonsynthesized_zone_is_not_flagged():
    plugin = DNS64DNSSECProbe()
    # a --name lookup of a legitimately *unsigned* zone: a real AAAA (not in any Pref64),
    # no RRSIG. This must NOT be reported as a downgrade (it is not a synthesized record).
    resp = _response("plainv6.test",
                     [DNSRR(rrname="plainv6.test", type="AAAA", rdata="2001:db8:abc::1")])
    findings = plugin.analyze(_ctx(plugin), [resp])
    assert findings == []


def test_dns64_name_synthesis_inside_discovered_pref64_is_flagged():
    plugin = DNS64DNSSECProbe()
    # ipv4only.arpa reveals Pref64 64:ff9b::/96; a --name AAAA that falls inside it
    # (198.51.100.1 embedded, 0xc6336401) with no RRSIG is a genuine synthesized downgrade.
    wka = _response("ipv4only.arpa",
                    [DNSRR(rrname="ipv4only.arpa", type="AAAA", rdata="64:ff9b::c000:aa")])
    named = _response("www.example.com",
                      [DNSRR(rrname="www.example.com", type="AAAA", rdata="64:ff9b::c633:6401")])
    findings = plugin.analyze(_ctx(plugin), [wka, named])
    dg = next(f for f in findings if f["type"] == "dns64-dnssec-downgrade")
    assert "www.example.com" in dg["detail"]


def test_dns64_ignores_queries_and_non_dns():
    plugin = DNS64DNSSECProbe()
    query = _wire(Ether() / IPv6(src=SRC_IP, dst=SERVER) / UDP(sport=40000, dport=53)
                  / DNS(qr=0, qd=DNSQR(qname="ipv4only.arpa", qtype="AAAA")))
    noise = _wire(Ether() / IPv6(src=SERVER, dst=SRC_IP) / UDP(sport=53, dport=40000) / b"not dns")
    assert plugin.analyze(_ctx(plugin), [query, noise]) == []


def test_dns64_active_dryrun_sends_nothing(spy_send):
    plugin = DNS64DNSSECProbe()
    result = plugin.run(_ctx(plugin))
    assert result.packets_sent == 0
    assert result.packets_built == 1                         # just the ipv4only.arpa probe
    for pkt in result.packets:
        bytes(pkt)
    assert spy_send.total == 0


def test_dns64_has_remediation():
    assert DNS64DNSSECProbe().remediation()
