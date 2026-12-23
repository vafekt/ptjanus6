"""Correctness + safety tests for the ND coverage-gap module (RA DNR, RFC 9463 Sec 6.1).

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire (``spy_send`` proves ``.total == 0``). The RA DNR option layout differs
from the DHCPv6 one: a 32-bit Lifetime and an explicit SvcParams-Length, padded to an
8-octet boundary (Length field in units of 8 octets, counting Type+Length). The tests
assert that layout against literal bytes and check the padding/Length invariant.
"""
from __future__ import annotations

import struct
from ipaddress import IPv6Address

from scapy.layers.inet6 import ICMPv6ND_RA, ICMPv6NDOptSrcLLAddr, ICMPv6NDOptUnknown, IPv6
from scapy.layers.l2 import Ether

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
from ptjanus6.plugins.nd.ra_dnr_spoof import RogueRADNR

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"
DNR_ND_TYPE = 144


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


def _find_nd_opt(pkt, type_code):
    layer = pkt.getlayer(ICMPv6NDOptUnknown)
    while layer is not None:
        if int(layer.type) == type_code:
            return layer
        layer = layer.payload.getlayer(ICMPv6NDOptUnknown)
    return None


def _decode_ra_dnr(body):
    """Parse an RA DNR option body: priority, lifetime, adn, [addrs], svcparams."""
    prio, lifetime, adnlen = struct.unpack("!HIH", body[:8])
    adn = body[8:8 + adnlen]
    rest = body[8 + adnlen:]
    addrs, svc = [], b""
    if rest and len(rest) >= 2:
        addrlen = struct.unpack("!H", rest[:2])[0]
        if addrlen:
            blob = rest[2:2 + addrlen]
            addrs = [str(IPv6Address(blob[i:i + 16])) for i in range(0, len(blob), 16)]
            svclen = struct.unpack("!H", rest[2 + addrlen:4 + addrlen])[0]
            svc = rest[4 + addrlen:4 + addrlen + svclen]
    return prio, lifetime, adn, addrs, svc


def _assert_padding_ok(opt):
    raw = bytes(opt)
    assert len(raw) % 8 == 0                         # padded to an 8-octet boundary
    assert opt.len * 8 == len(raw)                   # Length field is in units of 8 octets


# ================================================================ ra-dnr (proactive)

def test_ra_dnr_is_proactive_ra_carrying_opt144():
    plugin = RogueRADNR()
    assert plugin.reactive is False and plugin.active is False
    frame = _wire(plugin.build(_ctx(plugin))[0])
    assert frame.haslayer(ICMPv6ND_RA)
    assert frame.haslayer(ICMPv6NDOptSrcLLAddr)
    assert frame[ICMPv6NDOptSrcLLAddr].lladdr == SRC_MAC
    assert _find_nd_opt(frame, DNR_ND_TYPE) is not None
    assert frame[IPv6].hlim == 255                   # RFC 4861: RA hop limit 255


def test_ra_dnr_option_exact_layout_and_padding():
    plugin = RogueRADNR()
    opt = _find_nd_opt(_wire(plugin.build(_ctx(plugin))[0]), DNR_ND_TYPE)
    _assert_padding_ok(opt)
    prio, lifetime, adn, addrs, svc = _decode_ra_dnr(bytes(opt.data))
    assert prio == 1
    assert lifetime == 3600                          # 32-bit RA Lifetime (absent in DHCPv6 form)
    assert adn == b"\x08resolver\x04evil\x07example\x00"
    assert addrs == ["2001:db8:dead::53"]
    assert svc == (b"\x00\x01\x00\x07\x03dot\x02h2"
                   b"\x00\x07\x00\x10/dns-query{?dns}")


def test_ra_dnr_adn_only_form_is_padded_and_has_no_addr_block():
    opt = wire.dnr_ra_option(priority=2, lifetime=0, adn="dns.example", addrs=None)
    _assert_padding_ok(opt)
    prio, lifetime, adn, addrs, svc = _decode_ra_dnr(bytes(opt.data))
    assert prio == 2 and lifetime == 0
    assert adn == b"\x03dns\x07example\x00"
    assert addrs == [] and svc == b""


def test_ra_dnr_options_plumb_through():
    plugin = RogueRADNR()
    ctx = _ctx(plugin, opts=_opts(plugin, adn="evil.doh.test",
                                  resolver="2001:db8::9,2001:db8::10",
                                  priority=7, alpn="h2,h3", dohpath="/q{?dns}",
                                  **{"svc-port": 443, "dnr-lifetime": 60}))
    opt = _find_nd_opt(_wire(plugin.build(ctx)[0]), DNR_ND_TYPE)
    _assert_padding_ok(opt)
    prio, lifetime, adn, addrs, svc = _decode_ra_dnr(bytes(opt.data))
    assert prio == 7 and lifetime == 60
    assert adn == b"\x04evil\x03doh\x04test\x00"
    assert addrs == ["2001:db8::9", "2001:db8::10"]
    assert b"\x00\x03\x00\x02\x01\xbb" in svc         # port 443 = 0x01bb


def test_ra_dnr_dryrun_sends_nothing(spy_send):
    plugin = RogueRADNR()
    result = plugin.run(_ctx(plugin))
    assert result.packets_sent == 0
    assert result.packets_built == 1
    for pkt in result.packets:
        bytes(pkt)
    assert spy_send.total == 0


def test_ra_dnr_has_remediation():
    assert RogueRADNR().remediation()
