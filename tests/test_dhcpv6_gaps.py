"""Correctness + safety tests for the DHCPv6 DNR (RFC 9463) coverage-gap module and the
SvcParams / DNR wire encoders it uses.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - ``spy_send`` proves it (``.total == 0``) and each frame is serialized.

What this locks in:

* the ``svcb_params`` (RFC 9460) and ``dnr_v6_option`` (RFC 9463) encoders produce the
  exact on-wire byte layout, with SvcParamKeys in ascending order and the ADN-only form
  omitting the address block;
* dnr-spoof (reactive): a Solicit yields one Preference-255 *Advertise* carrying
  OPTION_V6_DNR (144) whose Service-Priority, ADN (RFC 1035 wire), resolver address and
  SvcParams match the options; a stateless Information-Request yields a *Reply* with the
  DNR but no address lease; server messages / ``None`` are ignored.
"""
from __future__ import annotations

import struct
from ipaddress import IPv6Address

from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.layers.dhcp6 import (
    DHCP6_Advertise,
    DHCP6_InfoRequest,
    DHCP6_Reply,
    DHCP6_Solicit,
    DHCP6OptClientId,
    DHCP6OptIA_NA,
    DHCP6OptPref,
    DHCP6OptServerId,
    DHCP6OptUnknown,
    DUID_LL,
)

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
from ptjanus6.plugins.dhcpv6.dnr_spoof import RogueDNRServer

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"
ALL_DHCP = "ff02::1:2"
ALL_DHCP_MAC = wire.ipv6_multicast_mac(ALL_DHCP)
CLIENT_MAC = "52:54:00:ab:cd:ef"
CLIENT_LL = "fe80::5054:ff:feab:cdef"

OPTION_V6_DNR = 144
MSG_ADVERTISE = 2
MSG_REPLY = 7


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


def _find_opt(pkt, code):
    """Walk the DHCP6OptUnknown chain and return the first option with this optcode."""
    layer = pkt.getlayer(DHCP6OptUnknown)
    while layer is not None:
        if int(layer.optcode) == code:
            return bytes(layer.data)
        layer = layer.payload.getlayer(DHCP6OptUnknown)
    return None


def _decode_dnr(data):
    """Parse an OPTION_V6_DNR body into (priority, adn_bytes, [addrs], svcparams_bytes)."""
    prio, adnlen = struct.unpack("!HH", data[:4])
    adn = data[4:4 + adnlen]
    rest = data[4 + adnlen:]
    addrs, svc = [], b""
    if rest:
        addrlen = struct.unpack("!H", rest[:2])[0]
        blob = rest[2:2 + addrlen]
        addrs = [str(IPv6Address(blob[i:i + 16])) for i in range(0, len(blob), 16)]
        svc = rest[2 + addrlen:]
    return prio, adn, addrs, svc


def _svc_keys(svc):
    """Return the SvcParamKeys present, in wire order."""
    keys, i = [], 0
    while i + 4 <= len(svc):
        k, ln = struct.unpack("!HH", svc[i:i + 4])
        keys.append(k)
        i += 4 + ln
    return keys


def _client_solicit(trid=0x9F8E7D, *, with_iana=True):
    sol = (Ether(src=CLIENT_MAC, dst=ALL_DHCP_MAC)
           / IPv6(src=CLIENT_LL, dst=ALL_DHCP, hlim=1)
           / UDP(sport=546, dport=547)
           / DHCP6_Solicit(trid=trid)
           / DHCP6OptClientId(duid=DUID_LL(lladdr=CLIENT_MAC)))
    if with_iana:
        sol /= DHCP6OptIA_NA(iaid=0x12345678, T1=0, T2=0)
    return _wire(sol)


def _client_inforequest(trid=0x334455):
    return _wire(Ether(src=CLIENT_MAC, dst=ALL_DHCP_MAC)
                 / IPv6(src=CLIENT_LL, dst=ALL_DHCP, hlim=1)
                 / UDP(sport=546, dport=547)
                 / DHCP6_InfoRequest(trid=trid)
                 / DHCP6OptClientId(duid=DUID_LL(lladdr=CLIENT_MAC)))


# ================================================================ wire encoders

def test_svcb_params_exact_wire_layout_keys_ascending():
    # the encoder emits SvcParamKeys ascending (RFC 9460 Sec 2.2) with the exact value
    # encodings: ALPN = concatenated 1-octet-length-prefixed ids (RFC 9460 Sec 7.1.1),
    # port = 2 octets, dohpath = UTF-8 (RFC 9461). Assert the WHOLE byte string, not a
    # re-encode with the same helper.
    svc = wire.svcb_params(alpn=["dot", "h2"], port=853, dohpath="/dns-query{?dns}")
    expected = (b"\x00\x01\x00\x07\x03dot\x02h2"              # key 1 alpn, len 7
                b"\x00\x03\x00\x02\x03\x55"                   # key 3 port 853 = 0x0355
                b"\x00\x07\x00\x10/dns-query{?dns}")          # key 7 dohpath, len 16
    assert svc == expected
    assert _svc_keys(svc) == [wire.SVCB_KEY_ALPN, wire.SVCB_KEY_PORT, wire.SVCB_KEY_DOHPATH]


def test_dnr_option_adn_only_form_omits_address_block():
    opt = wire.dnr_v6_option(priority=5, adn="dns.example", addrs=None)
    prio, adn, addrs, svc = _decode_dnr(bytes(opt.data))
    assert prio == 5
    assert adn == wire.dhcp6_fqdn("dns.example")
    assert addrs == [] and svc == b""        # ADN-only: no Addr-Len / addresses / SvcParams


# ================================================================ dnr-spoof (reactive)

def test_dnr_is_reactive_and_filters_client_to_server():
    plugin = RogueDNRServer()
    assert plugin.reactive is True
    bpf = plugin.sniff_filter(_ctx(plugin))
    assert "udp" in bpf and "547" in bpf


def test_dnr_solicit_yields_advertise_pref255_with_option144():
    plugin = RogueDNRServer()
    adv = _wire(plugin.respond(_ctx(plugin), _client_solicit())[0])

    assert adv.getlayer(DHCP6_Advertise) is not None
    assert adv.getlayer(DHCP6_Advertise).msgtype == MSG_ADVERTISE
    assert adv.getlayer(DHCP6_Advertise).trid == 0x9F8E7D
    assert adv.haslayer(DHCP6OptServerId)
    assert adv[DHCP6OptPref].prefval == 255            # wins selection (RFC 8415 Sec 18.2.9)

    body = _find_opt(adv, OPTION_V6_DNR)
    assert body is not None, "OPTION_V6_DNR (144) must be present"
    prio, adn, addrs, svc = _decode_dnr(body)
    assert prio == 1
    # literal RFC 1035 FQDN wire bytes (not a re-encode with the same helper)
    assert adn == b"\x08resolver\x04evil\x07example\x00"
    assert addrs == ["2001:db8:dead::53"]
    # default SvcParams: ALPN dot,h2 + DoH path, no port - asserted as exact bytes
    assert svc == (b"\x00\x01\x00\x07\x03dot\x02h2"
                   b"\x00\x07\x00\x10/dns-query{?dns}")
    assert _svc_keys(svc) == [wire.SVCB_KEY_ALPN, wire.SVCB_KEY_DOHPATH]   # default: no port

    # transport: our LL -> client LL, UDP 547 -> 546
    assert adv[IPv6].src == SRC_IP and adv[IPv6].dst == CLIENT_LL
    assert adv[UDP].sport == 547 and adv[UDP].dport == 546
    assert adv[Ether].dst == CLIENT_MAC


def test_dnr_inforequest_yields_reply_with_dnr_but_no_lease():
    plugin = RogueDNRServer()
    rep = _wire(plugin.respond(_ctx(plugin), _client_inforequest())[0])
    assert rep.getlayer(DHCP6_Reply) is not None
    assert rep.getlayer(DHCP6_Reply).msgtype == MSG_REPLY
    assert not rep.haslayer(DHCP6_Advertise)
    assert not rep.haslayer(DHCP6OptIA_NA)             # stateless config: no address
    assert _find_opt(rep, OPTION_V6_DNR) is not None   # ... but still carries the rogue DNR


def test_dnr_options_plumb_through():
    plugin = RogueDNRServer()
    ctx = _ctx(plugin, opts=_opts(plugin, adn="evil.doh.test",
                                  resolver="2001:db8::9,2001:db8::10",
                                  priority=7, alpn="h2,h3", dohpath="/q{?dns}",
                                  **{"svc-port": 443}))
    body = _find_opt(_wire(plugin.respond(ctx, _client_solicit())[0]), OPTION_V6_DNR)
    prio, adn, addrs, svc = _decode_dnr(body)
    assert prio == 7
    assert adn == b"\x04evil\x03doh\x04test\x00"             # literal FQDN wire bytes
    assert addrs == ["2001:db8::9", "2001:db8::10"]
    assert _svc_keys(svc) == [wire.SVCB_KEY_ALPN, wire.SVCB_KEY_PORT, wire.SVCB_KEY_DOHPATH]
    assert b"\x00\x03\x00\x02\x01\xbb" in svc                 # port SvcParam = 443 (0x01bb)


def test_dnr_ignores_server_message_and_none():
    plugin = RogueDNRServer()
    ctx = _ctx(plugin)
    server_msg = _wire(Ether(src="02:00:00:00:00:cc", dst=CLIENT_MAC)
                       / IPv6(src="fe80::cc", dst=CLIENT_LL)
                       / UDP(sport=547, dport=546)
                       / DHCP6_Advertise(trid=1)
                       / DHCP6OptServerId(duid=DUID_LL(lladdr="02:00:00:00:00:cc")))
    assert plugin.respond(ctx, server_msg) == []
    assert plugin.respond(ctx, None) == []


def test_dnr_dryrun_previews_one_advertise_and_sends_nothing(spy_send):
    plugin = RogueDNRServer()
    result = plugin.run(_ctx(plugin))
    assert result.packets_sent == 0
    assert result.packets_built == 1
    adv = result.packets[0]
    assert adv.getlayer(DHCP6_Advertise).msgtype == MSG_ADVERTISE
    assert _find_opt(_wire(adv), OPTION_V6_DNR) is not None
    for pkt in result.packets:
        bytes(pkt)
    assert spy_send.total == 0


def test_dnr_has_remediation():
    assert RogueDNRServer().remediation()
