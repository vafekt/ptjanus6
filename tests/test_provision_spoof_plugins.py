"""Correctness + safety tests for the DHCPv6 *provisioning-spoof* attacks and the RFC
6334 / RFC 7598 softwire option encoders in ``wire``.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - the ``spy_send`` fixture proves it (``.total == 0``). The suite runs
as a non-root user with no network and must never send a packet.

What this locks in (cross-checked byte-by-byte against the RFCs):

* wire.dhcp6_fqdn / aftr_name_option : RFC 6334 OPTION_AFTR_NAME (64) body is a single
  FQDN in RFC 1035 label form.
* wire.s46_* / s46_cont_*            : RFC 7598 S46_RULE (89), S46_PORTPARAMS (93, PSID
  left-justified), S46_BR (90), S46_DMR (91) and the MAP-E/MAP-T containers (94/95) as
  proper ``code(2)|len(2)|body`` TLVs, with containers nesting full TLVs.
* dslite-aftr-name-spoof (reactive)  : Solicit->Advertise, Request/Info-Request->Reply,
  Preference 255, forged opt 64 carried, no IA_NA on the stateless Info-Request path,
  server/plain/None -> [].
* mape-s46-spoof (reactive)          : Solicit->Advertise carrying S46_CONT_MAPE (94)
  whose rule/PSID and BR match the options; mode=mapt -> container 95 with a DMR and no
  BR; forged --br lands in the BR option.
"""
from __future__ import annotations

from ipaddress import IPv4Address, IPv6Address

import pytest
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.layers.dhcp6 import (
    DHCP6_Advertise,
    DHCP6_InfoRequest,
    DHCP6_Reply,
    DHCP6_Request,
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
from ptjanus6.plugins.dslite.aftr_name_spoof import DSLiteAFTRNameSpoof
from ptjanus6.plugins.mape.s46_spoof import MAPES46Spoof
from ptjanus6.plugins.tunnels.sixrd_provision_spoof import SixrdProvisionSpoof

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"
ALL_DHCP = "ff02::1:2"
ALL_DHCP_MAC = wire.ipv6_multicast_mac(ALL_DHCP)
CLIENT_MAC = "02:00:00:00:00:b4"
CLIENT_LL = "fe80::b4"

# DHCPv6 message type codes (RFC 8415 Sec 7.3).
MSG_ADVERTISE = 2
MSG_REPLY = 7

# RFC 7598 option codes (as TLV code-field prefixes, big-endian).
TLV_S46_RULE = b"\x00\x59"        # 89
TLV_S46_BR = b"\x00\x5a"          # 90
TLV_S46_DMR = b"\x00\x5b"         # 91
TLV_S46_PORTPARAMS = b"\x00\x5d"  # 93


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
    """Round-trip a frame through bytes, the way a sniffed packet reaches ``respond``."""
    return Ether(bytes(pkt))


def _client(msgcls, trid, *, iana=True, multicast=True):
    """A representative client->server DHCPv6 message (B4 / MAP CE)."""
    eth = Ether(src=CLIENT_MAC, dst=ALL_DHCP_MAC if multicast else SRC_MAC)
    ip = IPv6(src=CLIENT_LL, dst=ALL_DHCP if multicast else SRC_IP, hlim=1)
    pkt = (eth / ip / UDP(sport=546, dport=547)
           / msgcls(trid=trid)
           / DHCP6OptClientId(duid=DUID_LL(lladdr=CLIENT_MAC)))
    if iana:
        pkt /= DHCP6OptIA_NA(iaid=0x0C0E0C0E)
    return _wire(pkt)


def _forged_unknown(reply):
    """The single forged (non-standard) option the plugin injected into a reply."""
    return reply.getlayer(DHCP6OptUnknown)


# ======================================================= encoder golden bytes (RFC 6334)

def test_dhcp6_fqdn_golden_rfc1035_labels():
    # RFC 6334 opt 64 body / RFC 1035 Sec 3.1 label form: len-prefixed labels + root 0x00.
    assert wire.dhcp6_fqdn("aftr.example.net") == b"\x04aftr\x07example\x03net\x00"
    # a trailing dot is the root and must not double it
    assert wire.dhcp6_fqdn("aftr.example.net.") == b"\x04aftr\x07example\x03net\x00"


def test_aftr_name_option_is_optcode_64_carrying_the_fqdn():
    # RFC 6334 OPTION_AFTR_NAME = 64; body is exactly the encoded FQDN.
    opt = wire.aftr_name_option("aftr.example.net")
    assert opt.optcode == wire.OPTION_AFTR_NAME == 64
    assert bytes(opt.data) == b"\x04aftr\x07example\x03net\x00"


# ======================================================= encoder golden bytes (RFC 7598)

def test_s46_portparams_psid_left_justified():
    # RFC 7598 Sec 4.5: offset(1) PSID-len(1) PSID(2); PSID left-justified in the 16-bit
    # field -> psid=5 in the high 8 bits == 0x0500. Code 93, length 4.
    assert wire.s46_portparams(psid=5, psid_len=8, offset=6) == bytes.fromhex("005d000406080500")
    # offset and PSID-len land in their own octets; a /4 sharing (psid 3) -> 0x3000.
    assert wire.s46_portparams(psid=3, psid_len=4, offset=6) == bytes.fromhex("005d000406043000")
    # psid_len 0 (full IPv4, no sharing) -> PSID field all zero.
    assert wire.s46_portparams(psid=0, psid_len=0, offset=0) == bytes.fromhex("005d000400000000")


@pytest.mark.parametrize("bad", [-1, 17, 99])
def test_s46_portparams_rejects_out_of_range_psid_len(bad):
    with pytest.raises(ValueError):
        wire.s46_portparams(psid=0, psid_len=bad, offset=6)


def test_s46_rule_exact_field_layout_with_slash40_prefix_and_portparams():
    # RFC 7598 Sec 4.1: flags(1) ea-len(1) prefix4-len(1) ipv4(4) prefix6-len(1)
    # ipv6-prefix(ceil(plen/8)) [S46_PORTPARAMS]. A /40 prefix packs to exactly 5 octets.
    pp = wire.s46_portparams(psid=0, psid_len=8, offset=6)
    rule = wire.s46_rule("198.51.100.0", 24, "2001:db8:ce00::", 40, 16, portparams=pp)

    body = (bytes([0x00])            # flags: FMR bit clear
            + bytes([16])            # ea-len
            + bytes([24])            # prefix4-len
            + bytes.fromhex("c6336400")       # 198.51.100.0
            + bytes([40])            # prefix6-len
            + bytes.fromhex("20010db8ce")     # 5 octets == ceil(40/8)
            + pp)                    # embedded S46_PORTPARAMS TLV
    assert rule == TLV_S46_RULE + len(body).to_bytes(2, "big") + body
    # the embedded portparams really is a nested full TLV at the tail of the rule body
    assert rule.endswith(pp)
    assert TLV_S46_PORTPARAMS in rule


def test_s46_rule_fmr_flag_sets_bit0():
    rule = wire.s46_rule("198.51.100.0", 24, "2001:db8::", 32, 16, fmr=True)
    # body starts right after code(2)|len(2); first body octet is the flags field.
    assert rule[4] == wire.S46_RULE_FLAG_FMR == 0x01


def test_s46_br_is_code_90_len_16_equal_to_the_address():
    addr = "2001:db8:ba5e::1"
    br = wire.s46_br(addr)
    assert br[:2] == TLV_S46_BR                      # code 90
    assert br[2:4] == b"\x00\x10"                    # length 16
    assert br[4:] == int(IPv6Address(addr)).to_bytes(16, "big")
    assert len(br) == 20


def test_s46_dmr_layout_prefix6_len_then_packed_prefix():
    # RFC 7598 Sec 4.3: dmr-prefix6-len(1) dmr-ipv6-prefix(ceil(plen/8)).
    dmr = wire.s46_dmr("64:ff9b::", 96)
    assert dmr[:2] == TLV_S46_DMR                    # code 91
    assert dmr[4] == 96                               # prefix6-len
    assert dmr[5:] == bytes.fromhex("0064ff9b" + "00" * 8)  # 12 octets == ceil(96/8)
    assert dmr[2:4] == (len(dmr) - 4).to_bytes(2, "big")


def test_s46_cont_mape_is_opt94_nesting_full_rule_and_br_tlvs():
    rule = wire.s46_rule("198.51.100.0", 24, "2001:db8:ce00::", 40, 16,
                         portparams=wire.s46_portparams(0, 8, 6))
    br = wire.s46_br("2001:db8:ba5e::1")
    cont = wire.s46_cont_mape([rule], [br])
    assert cont.optcode == wire.OPTION_S46_CONT_MAPE == 94
    # container data is the concatenation of the full inner TLVs, in order
    assert bytes(cont.data) == rule + br
    # ...and it round-trips through a real DHCPv6 Reply unchanged
    rt = DHCP6_Reply(bytes(DHCP6_Reply() / cont))
    assert bytes(rt.getlayer(DHCP6OptUnknown).data) == rule + br


def test_s46_cont_mapt_is_opt95_nesting_rule_and_dmr():
    rule = wire.s46_rule("198.51.100.0", 24, "2001:db8:ce00::", 40, 16)
    dmr = wire.s46_dmr("64:ff9b::", 96)
    cont = wire.s46_cont_mapt([rule], dmr)
    assert cont.optcode == wire.OPTION_S46_CONT_MAPT == 95
    assert bytes(cont.data) == rule + dmr


# =================================================== dslite-aftr-name-spoof (reactive)

def test_aftr_is_reactive_and_filters_client_to_server():
    plugin = DSLiteAFTRNameSpoof()
    assert plugin.reactive is True
    bpf = plugin.sniff_filter(_ctx(plugin))
    assert "udp" in bpf and "547" in bpf


def test_aftr_inforequest_reply_carries_opt64_pref255_and_no_iana():
    plugin = DSLiteAFTRNameSpoof()
    rep = _wire(plugin.respond(_ctx(plugin), _client(DHCP6_InfoRequest, 0x5a5a5a, iana=False))[0])

    # an Information-Request is answered with a Reply (msgtype 7), never an Advertise
    assert rep.haslayer(DHCP6_Reply)
    assert rep.getlayer(DHCP6_Reply).msgtype == MSG_REPLY
    assert not rep.haslayer(DHCP6_Advertise)
    assert rep.getlayer(DHCP6_Reply).trid == 0x5a5a5a           # transaction id echoed
    # a stateless Information-Request reply MUST NOT carry an IA_NA (RFC 8415 Sec 18.3.1)
    assert not rep.haslayer(DHCP6OptIA_NA)
    # mandatory ServerId + the client's ClientId echoed
    assert rep.haslayer(DHCP6OptServerId)
    assert isinstance(rep[DHCP6OptServerId].duid, DUID_LL)
    assert rep.haslayer(DHCP6OptClientId)
    # Preference 255 -> immediate selection (RFC 8415 Sec 18.2.9)
    assert rep[DHCP6OptPref].prefval == 255
    # the forged payload: OPTION_AFTR_NAME (64) == the default rogue FQDN
    opt = _forged_unknown(rep)
    assert opt.optcode == 64
    assert bytes(opt.data) == wire.dhcp6_fqdn("aftr.attacker.example")
    # transport: our LL -> client LL, UDP 547 -> 546, Ether dst = client MAC
    assert rep[IPv6].src == SRC_IP and rep[IPv6].dst == CLIENT_LL
    assert rep[UDP].sport == 547 and rep[UDP].dport == 546
    assert rep[Ether].dst == CLIENT_MAC
    bytes(rep)                                                  # serialize: no stray NS


def test_aftr_solicit_yields_one_advertise():
    plugin = DSLiteAFTRNameSpoof()
    replies = plugin.respond(_ctx(plugin), _client(DHCP6_Solicit, 0x1234))
    assert len(replies) == 1
    adv = _wire(replies[0])
    assert adv.haslayer(DHCP6_Advertise)
    assert adv.getlayer(DHCP6_Advertise).msgtype == MSG_ADVERTISE
    assert not adv.haslayer(DHCP6_Reply)
    assert adv.getlayer(DHCP6_Advertise).trid == 0x1234
    assert adv[DHCP6OptPref].prefval == 255
    assert _forged_unknown(adv).optcode == 64


def test_aftr_request_reply_carries_iana_when_lease_true():
    plugin = DSLiteAFTRNameSpoof()
    rep = _wire(plugin.respond(_ctx(plugin), _client(DHCP6_Request, 0x9, multicast=False))[0])
    assert rep.haslayer(DHCP6_Reply)
    # a stateful Request path DOES hand out an IA_NA (lease default True)
    assert rep.haslayer(DHCP6OptIA_NA)
    assert rep[DHCP6OptIA_NA].iaid == 0x0C0E0C0E               # echoes the client's IAID
    assert _forged_unknown(rep).optcode == 64


def test_aftr_lease_false_omits_iana_on_request():
    plugin = DSLiteAFTRNameSpoof()
    rep = _wire(plugin.respond(_ctx(plugin, opts=_opts(plugin, lease=False)),
                               _client(DHCP6_Request, 0x9, multicast=False))[0])
    assert rep.haslayer(DHCP6_Reply)
    assert not rep.haslayer(DHCP6OptIA_NA)


def test_aftr_ignores_server_message_plain_udp_and_none():
    plugin = DSLiteAFTRNameSpoof()
    ctx = _ctx(plugin)

    server_msg = _wire(Ether(src="02:00:00:00:00:cc", dst=CLIENT_MAC)
                       / IPv6(src="fe80::cc", dst=CLIENT_LL)
                       / UDP(sport=547, dport=546)
                       / DHCP6_Advertise(trid=1)
                       / DHCP6OptServerId(duid=DUID_LL(lladdr="02:00:00:00:00:cc")))
    assert plugin.respond(ctx, server_msg) == []

    plain = _wire(Ether(src=CLIENT_MAC, dst=SRC_MAC)
                  / IPv6(src=CLIENT_LL, dst=SRC_IP)
                  / UDP(sport=1234, dport=547) / b"not dhcp")
    assert plugin.respond(ctx, plain) == []

    assert plugin.respond(ctx, None) == []


def test_aftr_custom_name_is_honoured():
    plugin = DSLiteAFTRNameSpoof()
    opts = _opts(plugin, **{"aftr-name": "evil.example.com"})
    rep = _wire(plugin.respond(_ctx(plugin, opts=opts),
                               _client(DHCP6_InfoRequest, 0x7, iana=False))[0])
    assert bytes(_forged_unknown(rep).data) == wire.dhcp6_fqdn("evil.example.com")


def test_aftr_dryrun_previews_and_sends_nothing(spy_send):
    plugin = DSLiteAFTRNameSpoof()
    result = plugin.run(_ctx(plugin))
    assert result.packets_sent == 0
    assert result.packets_built == 1                           # one Reply from synthetic_trigger
    for pkt in result.packets:
        bytes(pkt)                                             # serialize: no stray NS
    assert spy_send.total == 0


# ========================================================== mape-s46-spoof (reactive)

def test_mape_is_reactive_and_filters_client_to_server():
    plugin = MAPES46Spoof()
    assert plugin.reactive is True
    assert "547" in plugin.sniff_filter(_ctx(plugin))


def test_mape_solicit_advertise_carries_cont94_matching_rule_and_br():
    plugin = MAPES46Spoof()
    adv = _wire(plugin.respond(_ctx(plugin), _client(DHCP6_Solicit, 0xcece))[0])
    assert adv.haslayer(DHCP6_Advertise)
    assert adv[DHCP6OptPref].prefval == 255

    cont = _forged_unknown(adv)
    assert cont.optcode == wire.OPTION_S46_CONT_MAPE == 94

    # the container data must be exactly the forged rule (with its PSID/prefixes) + BR,
    # i.e. the same bytes the options produce - so rule prefixes/PSID and BR all match.
    expected_rule = wire.s46_rule(
        "198.51.100.0", 24, "2001:db8:ce00::", 40, 16,
        portparams=wire.s46_portparams(psid=0, psid_len=8, offset=6))
    expected_br = wire.s46_br("2001:db8:ba5e::1")
    assert bytes(cont.data) == expected_rule + expected_br
    # and it is genuinely a MAP-E container: a rule TLV followed by a BR TLV, no DMR
    assert bytes(cont.data).startswith(TLV_S46_RULE)
    assert TLV_S46_BR in bytes(cont.data)
    assert TLV_S46_DMR not in bytes(cont.data)
    bytes(adv)


def test_mapt_yields_container_95_with_dmr_and_no_br():
    plugin = MAPES46Spoof()
    adv = _wire(plugin.respond(_ctx(plugin, opts=_opts(plugin, mode="mapt")),
                               _client(DHCP6_Solicit, 0xcece))[0])
    cont = _forged_unknown(adv)
    assert cont.optcode == wire.OPTION_S46_CONT_MAPT == 95
    data = bytes(cont.data)
    assert TLV_S46_DMR in data                                 # a Default Mapping Rule...
    assert TLV_S46_BR not in data                              # ...and no Border Relay
    # the DMR carries the configured prefix
    assert data.endswith(wire.s46_dmr("64:ff9b::", 96))


def test_mape_forged_br_lands_in_the_br_option():
    plugin = MAPES46Spoof()
    adv = _wire(plugin.respond(_ctx(plugin, opts=_opts(plugin, br="2001:db8:cafe::9")),
                               _client(DHCP6_Solicit, 0xcece))[0])
    data = bytes(_forged_unknown(adv).data)
    assert wire.s46_br("2001:db8:cafe::9") in data
    assert int(IPv6Address("2001:db8:cafe::9")).to_bytes(16, "big") in data


def test_mape_mapt_dryrun_sends_nothing(spy_send):
    for over in ({}, {"mode": "mapt"}):
        plugin = MAPES46Spoof()
        result = plugin.run(_ctx(plugin, opts=_opts(plugin, **over)))
        assert result.packets_sent == 0
        assert result.packets_built == 1
        for pkt in result.packets:
            bytes(pkt)
    assert spy_send.total == 0


# =================================================== tunnels-6rd-provision-spoof (reactive)

def _dhcp4_client(msgtype: int, xid: int = 0x6D6D6D6D):
    """A representative 6rd CE DHCPv4 message (client->server)."""
    return _wire(
        Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(op=1, xid=xid, chaddr=bytes.fromhex(CLIENT_MAC.replace(":", "")))
        / DHCP(options=[("message-type", msgtype), ("param_req_list", [212]), "end"])
    )


def _dhcp4_opt(pkt, key):
    aliases = {key}
    if key == wire.OPTION_6RD:
        aliases.add("option-6rd")
    for opt in pkt[DHCP].options:
        if isinstance(opt, tuple) and opt[0] in aliases:
            return opt[1]
    return None


def test_sixrd_option_golden_layout_and_multiple_brs():
    # RFC 5969 Sec 7.1.1: IPv4MaskLen(1) | 6rdPrefixLen(1) | 6rdPrefix(16) | BR(4)+
    body = wire.sixrd_option(8, 32, "2001:6d::", ["192.0.2.254", "198.51.100.2"])
    assert len(body) == 2 + 16 + 8
    assert body[0] == 8
    assert body[1] == 32
    assert body[2:18] == int(IPv6Address("2001:6d::")).to_bytes(16, "big")
    assert body[18:22] == IPv4Address("192.0.2.254").packed
    assert body[22:26] == IPv4Address("198.51.100.2").packed


@pytest.mark.parametrize(
    "masklen,plen,brs",
    [
        (0, 32, []),          # missing BR
        (-1, 32, ["192.0.2.1"]),
        (33, 32, ["192.0.2.1"]),
        (0, -1, ["192.0.2.1"]),
        (0, 129, ["192.0.2.1"]),
        (0, 100, ["192.0.2.1"]),  # 100 + 32 = 132 > 128
    ],
)
def test_sixrd_option_rejects_invalid_bounds(masklen, plen, brs):
    with pytest.raises(ValueError):
        wire.sixrd_option(masklen, plen, "2001:db8::", brs)


def test_sixrd_provision_is_reactive_and_filters_dhcp4_server_port():
    plugin = SixrdProvisionSpoof()
    assert plugin.reactive is True
    bpf = plugin.sniff_filter(_ctx(plugin))
    assert "udp" in bpf and "67" in bpf


def test_sixrd_discover_yields_offer_with_forged_opt212():
    plugin = SixrdProvisionSpoof()
    offer = _wire(plugin.respond(_ctx(plugin), _dhcp4_client(1, xid=0x11223344))[0])
    assert offer.haslayer(DHCP) and _dhcp4_opt(offer, "message-type") == 2
    assert offer[BOOTP].op == 2 and offer[BOOTP].xid == 0x11223344
    assert offer[BOOTP].yiaddr == "192.0.2.100"
    assert offer[BOOTP].siaddr == "192.0.2.254"
    assert offer[Ether].dst == CLIENT_MAC
    assert _dhcp4_opt(offer, wire.OPTION_6RD) == wire.sixrd_option(
        0, 32, "2001:db8:6000::", ["192.0.2.254"]
    )
    bytes(offer)


def test_sixrd_request_yields_ack_with_custom_parameters():
    plugin = SixrdProvisionSpoof()
    opts = _opts(
        plugin,
        **{
            "sixrd-br": "198.51.100.66",
            "sixrd-prefix": "2001:6d::",
            "sixrd-prefixlen": 32,
            "ipv4-masklen": 8,
            "offer": "198.51.100.50",
        },
    )
    ack = _wire(plugin.respond(_ctx(plugin, opts=opts), _dhcp4_client(3, xid=0x55667788))[0])
    assert _dhcp4_opt(ack, "message-type") == 5
    assert ack[BOOTP].yiaddr == "198.51.100.50"
    assert _dhcp4_opt(ack, wire.OPTION_6RD) == wire.sixrd_option(
        8, 32, "2001:6d::", ["198.51.100.66"]
    )


def test_sixrd_ignores_server_messages_non_dhcp_and_none():
    plugin = SixrdProvisionSpoof()
    ctx = _ctx(plugin)
    assert plugin.respond(ctx, _dhcp4_client(2)) == []   # DHCPOFFER
    assert plugin.respond(ctx, _dhcp4_client(5)) == []   # DHCPACK
    plain = _wire(
        Ether(src=CLIENT_MAC, dst=SRC_MAC)
        / IP(src="192.0.2.1", dst="192.0.2.254")
        / UDP(sport=1234, dport=67)
        / b"not dhcp"
    )
    assert plugin.respond(ctx, plain) == []
    assert plugin.respond(ctx, None) == []


def test_sixrd_dryrun_previews_and_sends_nothing(spy_send):
    plugin = SixrdProvisionSpoof()
    result = plugin.run(_ctx(plugin))
    assert result.packets_sent == 0 and result.packets_built == 1
    for pkt in result.packets:
        bytes(pkt)
    assert spy_send.total == 0


# ========================================================= shape / remediation guards

@pytest.mark.parametrize("cls", [DSLiteAFTRNameSpoof, MAPES46Spoof, SixrdProvisionSpoof])
def test_provision_plugins_validate_and_have_remediation(cls):
    cls.validate()                                             # reserved-name / shape compliance
    assert cls().remediation()
    assert cls.reactive is True
