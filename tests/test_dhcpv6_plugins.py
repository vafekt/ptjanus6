"""Correctness + safety tests for the whole ``dhcpv6`` attack category.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - the ``spy_send`` fixture proves it (``.total == 0``), and each
built/previewed frame is serialized (``bytes(pkt)``) so a stray serialize-time
Neighbor Solicitation would be caught too. The suite runs as a non-root user with no
network and must never send a packet.

What this locks in, per module (cross-checked against survey 2.4 and RFC 8415):

* rogue-server (reactive): sniff filter selects client->server (UDP dst 547); a Solicit
  yields exactly one *Advertise* (msgtype 2) and a Request/Renew yields a *Reply*
  (msgtype 7); the reply echoes the client's transaction id and ClientId DUID, carries a
  ServerId (DUID_LL), an IA_NA with an IAAddress, Preference 255 (RFC 8415 Sec 18.2.9 -
  immediate selection) and the rogue DNS server; transport is IPv6 our-LL -> client-LL,
  UDP 547 -> 546, Ether dst = client MAC. ``respond`` fires on nothing else (server
  message, plain UDP, ``None``). ``--dns`` / ``--offer`` / ``--preference`` plumb through.
  The whole chain survives a serialize + reparse round-trip (a real client would accept
  it).
* starvation (proactive): ``--num`` Solicits, each a DISTINCT random DUID_LL + IAID,
  carrying ClientId + IA_NA + Elapsed Time (so the server reserves a lease, not rejects
  it as malformed); client transport sport 546 / dport 547 / dst ff02::1:2 / hlim 1 /
  Ether dst = the All_DHCP multicast MAC.
"""
from __future__ import annotations

import random

import pytest
from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.layers.dhcp6 import (
    DHCP6_Advertise,
    DHCP6_Reply,
    DHCP6_Request,
    DHCP6_Solicit,
    DHCP6OptClientId,
    DHCP6OptDNSServers,
    DHCP6OptElapsedTime,
    DHCP6OptIAAddress,
    DHCP6OptIA_NA,
    DHCP6OptPref,
    DHCP6OptServerId,
    DUID_LL,
    DUID_LLT,
)

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
from ptjanus6.plugins.dhcpv6.rogue_server import RogueDHCPv6Server
from ptjanus6.plugins.dhcpv6.starvation import DHCPv6Starvation

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::dead:beef"
ALL_DHCP = "ff02::1:2"
ALL_DHCP_MAC = wire.ipv6_multicast_mac(ALL_DHCP)   # 33:33:00:01:00:02
CLIENT_MAC = "52:54:00:ab:cd:ef"
CLIENT_LL = "fe80::5054:ff:feab:cdef"

# DHCPv6 message type codes (RFC 8415 Sec 7.3).
MSG_SOLICIT = 1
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
    """Round-trip a frame through bytes, the way a sniffed packet reaches ``respond``."""
    return Ether(bytes(pkt))


def _client_solicit(trid=0x9F8E7D, *, duid=None, iaid=0x12345678, full=True):
    """A representative client Solicit as dhclient / systemd-networkd would send it."""
    duid = duid if duid is not None else DUID_LLT(lladdr=CLIENT_MAC, timeval=123456)
    sol = (Ether(src=CLIENT_MAC, dst=ALL_DHCP_MAC)
           / IPv6(src=CLIENT_LL, dst=ALL_DHCP, hlim=1)
           / UDP(sport=546, dport=547)
           / DHCP6_Solicit(trid=trid)
           / DHCP6OptClientId(duid=duid)
           / DHCP6OptIA_NA(iaid=iaid, T1=0, T2=0))
    if full:
        sol /= DHCP6OptElapsedTime(elapsedtime=0)
    return _wire(sol)


def _client_request(trid=0x445566, *, msgcls=DHCP6_Request):
    req = (Ether(src=CLIENT_MAC, dst=SRC_MAC)
           / IPv6(src=CLIENT_LL, dst=SRC_IP)
           / UDP(sport=546, dport=547)
           / msgcls(trid=trid)
           / DHCP6OptClientId(duid=DUID_LL(lladdr=CLIENT_MAC))
           / DHCP6OptServerId(duid=DUID_LL(lladdr=SRC_MAC))
           / DHCP6OptIA_NA(iaid=0x11223344))
    return _wire(req)


# =========================================================== rogue-server (reactive)

def test_rogue_is_reactive_and_filters_client_to_server():
    plugin = RogueDHCPv6Server()
    assert plugin.reactive is True
    bpf = plugin.sniff_filter(_ctx(plugin))
    # client -> server messages (Solicit / Request / Renew) land on UDP dst port 547
    assert "udp" in bpf and "547" in bpf


def test_rogue_solicit_yields_one_advertise_with_pref255_and_rogue_dns():
    plugin = RogueDHCPv6Server()
    ctx = _ctx(plugin)
    replies = plugin.respond(ctx, _client_solicit())
    assert len(replies) == 1                              # exactly one Advertise
    adv = _wire(replies[0])                               # a real client reparses the wire

    # Advertise, not Reply
    assert adv.haslayer(DHCP6_Advertise)
    assert adv.getlayer(DHCP6_Advertise).msgtype == MSG_ADVERTISE
    assert not adv.haslayer(DHCP6_Reply)

    # echoes the client's transaction id and ClientId DUID (here a DUID-LLT)
    assert adv.getlayer(DHCP6_Advertise).trid == 0x9F8E7D
    assert adv.haslayer(DHCP6OptClientId)
    assert isinstance(adv[DHCP6OptClientId].duid, DUID_LLT)
    assert adv[DHCP6OptClientId].duid.lladdr == CLIENT_MAC

    # mandatory server options (RFC 8415 Sec 16.3): ServerId + an IA_NA with an address
    assert adv.haslayer(DHCP6OptServerId)
    assert isinstance(adv[DHCP6OptServerId].duid, DUID_LL)
    assert adv[DHCP6OptServerId].duid.lladdr == SRC_MAC
    assert adv.haslayer(DHCP6OptIA_NA)
    assert adv[DHCP6OptIA_NA].iaid == 0x12345678          # echoes the client's IAID
    assert adv.haslayer(DHCP6OptIAAddress)
    assert adv[DHCP6OptIAAddress].addr == "2001:db8:dead::1000"
    # lifetimes must be internally consistent or the client discards the address
    assert adv[DHCP6OptIAAddress].preflft <= adv[DHCP6OptIAAddress].validlft

    # Preference 255 -> client proceeds to Request immediately (RFC 8415 Sec 18.2.9)
    assert adv.haslayer(DHCP6OptPref)
    assert adv[DHCP6OptPref].prefval == 255

    # the rogue DNS server (the actual MITM payload)
    assert adv.haslayer(DHCP6OptDNSServers)
    assert "2001:db8:dead::53" in adv[DHCP6OptDNSServers].dnsservers

    # transport: our LL -> client LL, UDP 547 -> 546, Ether dst = client MAC
    assert adv[IPv6].src == SRC_IP
    assert adv[IPv6].dst == CLIENT_LL
    assert adv[UDP].sport == 547
    assert adv[UDP].dport == 546
    assert adv[Ether].dst == CLIENT_MAC


@pytest.mark.parametrize("msgcls", [DHCP6_Request, pytest.param("Renew")])
def test_rogue_request_and_renew_yield_a_reply(msgcls):
    # Renew is pulled in lazily so we can parametrize it by name without a hard import.
    if msgcls == "Renew":
        from scapy.layers.dhcp6 import DHCP6_Renew
        msgcls = DHCP6_Renew
    plugin = RogueDHCPv6Server()
    replies = plugin.respond(_ctx(plugin), _client_request(trid=0x778899, msgcls=msgcls))
    assert len(replies) == 1
    rep = _wire(replies[0])
    assert rep.haslayer(DHCP6_Reply)
    assert rep.getlayer(DHCP6_Reply).msgtype == MSG_REPLY
    assert not rep.haslayer(DHCP6_Advertise)              # a Request/Renew -> Reply, not Advertise
    assert rep.getlayer(DHCP6_Reply).trid == 0x778899     # transaction id echoed
    assert rep.haslayer(DHCP6OptServerId)                 # Reply MUST carry a ServerId
    assert rep.haslayer(DHCP6OptIAAddress)                # ... and the leased address
    assert rep[UDP].sport == 547 and rep[UDP].dport == 546


def test_rogue_ignores_server_message_plain_udp_and_none():
    plugin = RogueDHCPv6Server()
    ctx = _ctx(plugin)

    # a DHCPv6 *server* message (Advertise, 547 -> 546) must not be answered
    server_msg = _wire(Ether(src="02:00:00:00:00:cc", dst=CLIENT_MAC)
                        / IPv6(src="fe80::cc", dst=CLIENT_LL)
                        / UDP(sport=547, dport=546)
                        / DHCP6_Advertise(trid=1)
                        / DHCP6OptServerId(duid=DUID_LL(lladdr="02:00:00:00:00:cc")))
    assert plugin.respond(ctx, server_msg) == []

    # unrelated UDP (no DHCPv6 layer) must not be answered
    plain = _wire(Ether(src=CLIENT_MAC, dst=SRC_MAC)
                  / IPv6(src=CLIENT_LL, dst=SRC_IP)
                  / UDP(sport=1234, dport=547) / b"not dhcp")
    assert plugin.respond(ctx, plain) == []

    # a missing trigger is a no-op, never a crash
    assert plugin.respond(ctx, None) == []


def test_rogue_dns_offer_and_preference_plumb_through():
    plugin = RogueDHCPv6Server()
    ctx = _ctx(plugin, opts=_opts(plugin, dns="2001:4860:4860::8888",
                                  offer="2001:db8::abcd", preference=77))
    adv = _wire(plugin.respond(ctx, _client_solicit())[0])
    assert "2001:4860:4860::8888" in adv[DHCP6OptDNSServers].dnsservers
    assert adv[DHCP6OptIAAddress].addr == "2001:db8::abcd"
    assert adv[DHCP6OptPref].prefval == 77


def test_rogue_synthetic_trigger_is_a_valid_solicit():
    plugin = RogueDHCPv6Server()
    trig = plugin.synthetic_trigger(_ctx(plugin))
    assert trig.haslayer(DHCP6_Solicit)
    assert trig.getlayer(DHCP6_Solicit).msgtype == MSG_SOLICIT
    assert trig.haslayer(DHCP6OptClientId)
    assert trig[IPv6].dst == ALL_DHCP
    assert trig[UDP].sport == 546 and trig[UDP].dport == 547
    # survives a wire round-trip and still drives exactly one Advertise preview
    assert len(plugin.respond(_ctx(plugin), _wire(trig))) == 1


def test_rogue_dryrun_previews_one_advertise_and_sends_nothing(spy_send):
    plugin = RogueDHCPv6Server()
    result = plugin.run(_ctx(plugin))
    assert result.packets_sent == 0
    assert result.packets_built == 1                      # one Advertise, from synthetic_trigger()
    adv = result.packets[0]
    assert adv.getlayer(DHCP6_Advertise).msgtype == MSG_ADVERTISE
    assert adv[DHCP6OptPref].prefval == 255
    for pkt in result.packets:
        bytes(pkt)                                        # serializing must not emit a stray NS
    assert spy_send.total == 0


# ================================================================ starvation (proactive)

def test_starvation_num_honored_with_distinct_duids_and_iaids():
    random.seed(20240401)
    plugin = DHCPv6Starvation()
    num = 64
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, num=num)))
    assert len(pkts) == num                               # --num honored

    duids = [p[DHCP6OptClientId].duid.lladdr for p in pkts]
    iaids = [p[DHCP6OptIA_NA].iaid for p in pkts]
    assert len(set(duids)) == num                         # a DISTINCT identity per Solicit
    assert len(set(iaids)) == num                         # ... and a distinct IAID

    for p in pkts:
        # each Solicit carries the options the server needs to reserve a lease
        assert p.getlayer(DHCP6_Solicit).msgtype == MSG_SOLICIT
        assert p.haslayer(DHCP6OptClientId)
        assert isinstance(p[DHCP6OptClientId].duid, DUID_LL)
        assert p.haslayer(DHCP6OptIA_NA)
        assert p.haslayer(DHCP6OptElapsedTime)            # Solicit MUST include Elapsed Time
        # the spoofed L2 source matches the identity advertised in the DUID
        assert p[Ether].src == p[DHCP6OptClientId].duid.lladdr
        # client transport to the All_DHCP multicast
        assert p[UDP].sport == 546
        assert p[UDP].dport == 547
        assert p[IPv6].dst == ALL_DHCP
        assert p[IPv6].hlim == 1                          # link-local multicast scope
        assert p[Ether].dst == ALL_DHCP_MAC               # 33:33:00:01:00:02


def test_starvation_num_defaults_to_at_least_one():
    plugin = DHCPv6Starvation()
    # num floored at 1 even if asked for 0 / negative
    assert len(plugin.build(_ctx(plugin, opts=_opts(plugin, num=0)))) == 1


def test_starvation_dryrun_sends_nothing(spy_send):
    random.seed(20240402)
    plugin = DHCPv6Starvation()
    result = plugin.run(_ctx(plugin, opts=_opts(plugin, num=8)))
    assert result.packets_sent == 0
    assert result.packets_built == 8
    for pkt in result.packets:
        bytes(pkt)                                        # serialize the frames too, catch any leak
    assert spy_send.total == 0


# ======================================================= category-wide no-send guarantee

def test_both_plugins_have_remediation():
    assert RogueDHCPv6Server().remediation()
    assert DHCPv6Starvation().remediation()
