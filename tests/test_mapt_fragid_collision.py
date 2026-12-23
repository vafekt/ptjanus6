"""Offline oracle for the MAP-T cross-CE fragment-id collision (mapt-fragid-collision).

Decides the attack-DEFINING property deterministically with NO live target (3-reviewer
build-now rule): the forged first-fragment's IPv6 source MAP address decodes to the
ATTACKER's PSID (RFC 7597 Sec 5.2), while its Fragment-header Identification carries bits
inside the VICTIM's port-set range (RFC 7599 Sec 10.3 / RFC 7597 App. B) and differs from the
attacker's own range. That mismatch is exactly the id a conformant MAP-T CE must NOT emit for
another CE, so producing it is the attack.

This proves the collision is CONSTRUCTED, not that a real BR/host mis-reassembles - that is a
live consequence, so efficacy stays evidence_ceiling=not-provable-here. Every run is dry-run
and serialized; nothing touches the wire.
"""
from __future__ import annotations

from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.layers.l2 import Ether
import pytest

from ptjanus6.core.context import AttackContext, RunMode
from ptjanus6.core import wire
from ptjanus6.plugins.mapt.fragid_collision import MaptFragidCollision


def _opts(plugin, **over):
    o = {x.name: x.default for x in plugin.options()}
    o.update(over)
    return o


def _ctx(plugin, **over):
    return AttackContext(mode=RunMode.DRYRUN, opts=_opts(plugin, **over),
                         interface="lo", src_mac="02:aa:bb:cc:dd:ee", src_ip="fe80::1")


def _wire(pkt):
    return Ether(bytes(pkt))


@pytest.fixture
def plugin():
    return MaptFragidCollision()


def test_is_translated_native_ipv6_not_encapsulated(plugin):
    # MAP-T is translation: the on-wire packet is native IPv6 with a Fragment header and a
    # transport, NOT a 4in6-encapsulated inner IP packet (that would be MAP-E).
    fr = _wire(plugin.build(_ctx(plugin))[0])
    assert fr.haslayer(IPv6) and fr.haslayer(IPv6ExtHdrFragment) and fr.haslayer(UDP)
    from scapy.layers.inet import IP
    assert not fr.haslayer(IP), "MAP-T packet must not carry an encapsulated inner IPv4"


def test_source_encodes_attacker_fragid_encodes_victim(plugin):
    plen, off = 8, 6
    fr = _wire(plugin.build(_ctx(plugin, **{"psid": 5, "victim-psid": 6,
                                            "psid-len": plen, "psid-offset": off}))[0])
    ipv4, attacker_psid = wire.map_decode_ce(fr[IPv6].src)
    assert attacker_psid == 5, "source MAP address must encode the attacker's own PSID"
    frag_id = fr[IPv6ExtHdrFragment].id & 0xFFFF
    id_psid = wire.map_psid_of_port(frag_id, plen, off)
    # the attack: the id sits in the victim's port-set range, not the attacker's
    assert id_psid == 6, "fragment-id must encode the victim PSID's range (RFC 7599 10.3)"
    assert id_psid != attacker_psid, "no collision if id stays in the attacker's own range"


def test_is_first_fragment_of_a_fragmented_datagram(plugin):
    fr = _wire(plugin.build(_ctx(plugin))[0])
    fh = fr[IPv6ExtHdrFragment]
    assert fh.offset == 0 and fh.m == 1, "must be the first fragment (offset 0, More=1)"


def test_shared_ipv4_between_attacker_and_victim(plugin):
    # both CEs share one IPv4 (the precondition for the collision); the source encodes it.
    fr = _wire(plugin.build(_ctx(plugin, **{"ce-v4": "203.0.113.9"}))[0])
    ipv4, _ = wire.map_decode_ce(fr[IPv6].src)
    assert ipv4 == "203.0.113.9"


def test_collision_holds_across_psid_params(plugin):
    for plen, off, a, v in [(8, 6, 1, 2), (6, 4, 3, 10), (4, 8, 2, 7)]:
        fr = _wire(plugin.build(_ctx(plugin, **{"psid": a, "victim-psid": v,
                                                "psid-len": plen, "psid-offset": off}))[0])
        _, ap = wire.map_decode_ce(fr[IPv6].src)
        idp = wire.map_psid_of_port(fr[IPv6ExtHdrFragment].id & 0xFFFF, plen, off)
        assert ap == a and idp == v and idp != ap, f"params plen={plen} off={off}: no collision"


def test_dry_run_sends_nothing(plugin, spy_send):
    bytes(plugin.build(_ctx(plugin))[0])
    assert spy_send.total == 0
