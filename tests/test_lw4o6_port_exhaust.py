"""Offline oracle for lw4o6 subscriber source-port exhaustion (lw4o6-port-exhaust).

Decides the structural property with NO live target (3-reviewer rule, bucket
BUILD-STIMULUS-ONLY-NOW): the stimulus is a set of 4in6 softwire flows to the lwAFTR whose
inner IPv4 source is the bound address and whose inner source ports are all distinct and all
inside the subscriber's SINGLE PSID port set (RFC 7596 Sec 5.1 / RFC 7597 App. B). That
confinement is the precondition that makes exhaustion feasible.

What this does NOT prove: that the lwAFTR/lwB4 actually runs out of ports and denies a new
connection. That is the live consequence to measure on the testbed; efficacy stays
evidence_ceiling=not-provable-here. Every run is dry-run and serialized; nothing touches the
wire.
"""
from __future__ import annotations

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
import pytest

from ptjanus6.core.context import AttackContext, RunMode
from ptjanus6.core import wire
from ptjanus6.plugins.lw4o6.port_exhaust import Lw4o6PortExhaust

SOFTWIRE_NH = 4   # outer IPv6 Next-Header for IPv4-in-IPv6 encapsulation


def _opts(plugin, **over):
    o = {x.name: x.default for x in plugin.options()}
    o.update(over)
    return o


def _ctx(plugin, **over):
    return AttackContext(mode=RunMode.DRYRUN, opts=_opts(plugin, **over),
                         interface="lo", src_mac="02:aa:bb:cc:dd:ee", src_ip="fe80::1")


def _frames(plugin, **over):
    return [Ether(bytes(f)) for f in plugin.build(_ctx(plugin, **over))]


@pytest.fixture
def plugin():
    return Lw4o6PortExhaust()


def test_outer_is_4in6_softwire_to_the_lwaftr(plugin):
    fr = _frames(plugin, aftr="2001:db8:a::1", b4="2001:db8:b4::2")[0]
    assert fr.haslayer(IPv6) and fr[IPv6].dst == "2001:db8:a::1"
    assert fr[IPv6].src == "2001:db8:b4::2"
    assert fr[IPv6].nh == SOFTWIRE_NH, "outer must be a 4in6 softwire (Next-Header 4)"
    assert fr.haslayer(IP), "must encapsulate an inner IPv4 packet"


def test_inner_source_is_the_bound_ipv4(plugin):
    fr = _frames(plugin, **{"ce-v4": "203.0.113.9"})[0]
    assert fr[IP].src == "203.0.113.9"


def test_ports_are_distinct_and_confined_to_the_single_psid_set(plugin):
    plen, off, psid = 8, 6, 5
    frames = _frames(plugin, **{"psid": psid, "psid-len": plen, "psid-offset": off, "num": 64})
    ports = [fr[TCP].sport for fr in frames]
    assert len(ports) == 64
    assert len(set(ports)) == 64, "exhaustion flows must use distinct source ports"
    for sp in ports:
        assert wire.map_psid_of_port(sp, plen, off) == psid, (
            f"port {sp} is outside the subscriber's PSID {psid} set - not a legitimate "
            f"source port for this binding (RFC 7596 Sec 5.1)"
        )


def test_num_requested_flows_are_produced(plugin):
    assert len(_frames(plugin, num=16)) == 16
    assert len(_frames(plugin, num=1)) == 1


def test_exhaustion_cannot_exceed_the_port_set_size(plugin):
    # A PSID set has a bounded number of ports; asking for more yields at most the set size,
    # never fabricated/out-of-set ports. For psid-len 8, offset 6: m=2 -> 4 ports per range,
    # ranges i=1..(2^6-1)=63 -> 252 ports max.
    plen, off = 8, 6
    frames = _frames(plugin, **{"psid-len": plen, "psid-offset": off, "num": 100000})
    ports = {fr[TCP].sport for fr in frames}
    assert len(ports) == len(frames), "no duplicate ports emitted"
    assert len(ports) <= 252, f"emitted {len(ports)} ports, exceeds the PSID set size"
    for sp in ports:
        assert wire.map_psid_of_port(sp, plen, off) == 5


def test_udp_mode(plugin):
    fr = _frames(plugin, proto="udp")[0]
    assert fr.haslayer(UDP) and not fr.haslayer(TCP)


def test_dry_run_sends_nothing(plugin, spy_send):
    for f in plugin.build(_ctx(plugin)):
        bytes(f)
    assert spy_send.total == 0
