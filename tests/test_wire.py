"""wire.py building blocks: fragmentation (C3), multicast MAC mapping, L2 header
resolution, and the no-implicit-NS safety config (I5)."""
import pytest
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest, IPv6ExtHdrFragment

from ptjanus6.core import wire


# --------------------------------------------------------------------------- C3
def test_fragment_chain_yields_multiple_fragments():
    """C3: the Fragment header is inserted BEFORE the payload, so a large packet is
    split into several fragments (the old bug appended it and produced one intact pkt)."""
    big = IPv6(src="2001:db8::1", dst="2001:db8::2") / ICMPv6EchoRequest(data=b"A" * 400)
    frags = wire.fragment_chain(big, fragsize=64)

    assert len(frags) > 1, "a 400-byte payload at fragsize 64 must split into many pieces"
    assert all(f.haslayer(IPv6ExtHdrFragment) for f in frags), (
        "every piece must carry a Fragment header"
    )
    # Fragment offsets must advance - proof they are genuine fragments, not copies.
    offsets = [f[IPv6ExtHdrFragment].offset for f in frags]
    assert offsets[0] == 0 and offsets[-1] > 0 and offsets == sorted(offsets)


def test_fragment_chain_small_packet_is_still_well_formed():
    small = IPv6(src="2001:db8::1", dst="2001:db8::2") / ICMPv6EchoRequest(data=b"A" * 4)
    frags = wire.fragment_chain(small, fragsize=1280)
    assert len(frags) >= 1
    assert all(f.haslayer(IPv6ExtHdrFragment) for f in frags)


def test_fragment_chain_preserves_existing_fragment_header():
    pre = (IPv6(src="2001:db8::1", dst="2001:db8::2")
           / IPv6ExtHdrFragment() / ICMPv6EchoRequest(data=b"B" * 200))
    frags = wire.fragment_chain(pre, fragsize=64)
    assert len(frags) > 1


# --------------------------------------------------------------------------- multicast MAC
@pytest.mark.parametrize("addr,expected", [
    ("ff02::1", "33:33:00:00:00:01"),          # all-nodes
    ("ff02::2", "33:33:00:00:00:02"),          # all-routers
    ("ff02::1:ff00:0001", "33:33:ff:00:00:01"),  # solicited-node (RFC 2464 low 32 bits)
    ("ff02::fb", "33:33:00:00:00:fb"),
])
def test_ipv6_multicast_mac_known_vectors(addr, expected):
    assert wire.ipv6_multicast_mac(addr) == expected


# --------------------------------------------------------------------------- ether_for
def test_ether_for_multicast_maps_to_3333():
    eth = wire.ether_for(wire.ALL_NODES, "02:00:00:00:00:01")
    assert eth.dst == "33:33:00:00:00:01"
    assert eth.src == "02:00:00:00:00:01"


def test_ether_for_unicast_uses_explicit_dst():
    eth = wire.ether_for("2001:db8::2", "02:00:00:00:00:01", dst_mac="aa:bb:cc:dd:ee:ff")
    assert eth.dst == "aa:bb:cc:dd:ee:ff"


def test_ether_for_unicast_without_dst_raises():
    """Unicast with no dst_mac: ether_for FAILS CLOSED (raises ValueError). A frame left
    with an unresolved dst would serialize/send/pcap as broadcast ff:ff:ff:ff:ff:ff, so the
    plugin must resolve the MAC via wire.peer_mac(...) first; scapy must never auto-NS here."""
    with pytest.raises(ValueError):
        wire.ether_for("2001:db8::2", "02:00:00:00:00:01")


# --------------------------------------------------------------------------- I5 config
def test_raise_no_dst_mac_is_enabled():
    """I5: importing wire sets conf.raise_no_dst_mac so scapy raises rather than silently
    emitting a Neighbor Solicitation to resolve an unset dst at send time."""
    from scapy.config import conf
    assert conf.raise_no_dst_mac is True
