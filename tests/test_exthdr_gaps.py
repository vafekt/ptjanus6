"""Correctness + safety tests for the transition/IPv6 coverage-gap exthdr modules.

Every assertion is byte/structure-level and every run is dry-run, so nothing ever
touches the wire - the ``spy_send`` fixture proves it (``.total == 0``) and each built
frame is serialized (``bytes(pkt)``) so a stray serialize-time send would be caught too.

What this locks in:

* srh-inject (proactive): one IPv6 packet carrying a Routing header of *type 4* (SRv6
  SRH, RFC 8754) whose ``addresses`` are the chosen SID list, ``segleft`` indexes the
  active SID (default = len-1), ``lastentry`` = len-1, and the active SID
  (``segments[segleft]``) rides in the IPv6 Destination Address. ``--segleft`` / ``--tag``
  plumb through; the frame survives a wire round-trip.
* flowlabel-covert (proactive): ``--data`` is packed MSB-first into a sequence of 20-bit
  IPv6 Flow Labels (RFC 6437), one packet per label; the original data bits are carried
  verbatim as the prefix of the reconstructed bitstream (the trailing bits are zero pad,
  so exact byte-length recovery needs out-of-band framing - not claimed here).
  ``--flowlabel`` sends one packet with an explicit hex label, masked to 20 bits.
"""
from __future__ import annotations

from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6, IPv6ExtHdrSegmentRouting
from scapy.layers.l2 import Ether

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
from ptjanus6.plugins.exthdr.flowlabel_covert import FLOW_LABEL_MASK, FlowLabelCovert
from ptjanus6.plugins.exthdr.srh_inject import SRHInject

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "2001:db8::66"
SRV6_ROUTING_TYPE = 4   # RFC 8754 Sec 2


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
    """Round-trip a frame through bytes, the way a forwarder/monitor reparses it."""
    return Ether(bytes(pkt))


# ============================================================= srh-inject (proactive)

def test_srh_is_type4_with_sidlist_and_active_in_da():
    plugin = SRHInject()
    frame = _wire(plugin.build(_ctx(plugin))[0])

    srh = frame.getlayer(IPv6ExtHdrSegmentRouting)
    assert srh is not None
    assert srh.type == SRV6_ROUTING_TYPE                       # SRv6 SRH, not RH0
    assert srh.addresses == ["2001:db8:a::1", "2001:db8:b::1"]  # the chosen SID list
    assert srh.segleft == 1                                     # default = len(segments) - 1
    assert srh.lastentry == 1                                   # len(segments) - 1

    # RFC 8754: the active SID (segments[segleft]) is the IPv6 Destination Address
    assert frame[IPv6].dst == srh.addresses[srh.segleft] == "2001:db8:b::1"
    assert frame[IPv6].src == SRC_IP
    assert frame.haslayer(ICMPv6EchoRequest)


def test_srh_segleft_and_tag_plumb_through():
    plugin = SRHInject()
    opts = _opts(plugin, segments="2001:db8::a,2001:db8::b,2001:db8::c",
                 segleft=0, tag=0x1234)
    frame = _wire(plugin.build(_ctx(plugin, opts=opts))[0])
    srh = frame.getlayer(IPv6ExtHdrSegmentRouting)
    assert srh.segleft == 0
    assert srh.lastentry == 2                                   # three segments
    assert srh.tag == 0x1234
    assert frame[IPv6].dst == "2001:db8::a"                     # segments[0] active


def test_srh_segleft_clamped_into_range():
    plugin = SRHInject()
    # a segleft past the list end is clamped to the last valid index (len-1)
    opts = _opts(plugin, segments="2001:db8::a,2001:db8::b", segleft=99)
    srh = _wire(plugin.build(_ctx(plugin, opts=opts))[0]).getlayer(IPv6ExtHdrSegmentRouting)
    assert srh.segleft == 1


def test_srh_single_segment_defaults_ok():
    plugin = SRHInject()
    opts = _opts(plugin, segments="2001:db8::1")
    srh = _wire(plugin.build(_ctx(plugin, opts=opts))[0]).getlayer(IPv6ExtHdrSegmentRouting)
    assert srh.addresses == ["2001:db8::1"]
    assert srh.segleft == 0 and srh.lastentry == 0


def test_srh_middle_segleft_puts_that_sid_in_da():
    # a non-endpoint segleft: the ACTIVE SID is the middle one, and it is the DA
    plugin = SRHInject()
    opts = _opts(plugin, segments="2001:db8::a,2001:db8::b,2001:db8::c", segleft=1)
    frame = _wire(plugin.build(_ctx(plugin, opts=opts))[0])
    srh = frame.getlayer(IPv6ExtHdrSegmentRouting)
    assert srh.segleft == 1
    assert frame[IPv6].dst == srh.addresses[1] == "2001:db8::b"


def test_srh_empty_segments_falls_back_to_target_host():
    plugin = SRHInject()
    opts = _opts(plugin, segments="  , ,, ")               # whitespace-only -> no segments
    ctx = _ctx(plugin, opts=opts, targets=["2001:db8:f00d::1"])
    frame = _wire(plugin.build(ctx)[0])
    srh = frame.getlayer(IPv6ExtHdrSegmentRouting)
    assert srh.addresses == ["2001:db8:f00d::1"]           # falls back to the --target host
    assert srh.segleft == 0 and srh.lastentry == 0
    assert frame[IPv6].dst == "2001:db8:f00d::1"


def test_srh_tag_plumbs_through_and_masks_to_16_bits():
    plugin = SRHInject()
    for val in (0x1234, 4660, 0x1FFFF):            # last one exceeds 16 bits -> masked
        srh = _wire(plugin.build(_ctx(plugin, opts=_opts(plugin, tag=val)))[0]) \
            .getlayer(IPv6ExtHdrSegmentRouting)
        assert srh.tag == (val & 0xFFFF)


def test_srh_dryrun_sends_nothing(spy_send):
    plugin = SRHInject()
    result = plugin.run(_ctx(plugin))
    assert result.packets_sent == 0
    assert result.packets_built == 1
    for pkt in result.packets:
        bytes(pkt)                                             # serializing must not leak a send
    assert spy_send.total == 0


def test_srh_has_remediation():
    assert SRHInject().remediation()


# ========================================================= flowlabel-covert (proactive)

def test_flowlabel_carries_data_bits_verbatim_in_20bit_labels():
    plugin = FlowLabelCovert()
    data = b"ptjanus6"                                         # 8 bytes = 64 bits
    pkts = plugin.build(_ctx(plugin, opts=_opts(plugin, data=data.decode())))
    labels = [_wire(p)[IPv6].fl for p in pkts]                 # read the ON-WIRE Flow Labels
    assert len(labels) == 4                                    # 64 bits -> four 20-bit groups
    for fl in labels:
        assert 0 <= fl <= FLOW_LABEL_MASK                      # each fits 20 bits

    # Independently reconstruct the bitstream FROM THE PACKETS (not from the encoder) and
    # confirm the original data bits are its leading prefix - the honest property: each
    # 20-bit group is carried verbatim; only the trailing zero-pad bits are not data.
    bitstring = 0
    for fl in labels:
        bitstring = (bitstring << 20) | fl
    total_bits = len(labels) * 20
    data_bits = bitstring >> (total_bits - len(data) * 8)
    assert data_bits == int.from_bytes(data, "big")

    # per-packet sequence number is set so a monitor can order the stream
    assert [_wire(p)[ICMPv6EchoRequest].seq for p in pkts] == [0, 1, 2, 3]


def test_flowlabel_explicit_single_packet_masked_to_20_bits():
    plugin = FlowLabelCovert()
    one = plugin.build(_ctx(plugin, opts=_opts(plugin, flowlabel="0xabcde")))
    assert len(one) == 1
    assert _wire(one[0])[IPv6].fl == 0xABCDE

    # a value wider than 20 bits is masked, never silently overflows the field
    big = plugin.build(_ctx(plugin, opts=_opts(plugin, flowlabel="0x1FFFFF")))
    assert _wire(big[0])[IPv6].fl == FLOW_LABEL_MASK           # 0xFFFFF


def test_flowlabel_dryrun_sends_nothing(spy_send):
    plugin = FlowLabelCovert()
    result = plugin.run(_ctx(plugin))
    assert result.packets_sent == 0
    assert result.packets_built == 4
    for pkt in result.packets:
        bytes(pkt)
    assert spy_send.total == 0


def test_flowlabel_has_remediation():
    assert FlowLabelCovert().remediation()
