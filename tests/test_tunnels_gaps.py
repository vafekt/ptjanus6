"""Correctness + safety tests for the tunnels coverage-gap module (ISATAP, RFC 5214).

Every assertion is byte/structure-level and every run is dry-run (``spy_send`` proves
``.total == 0``). Locks in: the ISATAP link-local interface identifier per RFC 5214 Sec
6.1 ([0000|0200]:5EFE:<IPv4>), the protocol-41 IPv6-in-IPv4 encapsulation, and a rogue RA
carrying the attacker as router + a rogue PrefixInfo.
"""
from __future__ import annotations

from scapy.layers.inet import IP
from scapy.layers.inet6 import ICMPv6ND_RA, ICMPv6NDOptPrefixInfo, IPv6
from scapy.layers.l2 import Ether

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
from ptjanus6.plugins.tunnels.isatap_spoof import ISATAPSpoof

SRC_MAC = "02:aa:bb:cc:dd:ee"
PROTO_IPV6 = 41   # IANA IP protocol number for IPv6 encapsulation


def _opts(plugin, **over):
    o = {x.name: x.default for x in plugin.options()}
    o.update(over)
    return o


def _ctx(plugin=None, *, mode=RunMode.DRYRUN, opts=None, **kw):
    kw.setdefault("interface", "lo")
    kw.setdefault("src_mac", SRC_MAC)
    kw.setdefault("src_ip", "fe80::66")
    if opts is None:
        opts = _opts(plugin) if plugin is not None else {}
    return AttackContext(mode=mode, opts=opts, **kw)


def _wire(pkt):
    return Ether(bytes(pkt))


# ============================================================= isatap-spoof (proactive)

def test_isatap_lladdr_rfc5214_iid():
    # RFC 5214 Sec 6.1: IID = [0000:5EFE | 0200:5EFE]:<IPv4>; 192.0.2.2 = 0xc0000202
    assert ISATAPSpoof._isatap_lladdr("192.0.2.2") == "fe80::5efe:c000:202"
    # public-IPv4 form sets the 0200 prefix (u-bit); 203.0.113.9 = 0xcb007109
    assert ISATAPSpoof._isatap_lladdr("203.0.113.9", public=True) == "fe80::200:5efe:cb00:7109"


def test_isatap_lladdr_auto_ubit_from_address_range():
    # RFC 5214 Sec 6.1: u-bit (0200 form) set for a globally-unique IPv4, cleared otherwise.
    # With `public` unspecified the form is derived from the address range.
    assert ISATAPSpoof._isatap_lladdr("8.8.8.8") == "fe80::200:5efe:808:808"   # global -> 0200
    assert ISATAPSpoof._isatap_lladdr("10.0.0.1") == "fe80::5efe:a00:1"        # private -> 0000
    # explicit override still wins over the derived value
    assert ISATAPSpoof._isatap_lladdr("10.0.0.1", public=True) == "fe80::200:5efe:a00:1"


def test_isatap_is_proto41_encapsulated_rogue_ra():
    plugin = ISATAPSpoof()
    frame = _wire(plugin.build(_ctx(plugin))[0])
    assert frame[IP].proto == PROTO_IPV6                       # IPv6-in-IPv4 (protocol 41)
    assert frame[IP].src == "203.0.113.9" and frame[IP].dst == "192.0.2.2"
    # inner ISATAP link-locals derived from the outer IPv4s (attacker -> victim)
    assert frame[IPv6].src == "fe80::5efe:cb00:7109"
    assert frame[IPv6].dst == "fe80::5efe:c000:202"
    assert frame[IPv6].hlim == 255                             # RFC 4861 RA hop limit
    ra = frame.getlayer(ICMPv6ND_RA)
    assert ra is not None and ra.routerlifetime == 1800 and ra.prf == 1   # high pref default
    pi = frame.getlayer(ICMPv6NDOptPrefixInfo)
    assert pi.prefix == "2001:db8:1515::" and pi.prefixlen == 64
    assert pi.L == 1 and pi.A == 1                             # on-link + autoconf


def test_isatap_prefix_lifetime_and_preference_plumb_through():
    plugin = ISATAPSpoof()
    opts = _opts(plugin, **{"isatap-prefix": "2001:db8:bad::/64"},
                 lifetime=600, preference="medium")
    frame = _wire(plugin.build(_ctx(plugin, opts=opts))[0])
    ra = frame.getlayer(ICMPv6ND_RA)
    pi = frame.getlayer(ICMPv6NDOptPrefixInfo)
    assert ra.routerlifetime == 600 and ra.prf == 0            # medium
    assert pi.prefix == "2001:db8:bad::" and pi.validlifetime == 600


def test_isatap_public_flag_changes_iid_form():
    plugin = ISATAPSpoof()
    frame = _wire(plugin.build(_ctx(plugin, opts=_opts(plugin, public=True)))[0])
    assert frame[IPv6].src == "fe80::200:5efe:cb00:7109"       # 0200:5efe form
    assert frame[IPv6].dst == "fe80::200:5efe:c000:202"


def test_isatap_inner_src_dst_override():
    plugin = ISATAPSpoof()
    opts = _opts(plugin, src="fe80::5efe:102:304", dst="fe80::5efe:506:708")
    frame = _wire(plugin.build(_ctx(plugin, opts=opts))[0])
    assert frame[IPv6].src == "fe80::5efe:102:304"
    assert frame[IPv6].dst == "fe80::5efe:506:708"


def test_isatap_dryrun_sends_nothing(spy_send):
    plugin = ISATAPSpoof()
    result = plugin.run(_ctx(plugin))
    assert result.packets_sent == 0
    assert result.packets_built == 1
    for pkt in result.packets:
        bytes(pkt)
    assert spy_send.total == 0


def test_isatap_has_remediation():
    assert ISATAPSpoof().remediation()
