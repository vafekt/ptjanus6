"""Shared scapy helpers reused across plugins: source identity, L2 send, and the
IPv6 building blocks (multicast MAC mapping, extension-header chains, fragmentation)
that the harder modules need. Keeping these in one place is what lets a new plugin be
a few lines of intent rather than a pile of packet plumbing.
"""
from __future__ import annotations

import logging

# Quiet scapy before it is imported anywhere else.
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.config import conf  # noqa: E402
from scapy.all import Ether, get_if_hwaddr, sendp  # noqa: E402
from scapy.layers.inet6 import (  # noqa: E402
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
)

ALL_NODES = "ff02::1"
ALL_ROUTERS = "ff02::2"
PLACEHOLDER_MAC = "02:00:00:00:00:01"       # our source MAC when there is no interface
PLACEHOLDER_PEER_MAC = "02:00:00:00:00:fe"  # obviously-synthetic dst MAC for dry-run preview


def unspecified_solicited_node(ipv6_addr: str) -> str:
    """Return the solicited-node multicast address ff02::1:ffXX:XXXX for an address."""
    from ipaddress import IPv6Address

    low24 = IPv6Address(ipv6_addr).packed[-3:]
    return "ff02::1:ff" + f"{low24[0]:02x}:{low24[1]:02x}{low24[2]:02x}"

# Never auto-resolve an unset destination MAC by emitting a Neighbor Solicitation at
# serialize/send time: that would put a packet on the wire during a supposed dry-run.
# Plugins must set the destination MAC explicitly (or call resolve_mac6 in attack mode).
conf.raise_no_dst_mac = True


def get_src_mac(interface: str) -> str:
    """Return the interface's hardware address."""
    return get_if_hwaddr(interface)


def get_link_local(interface: str) -> str | None:
    """Return the interface's IPv6 link-local address, if any."""
    try:
        import netifaces

        for entry in netifaces.ifaddresses(interface).get(netifaces.AF_INET6, []):
            addr = entry.get("addr", "").split("%")[0]
            if addr.lower().startswith("fe80"):
                return addr
    except Exception:
        pass
    return None


_MAC_RE = r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$"


def validate_interface(interface: str) -> tuple[bool, list[str]]:
    """Return ``(exists, available_interfaces)`` using ``netifaces``."""
    try:
        import netifaces

        ifaces = list(netifaces.interfaces())
        return (interface in ifaces, ifaces)
    except Exception:
        return (True, [])


def interface_is_up(interface: str) -> bool | None:
    """Check whether ``interface`` is administratively UP via ``ip link show``.

    Returns True if UP, False if DOWN, or None when the check cannot be run.
    """
    import subprocess

    try:
        res = subprocess.run(
            ["ip", "link", "show", interface],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode != 0:
            return None
        out = res.stdout
        if "state DOWN" in out and "<" in out:
            flags = out.split("<", 1)[1].split(">", 1)[0].split(",")
            if "UP" not in flags:
                return False
        return True
    except Exception:
        return None


def is_valid_mac(mac: str) -> bool:
    """True if ``mac`` is a colon-separated 6-octet Ethernet MAC address."""
    import re

    return bool(re.match(_MAC_RE, mac or ""))


def is_valid_ip(addr: str) -> bool:
    """True if ``addr`` is a syntactically valid IPv4 or IPv6 address."""
    from ipaddress import ip_address

    try:
        ip_address(addr)
        return True
    except ValueError:
        return False


def ipv6_multicast_mac(ipv6_addr: str) -> str:
    """Map an IPv6 multicast address to its 33:33:xx:xx:xx:xx Ethernet address (RFC 2464)."""
    from ipaddress import IPv6Address

    packed = IPv6Address(ipv6_addr).packed
    return "33:33:" + ":".join(f"{b:02x}" for b in packed[-4:])


def resolve_mac6(ipv6_addr: str, interface: str) -> str | None:
    """Resolve a unicast IPv6 address to a MAC via Neighbor Discovery (attack mode only).

    This DOES put NS packets on the wire, so it is never called implicitly - a plugin
    calls it explicitly when it genuinely needs to resolve a live neighbour.
    """
    from scapy.layers.inet6 import getmacbyip6

    try:
        return getmacbyip6(ipv6_addr, chainCC=1)
    except Exception:
        return None


def peer_mac(ipv6_addr: str, interface: str, *, sending: bool,
             explicit: str | None = None) -> str:
    """Resolve the L2 MAC for a (possibly unicast) IPv6 peer, dry-run-safe.

    Multicast maps deterministically; an explicit MAC is trusted; when actually
    sending we resolve a unicast peer via ND (and raise if that fails); in dry-run we
    return an obviously-synthetic placeholder so a preview/pcap never triggers an NS.
    """
    from ipaddress import IPv6Address

    if explicit:
        return explicit
    if IPv6Address(ipv6_addr).is_multicast:
        return ipv6_multicast_mac(ipv6_addr)
    if sending:
        mac = resolve_mac6(ipv6_addr, interface)
        if mac:
            return mac
        raise ValueError(
            f"could not resolve a MAC for {ipv6_addr}; pass an explicit peer MAC option"
        )
    return PLACEHOLDER_PEER_MAC


def peer_mac_v4(ipv4: str, interface: str, *, sending: bool, explicit: str | None = None) -> str:
    """Resolve the L2 MAC for an IPv4 next hop (for tunnel attacks with an IPv4 outer header).

    Mirrors :func:`peer_mac` but over ARP: an explicit MAC is trusted; when sending we ARP-
    resolve (and raise on failure); in dry-run we return the obvious placeholder so a
    preview/pcap never emits an ARP request.
    """
    if explicit:
        return explicit
    if sending:
        from scapy.layers.l2 import getmacbyip

        mac = getmacbyip(ipv4)
        if mac:
            return mac
        raise ValueError(f"could not ARP-resolve {ipv4}; pass an explicit dst MAC option")
    return PLACEHOLDER_PEER_MAC


def ether_for(dst_ipv6: str, src_mac: str, dst_mac: str | None = None) -> Ether:
    """Build the Ethernet header for an IPv6 destination.

    Multicast destinations map deterministically to a 33:33 MAC. For unicast, the plugin
    MUST pass a resolved ``dst_mac`` (from :func:`peer_mac`). Otherwise this refuses to
    build the frame: ``conf.raise_no_dst_mac`` only guards a *bare* ``Ether``, so a
    payload-bearing frame with an unresolved dst is silently serialized - and sent, and
    written to pcap - as broadcast ``ff:ff:ff:ff:ff:ff`` (which would turn a targeted
    unicast attack into a segment-wide broadcast on replay). Fail closed instead.
    """
    from ipaddress import IPv6Address

    if IPv6Address(dst_ipv6).is_multicast:
        return Ether(src=src_mac, dst=ipv6_multicast_mac(dst_ipv6))
    if dst_mac:
        return Ether(src=src_mac, dst=dst_mac)
    raise ValueError(
        f"ether_for({dst_ipv6!r}): no resolved destination MAC - resolve it with "
        "wire.peer_mac(...) before building the frame (refusing to emit an unresolved "
        "unicast frame that would serialize and replay as broadcast)."
    )


def sendp_l2(pkt, interface: str, *, verbose: bool = False) -> None:
    """Send a fully-formed L2 frame on the wire."""
    sendp(pkt, iface=interface, verbose=1 if verbose else 0)


# ----------------------------------------------------------------- transition helpers

def embed_ipv4(pref64: str, ipv4: str) -> str:
    """Embed an IPv4 address into a NAT64 prefix per RFC 6052 Sec 2.2.

    Supports all six RFC 6052 prefix lengths (``/32``, ``/40``, ``/48``, ``/56``, ``/64``,
    and ``/96``), preserving the reserved zero ``u`` octet at byte 8 for lengths != 96.
    Unsupported lengths raise ``ValueError``.
    """
    from ipaddress import IPv4Address, IPv6Address, IPv6Network

    net = IPv6Network(pref64, strict=False)
    plen = net.prefixlen
    if plen not in (32, 40, 48, 56, 64, 96):
        raise ValueError(
            f"embed_ipv4 supports RFC 6052 lengths /32, /40, /48, /56, /64, /96; got /{plen}"
        )
    pfx = net.network_address.packed
    v4 = IPv4Address(ipv4).packed
    buf = bytearray(16)
    if plen == 96:
        buf[:12] = pfx[:12]
        buf[12:16] = v4
    else:
        pbytes = plen // 8
        buf[:pbytes] = pfx[:pbytes]
        before_u = min(4, 8 - pbytes)
        buf[pbytes:pbytes + before_u] = v4[:before_u]
        # buf[8] remains 0x00 (RFC 6052 Sec 2.2 reserved u-octet)
        after_u = 4 - before_u
        if after_u:
            buf[9:9 + after_u] = v4[before_u:]
    return str(IPv6Address(bytes(buf)))


def random_host(prefix: str) -> str:
    """Return a random host address inside an IPv6 prefix (e.g. for source churn)."""
    import random
    from ipaddress import IPv6Address, IPv6Network

    net = IPv6Network(prefix, strict=False)
    return str(IPv6Address(int(net.network_address) | random.getrandbits(128 - net.prefixlen)))


def map_psid_port(psid: int, psid_len: int, psid_offset: int = 6, i: int = 1, j: int = 0) -> int:
    """Return a TCP/UDP port that belongs to a MAP PSID's port set (RFC 7597 App. B).

    A 16-bit port splits into ``[A high bits | PSID (k bits) | M low bits]`` with
    ``A = psid_offset`` and ``M = 16 - A - k``. Ports are valid for a PSID when their
    PSID-bits equal that PSID; ``i`` selects the port range (i>=1 skips the well-known
    range that holds system ports) and ``j`` selects within the contiguous block. A
    ``psid_len`` of 0 (a full IPv4 address, no sharing) means every port is in the set.
    """
    a = psid_offset
    if psid_len <= 0:
        # full IPv4 (no port sharing): every port is usable; i picks the block, j the offset
        port = (i << (16 - a)) | (j & ((1 << (16 - a)) - 1))
    else:
        m = 16 - a - psid_len
        if m < 0:
            raise ValueError("psid_offset + psid_len must not exceed 16")
        port = (i << (16 - a)) | ((psid & ((1 << psid_len) - 1)) << m) | (j & ((1 << m) - 1))
    if port > 0xFFFF:
        raise ValueError(
            f"port {port} exceeds 16 bits: range index i={i} is too large for "
            f"psid_offset={a} (valid i is 1..{(1 << a) - 1})"
        )
    return port


def map_psid_of_port(value: int, psid_len: int, psid_offset: int = 6) -> int:
    """Inverse of the PSID-bit placement in :func:`map_psid_port`: extract the PSID that a
    16-bit port OR IPv4 fragment-Identification value encodes (RFC 7597 App. B bit layout
    ``[A high | PSID (k) | M low]``). RFC 7599 Sec 10.3 has a MAP-T CE place its IPv4
    fragment-id inside its own port-set range using this same layout, so reading the PSID
    bits back out of a fragment-id tells you which CE a (translated) fragment claims to be
    from - the check a cross-CE frag-id-collision attack must defeat. ``psid_len`` 0 (no
    port sharing) encodes no PSID, so this returns 0."""
    if psid_len <= 0:
        return 0
    m = 16 - psid_offset - psid_len
    if m < 0:
        raise ValueError("psid_offset + psid_len must not exceed 16")
    return (value >> m) & ((1 << psid_len) - 1)


def map_ce_address(rule_prefix: str, ipv4: str, psid: int) -> str:
    """Build a MAP-E Customer-Edge IPv6 address whose interface identifier encodes the
    shared IPv4 and the Port-Set ID (RFC 7597 Sec 5.2).

    The MAP CE interface identifier (the low 64 bits) is laid out as
    ``| 0 (16 bits) | IPv4 address (32 bits) | PSID (16 bits) |`` so a Border Relay can
    read the IPv4 and PSID straight out of the source address and bind them to the
    encapsulated packet's IPv4 source + transport port. This places that IID in
    ``rule_prefix``'s low 64 bits, so a source forged this way actually *carries* the PSID
    it claims - which is what makes a real BR source<->PSID binding check (RFC 7597
    Sec 8.1) meaningful instead of a formality.
    """
    from ipaddress import IPv4Address, IPv6Address, IPv6Network

    net = IPv6Network(rule_prefix, strict=False)
    iid = (int(IPv4Address(ipv4)) << 16) | (psid & 0xFFFF)   # |0:16|IPv4:32|PSID:16|
    high = int(net.network_address) & (((1 << 64) - 1) << 64)
    return str(IPv6Address(high | iid))


def map_decode_ce(addr: str) -> "tuple[str, int]":
    """Inverse of :func:`map_ce_address`: recover ``(ipv4, psid)`` from a MAP CE address's
    RFC 7597 Sec 5.2 interface identifier (low 64 bits ``|0:16|IPv4:32|PSID:16|``). This is
    exactly what a faithful BR runs on the outer IPv6 source to bind it to the inner flow."""
    from ipaddress import IPv4Address, IPv6Address

    iid = int(IPv6Address(addr)) & ((1 << 64) - 1)
    ipv4 = str(IPv4Address((iid >> 16) & 0xFFFFFFFF))
    psid = iid & 0xFFFF
    return ipv4, psid


# ----------------------------------------------- DHCPv6 softwire provisioning options
# RFC 6334 (DS-Lite AFTR-Name) and RFC 7598 (MAP/lw4o6 S46 options). scapy 2.6.x ships
# none of these, so we encode the option bodies as raw TLVs and carry them in the generic
# ``DHCP6OptUnknown`` container. Building from raw bytes is deliberate: an attacker must be
# able to emit values a conformant DHCPv6 library never would (wrong BR, impossible PSID).

OPTION_AFTR_NAME = 64          # RFC 6334
OPTION_S46_RULE = 89           # RFC 7598 Sec 4.1
OPTION_S46_BR = 90             # RFC 7598 Sec 4.2
OPTION_S46_DMR = 91            # RFC 7598 Sec 4.3
OPTION_S46_V4V6BIND = 92       # RFC 7598 Sec 4.4
OPTION_S46_PORTPARAMS = 93     # RFC 7598 Sec 4.5
OPTION_S46_CONT_MAPE = 94      # RFC 7598 Sec 5.1
OPTION_S46_CONT_MAPT = 95      # RFC 7598 Sec 5.2
OPTION_S46_CONT_LW = 96        # RFC 7598 Sec 5.3
OPTION_V6_DNR = 144            # RFC 9463 Sec 4.1 (DHCPv6 Discovery of Network Resolvers)
DNR_RA_OPT_TYPE = 144          # RFC 9463 Sec 9.3 (IPv6 ND "Encrypted DNS Option"; a separate
                               # registry from the DHCPv6 code above, same assigned number)

S46_RULE_FLAG_FMR = 0x01       # Forwarding Mapping Rule bit (RFC 7598 Sec 4.1)

# RFC 9460 Sec 14.3 SvcParamKeys used by encrypted-DNS DNR (RFC 9463 / RFC 9461).
SVCB_KEY_ALPN = 1              # application-layer protocols: "dot", "h2", "h3", ...
SVCB_KEY_PORT = 3              # TCP/UDP port the resolver listens on
SVCB_KEY_DOHPATH = 7           # RFC 9461: DoH URI template


def _tlv(code: int, body: bytes) -> bytes:
    """One DHCPv6 option in wire form: ``option-code (2) | option-len (2) | body``."""
    import struct
    return struct.pack("!HH", code & 0xFFFF, len(body)) + body


def dhcp6_fqdn(name: str) -> bytes:
    """Encode a domain name as RFC 1035 length-prefixed labels (used by RFC 6334 opt 64
    and RFC 8415 FQDN options): ``aftr.example.net`` -> ``\\x04aftr\\x07example\\x03net\\x00``."""
    out = bytearray()
    for label in name.rstrip(".").split("."):
        if not label:
            b = b""
        else:
            try:
                # RFC 1035 labels are arbitrary octets; attackers legitimately want
                # hostnames with '_' etc., which the IDNA codec rejects. Pass plain
                # ASCII through verbatim and reserve IDNA for internationalized labels.
                b = label.encode("ascii")
            except UnicodeEncodeError:
                b = label.encode("idna")
        if len(b) > 63:
            raise ValueError(f"DNS label too long (>63): {label!r}")
        out += bytes([len(b)]) + b
    out += b"\x00"
    return bytes(out)


def aftr_name_option(name: str):
    """RFC 6334 OPTION_AFTR_NAME (64): the DS-Lite B4's tunnel endpoint (AFTR) FQDN. A
    rogue value here redirects the B4's softwire to an attacker-controlled AFTR."""
    from scapy.layers.dhcp6 import DHCP6OptUnknown
    return DHCP6OptUnknown(optcode=OPTION_AFTR_NAME, data=dhcp6_fqdn(name))


def svcb_params(alpn: "list[str] | None" = None, port: int | None = None,
                dohpath: str | None = None) -> bytes:
    """RFC 9460 Sec 2.1 SvcParams wire form: a sequence of ``key(2) | len(2) | value`` in
    STRICTLY ascending key order. Used by RFC 9463 DNR to describe the encrypted-DNS
    resolver (ALPN "dot"/"h2", port, DoH URI template per RFC 9461). Returns raw bytes
    (possibly empty)."""
    import struct
    params: list[tuple[int, bytes]] = []
    if alpn:
        # alpn value = sequence of length-prefixed (1 octet) protocol-id strings
        body = b"".join(bytes([len(p.encode())]) + p.encode() for p in alpn)
        params.append((SVCB_KEY_ALPN, body))
    if port is not None:
        params.append((SVCB_KEY_PORT, struct.pack("!H", port & 0xFFFF)))
    if dohpath is not None:
        params.append((SVCB_KEY_DOHPATH, dohpath.encode("utf-8")))
    params.sort(key=lambda kv: kv[0])   # RFC 9460: keys MUST be in ascending order
    return b"".join(struct.pack("!HH", k, len(v)) + v for k, v in params)


def dnr_v6_option(priority: int, adn: str, addrs: "list[str] | None" = None,
                  svcparams: bytes = b""):
    """RFC 9463 Sec 4.1 OPTION_V6_DNR (144): advertise an encrypted-DNS resolver via
    DHCPv6. Body: ``Service-Priority(2) | ADN-Len(2) | ADN(var) | [Addr-Len(2) |
    IPv6-Address(es) | SvcParams]``. The trailing addresses+SvcParams block is present
    only when ``addrs`` is given (RFC 9463 allows an ADN-only form). A forged DNR here
    points the client at an attacker-controlled DoT/DoH resolver (encrypted-DNS MITM)."""
    import struct
    from ipaddress import IPv6Address

    adn_wire = dhcp6_fqdn(adn)
    body = struct.pack("!HH", priority & 0xFFFF, len(adn_wire)) + adn_wire
    if addrs:
        addr_bytes = b"".join(int(IPv6Address(a)).to_bytes(16, "big") for a in addrs)
        body += struct.pack("!H", len(addr_bytes)) + addr_bytes + svcparams
    from scapy.layers.dhcp6 import DHCP6OptUnknown
    return DHCP6OptUnknown(optcode=OPTION_V6_DNR, data=body)


def dnr_ra_option(priority: int, lifetime: int, adn: str, addrs: "list[str] | None" = None,
                  svcparams: bytes = b""):
    """RFC 9463 Sec 6.1 DNR Option for Router Advertisements (ND option Type 144, Sec 9.3).
    Layout: ``Type(1) | Length(1, units of 8 octets incl. Type+Length) | Service-Priority(2) |
    Lifetime(4) | ADN-Len(2) | ADN(var) | [Addr-Len(2) | IPv6-Address(es) | SvcParams-Len(2) |
    SvcParams]`` padded with zeros to an 8-octet boundary. NOTE this differs from the DHCPv6
    option (Sec 4.1): it carries a 32-bit Lifetime and an explicit SvcParams-Length field. In
    ADN-only mode the Addr-Len/addresses/SvcParams-Len/SvcParams fields are omitted. A forged
    RA DNR steers a SLAAC-only client (no DHCPv6 needed) to an attacker's encrypted resolver."""
    import struct
    from ipaddress import IPv6Address
    from scapy.layers.inet6 import ICMPv6NDOptUnknown

    adn_wire = dhcp6_fqdn(adn)
    body = (struct.pack("!HIH", priority & 0xFFFF, lifetime & 0xFFFFFFFF, len(adn_wire))
            + adn_wire)
    if addrs:
        addr_bytes = b"".join(int(IPv6Address(a)).to_bytes(16, "big") for a in addrs)
        body += struct.pack("!H", len(addr_bytes)) + addr_bytes
        body += struct.pack("!H", len(svcparams)) + svcparams
    # Pad with zeros so Type(1) + Length(1) + body is a whole number of 8-octet units.
    total = 2 + len(body)
    body += b"\x00" * ((-total) % 8)
    length_units = (2 + len(body)) // 8
    return ICMPv6NDOptUnknown(type=DNR_RA_OPT_TYPE, len=length_units, data=body)


def _ipv6_prefix_bytes(prefix: str, plen: int) -> bytes:
    """The leading ``ceil(plen/8)`` octets of an IPv6 prefix (RFC 7598 packs prefixes to
    the octet boundary)."""
    from ipaddress import IPv6Network
    net = IPv6Network(prefix, strict=False)
    full = int(net.network_address).to_bytes(16, "big")
    return full[: (plen + 7) // 8]


def s46_portparams(psid: int, psid_len: int, offset: int = 6) -> bytes:
    """RFC 7598 Sec 4.5 OPTION_S46_PORTPARAMS: ``offset(1) | PSID-len(1) | PSID(2)``. The
    PSID is left-justified in the 16-bit field (its value occupies the high ``psid_len``
    bits), matching RFC 7597's port-set algebra."""
    import struct
    if not 0 <= psid_len <= 16:
        raise ValueError("psid_len must be 0..16")
    psid_field = (psid << (16 - psid_len)) & 0xFFFF if psid_len else 0
    body = struct.pack("!BBH", offset & 0xFF, psid_len & 0xFF, psid_field)
    return _tlv(OPTION_S46_PORTPARAMS, body)


def s46_rule(ipv4_prefix: str, ipv4_prefix_len: int, ipv6_prefix: str,
             ipv6_prefix_len: int, ea_len: int, *, fmr: bool = False,
             portparams: bytes | None = None) -> bytes:
    """RFC 7598 Sec 4.1 OPTION_S46_RULE (89): one Basic/Forwarding Mapping Rule.
    ``flags(1) | ea-len(1) | prefix4-len(1) | ipv4-prefix(4) | prefix6-len(1) |
    ipv6-prefix(var) | S46_PORTPARAMS``. This is the rule a CE derives its MAP address and
    port set from - forging it mis-provisions the victim CE."""
    import struct
    from ipaddress import IPv4Network
    v4 = int(IPv4Network(f"{ipv4_prefix}/{ipv4_prefix_len}", strict=False).network_address)
    flags = S46_RULE_FLAG_FMR if fmr else 0
    body = (struct.pack("!BBB", flags, ea_len & 0xFF, ipv4_prefix_len & 0xFF)
            + v4.to_bytes(4, "big")
            + bytes([ipv6_prefix_len & 0xFF])
            + _ipv6_prefix_bytes(ipv6_prefix, ipv6_prefix_len))
    if portparams:
        body += portparams
    return _tlv(OPTION_S46_RULE, body)


def s46_br(ipv6_addr: str) -> bytes:
    """RFC 7598 Sec 4.2 OPTION_S46_BR (90): the MAP-E/lw4o6 Border Relay address (16 octets).
    A forged BR here steers all of the CE's encapsulated IPv4 traffic to the attacker."""
    from ipaddress import IPv6Address
    return _tlv(OPTION_S46_BR, int(IPv6Address(ipv6_addr)).to_bytes(16, "big"))


def s46_dmr(ipv6_prefix: str, prefix_len: int) -> bytes:
    """RFC 7598 Sec 4.3 OPTION_S46_DMR (91): MAP-T Default Mapping Rule prefix,
    ``dmr-prefix6-len(1) | dmr-ipv6-prefix(var)``."""
    body = bytes([prefix_len & 0xFF]) + _ipv6_prefix_bytes(ipv6_prefix, prefix_len)
    return _tlv(OPTION_S46_DMR, body)


def s46_v4v6bind(ipv4_addr: str, ipv6_prefix: str, ipv6_prefix_len: int) -> bytes:
    """RFC 7598 Sec 4.4 OPTION_S46_V4V6BIND (92): lw4o6 IPv4-to-B4-IPv6 binding,
    ``ipv4-addr(4) | bindprefix6-len(1) | bind-ipv6-prefix(var)``."""
    from ipaddress import IPv4Address

    body = (
        IPv4Address(ipv4_addr).packed
        + bytes([ipv6_prefix_len & 0xFF])
        + _ipv6_prefix_bytes(ipv6_prefix, ipv6_prefix_len)
    )
    return _tlv(OPTION_S46_V4V6BIND, body)


def _s46_container(code: int, inner: "list[bytes]"):
    from scapy.layers.dhcp6 import DHCP6OptUnknown
    return DHCP6OptUnknown(optcode=code, data=b"".join(inner))


def s46_cont_mape(rules: "list[bytes]", brs: "list[bytes]"):
    """RFC 7598 Sec 5.1 OPTION_S46_CONT_MAPE (94): the MAP-E softwire container holding one
    or more S46_RULE options and the S46_BR option(s)."""
    return _s46_container(OPTION_S46_CONT_MAPE, list(rules) + list(brs))


def s46_cont_mapt(rules: "list[bytes]", dmr: bytes):
    """RFC 7598 Sec 5.2 OPTION_S46_CONT_MAPT (95): the MAP-T container (rules + DMR)."""
    return _s46_container(OPTION_S46_CONT_MAPT, list(rules) + [dmr])


def s46_cont_lw(brs: "list[bytes]", binds: "list[bytes]"):
    """RFC 7598 Sec 5.3 OPTION_S46_CONT_LW (96): the lw4o6 container (BR + v4v6 binds)."""
    return _s46_container(OPTION_S46_CONT_LW, list(brs) + list(binds))


OPTION_6RD = 212   # RFC 5969 (DHCPv4)


def sixrd_option(ipv4_masklen: int, sixrd_prefixlen: int, sixrd_prefix: str,
                 br_addresses: "list[str]") -> bytes:
    """RFC 5969 Sec 7.1.1 OPTION_6RD body (DHCPv4 option 212):
    ``IPv4MaskLen(1) | 6rdPrefixLen(1) | 6rdPrefix(16) | 6rdBRIPv4Address(4)+``.
    A 6rd CE builds its 6to4-style softwire from these, so a forged Border-Relay address
    (or 6rd prefix) here re-homes the CE's IPv6 egress to the attacker."""
    import struct
    from ipaddress import IPv4Address, IPv6Network

    if not 0 <= ipv4_masklen <= 32:
        raise ValueError("ipv4_masklen must be 0..32")
    if not 0 <= sixrd_prefixlen <= 128:
        raise ValueError("sixrd_prefixlen must be 0..128")
    if sixrd_prefixlen + (32 - ipv4_masklen) > 128:
        raise ValueError("6rd prefix + embedded IPv4 suffix exceeds 128 bits")
    if not br_addresses:
        raise ValueError("OPTION_6RD requires at least one Border Relay IPv4 address")
    pfx = int(IPv6Network(sixrd_prefix, strict=False).network_address).to_bytes(16, "big")
    body = struct.pack("!BB", ipv4_masklen & 0xFF, sixrd_prefixlen & 0xFF) + pfx
    for br in br_addresses:
        body += IPv4Address(br).packed
    return body


# --------------------------------------------------------------------------- EH chains

def hop_by_hop(options) -> IPv6ExtHdrHopByHop:
    """Build a Hop-by-Hop extension header carrying the given options."""
    return IPv6ExtHdrHopByHop(options=options)


def dest_opts(options) -> IPv6ExtHdrDestOpt:
    """Build a Destination Options extension header (used in RA-Guard evasion)."""
    return IPv6ExtHdrDestOpt(options=options)


def fragment_chain(ipv6_pkt: IPv6, fragsize: int = 8) -> list:
    """Fragment an IPv6 packet into a chain of pieces (for frag-based evasion/DoS tests).

    The Fragment header must precede the fragmentable part, so if the packet does not
    already carry one we insert it *between* the IPv6 header and the payload before
    calling scapy's ``fragment6``. (Appending it after the payload is a no-op - a bug
    worth stating, since it silently produces a single intact packet.)
    """
    from scapy.layers.inet6 import fragment6

    if not ipv6_pkt.haslayer(IPv6ExtHdrFragment):
        pkt = ipv6_pkt.copy()
        payload = pkt.payload
        pkt.remove_payload()
        pkt = pkt / IPv6ExtHdrFragment() / payload
    else:
        pkt = ipv6_pkt
    return fragment6(pkt, fragsize)
