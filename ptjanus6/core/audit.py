"""Defensive telemetry, protocol decoders, and RFC compliance checks for ptjanus6.

Pure-Python analytical helpers used by ``recon-monitor``, ``recon-discover``, and
``recon-host-sweep`` to classify IPv6 addresses, decode RFC 9463 DNR (option 144) and
RFC 6887 PCP (UDP 5351), detect passive transition-layer indicators, and audit
RFC 8512/8513/8676 YANG configs and RFC 4890 ICMPv6 firewall policies.

No packets are built or transmitted by this module.
"""
from __future__ import annotations

import struct
from collections import defaultdict
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Any

from scapy.layers.dhcp import DHCP
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import (
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6ND_Redirect,
    ICMPv6ND_RS,
    ICMPv6NDOptDNSSL,
    ICMPv6NDOptMTU,
    ICMPv6NDOptPREF64,
    ICMPv6NDOptPrefixInfo,
    ICMPv6NDOptRDNSS,
    ICMPv6NDOptRouteInfo,
    ICMPv6NDOptUnknown,
    ICMPv6PacketTooBig,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
    IPv6ExtHdrSegmentRouting,
    PadN,
)

_ULA_NET = IPv6Network("fc00::/7")
_TEREDO_NET = IPv6Network("2001::/32")
_SIXTOFOUR_NET = IPv6Network("2002::/16")
_NAT64_WKP = IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = IPv6Network("64:ff9b:1::/48")
_SIXTOFOUR_ANYCAST = IPv4Network("192.88.99.0/24")

_EMBEDDED_V4_FIRST_OCTETS = frozenset({10, 100, 172, 192, 198, 203})
_PLC_LEN = {0: 96, 1: 64, 2: 56, 3: 48, 4: 40, 5: 32}

_PCP_OPCODES = {0: "ANNOUNCE", 1: "MAP", 2: "PEER"}
_PCP_BODY_LENS = {0: 0, 1: 36, 2: 56}
_PCP_OPT_THIRD_PARTY = 1
_PCP_RES_NO_RESOURCES = 8

_ND_TYPES = (133, 134, 135, 136, 137)
_ND_LAYERS = (ICMPv6ND_RS, ICMPv6ND_RA, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6ND_Redirect)

_RFC4890_REQUIRED: dict[int, tuple[str, str]] = {
    1: ("Destination Unreachable", "high"),
    2: ("Packet Too Big", "high"),
    3: ("Time Exceeded", "high"),
    4: ("Parameter Problem", "high"),
    128: ("Echo Request", "high"),
    129: ("Echo Reply", "high"),
    130: ("MLD Query", "medium"),
    131: ("MLD Report", "medium"),
    132: ("MLD Done", "medium"),
    133: ("Router Solicitation", "high"),
    134: ("Router Advertisement", "high"),
    135: ("Neighbor Solicitation", "high"),
    136: ("Neighbor Advertisement", "high"),
    141: ("Inverse Neighbor Solicitation", "medium"),
    142: ("Inverse Neighbor Advertisement", "medium"),
    143: ("MLDv2 Report", "medium"),
}

_EH_CLASSES = (
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrRouting,
    IPv6ExtHdrSegmentRouting,
    IPv6ExtHdrFragment,
)


def _safe_addr(raw: str | None, fallback: str = "(unspecified)") -> str:
    """Return a non-empty address label, never ``"::"``."""
    if not raw or raw == "::":
        return fallback
    return str(raw)


def _format_pcp_ip(raw16: bytes) -> str:
    if raw16[:12] == b"\x00" * 10 + b"\xff\xff":
        return str(IPv4Address(raw16[12:16]))
    return str(IPv6Address(raw16))


# --------------------------------------------------------------------------- address classifier

def classify_ipv6_address(addr: str) -> dict[str, Any]:
    """Classify an IPv6 address's scope, IID pattern, embedded IPv4, and risk hints."""
    try:
        ip = IPv6Address(addr)
    except ValueError:
        return {
            "scope": "invalid",
            "iid_type": "invalid",
            "privacy_risk": "low",
            "scan_risk": "low",
            "embedded_ipv4": None,
            "details": {},
        }

    if ip.is_unspecified:
        scope = "unspecified"
    elif ip.is_loopback:
        scope = "loopback"
    elif ip.is_multicast:
        scope = "multicast"
    elif ip.is_link_local:
        scope = "link-local"
    elif ip in _ULA_NET:
        scope = "ula"
    else:
        scope = "global"

    raw = ip.packed
    iid = int(ip) & ((1 << 64) - 1)

    if ip in _TEREDO_NET:
        server_v4 = str(IPv4Address(raw[4:8]))
        flags = int.from_bytes(raw[8:10], "big")
        cone = bool(flags & 0x8000)
        client_port = int.from_bytes(raw[10:12], "big") ^ 0xFFFF
        client_v4 = str(IPv4Address(bytes(b ^ 0xFF for b in raw[12:16])))
        return {
            "scope": scope,
            "iid_type": "teredo",
            "privacy_risk": "medium",
            "scan_risk": "medium",
            "embedded_ipv4": client_v4,
            "details": {
                "server_ipv4": server_v4,
                "flags": flags,
                "cone_nat": cone,
                "client_port": client_port,
                "client_ipv4": client_v4,
            },
        }

    if ip in _SIXTOFOUR_NET:
        v4 = str(IPv4Address(raw[2:6]))
        return {
            "scope": scope,
            "iid_type": "6to4",
            "privacy_risk": "medium",
            "scan_risk": "medium",
            "embedded_ipv4": v4,
            "details": {},
        }

    if ip in _NAT64_WKP:
        v4 = str(IPv4Address(raw[12:16]))
        return {
            "scope": scope,
            "iid_type": "nat64-wkp",
            "privacy_risk": "low",
            "scan_risk": "medium",
            "embedded_ipv4": v4,
            "details": {},
        }

    if ip in _NAT64_LOCAL:
        v4 = str(IPv4Address(raw[12:16]))
        return {
            "scope": scope,
            "iid_type": "nat64-local",
            "privacy_risk": "low",
            "scan_risk": "medium",
            "embedded_ipv4": v4,
            "details": {},
        }

    if (iid >> 32) in (0x00005EFE, 0x02005EFE):
        v4 = str(IPv4Address(iid & 0xFFFFFFFF))
        return {
            "scope": scope,
            "iid_type": "isatap",
            "privacy_risk": "medium",
            "scan_risk": "high",
            "embedded_ipv4": v4,
            "details": {},
        }

    if raw[11] == 0xFF and raw[12] == 0xFE:
        mac_bytes = bytes([raw[8] ^ 0x02, raw[9], raw[10], raw[13], raw[14], raw[15]])
        mac = ":".join(f"{b:02x}" for b in mac_bytes)
        return {
            "scope": scope,
            "iid_type": "eui64",
            "privacy_risk": "high",
            "scan_risk": "high",
            "embedded_ipv4": None,
            "details": {"derived_mac": mac},
        }

    if not ip.is_loopback and 1 <= iid <= 0xFFFF:
        return {
            "scope": scope,
            "iid_type": "low-byte",
            "privacy_risk": "low",
            "scan_risk": "high",
            "embedded_ipv4": None,
            "details": {},
        }

    if (iid >> 32) == 0 and iid > 0xFFFF and raw[12] in _EMBEDDED_V4_FIRST_OCTETS:
        v4 = str(IPv4Address(iid & 0xFFFFFFFF))
        return {
            "scope": scope,
            "iid_type": "ipv4-embedded",
            "privacy_risk": "low",
            "scan_risk": "high",
            "embedded_ipv4": v4,
            "details": {},
        }

    return {
        "scope": scope,
        "iid_type": "opaque-or-temporary",
        "privacy_risk": "low",
        "scan_risk": "low",
        "embedded_ipv4": None,
        "details": {},
    }


# --------------------------------------------------------------------------- protocol decoders

def decode_dns_wire_name(buf: bytes) -> str:
    """Decode an uncompressed DNS wire-format domain name; return ``""`` if malformed."""
    labels: list[str] = []
    pos = 0
    while pos < len(buf):
        length = buf[pos]
        if length == 0:
            return ".".join(labels)
        if length & 0xC0 or pos + 1 + length > len(buf):
            return ""
        labels.append(buf[pos + 1:pos + 1 + length].decode("ascii", errors="replace"))
        pos += 1 + length
    return ""


def _parse_svc_alpn(svc_raw: bytes) -> list[str]:
    """Extract ALPN protocol tokens from RFC 9460 SvcParams (key 1)."""
    alpns: list[str] = []
    pos = 0
    while pos + 4 <= len(svc_raw):
        key, vlen = struct.unpack("!HH", svc_raw[pos:pos + 4])
        end = pos + 4 + vlen
        if end > len(svc_raw):
            break
        if key == 1:
            sub = pos + 4
            while sub < end:
                slen = svc_raw[sub]
                if sub + 1 + slen > end:
                    break
                alpns.append(svc_raw[sub + 1:sub + 1 + slen].decode("ascii", errors="replace"))
                sub += 1 + slen
        pos = end
    return alpns


def decode_dnr_option(raw: bytes, *, is_ra: bool = True) -> dict[str, Any] | None:
    """Decode an RFC 9463 Encrypted DNS (DNR) option 144 payload for RA or DHCPv6."""
    if is_ra:
        if len(raw) < 7:
            return None
        priority, lifetime, adn_len = struct.unpack("!HIB", raw[:7])
        pos = 7 + adn_len
        if pos > len(raw):
            return None
        adn = decode_dns_wire_name(raw[7:pos])
        addrs: list[str] = []
        svc_raw = b""
        if pos < len(raw) and raw[pos] > 0:
            addr_len = raw[pos]
            if addr_len % 16 != 0 or pos + 1 + addr_len > len(raw):
                return None
            addrs = [
                str(IPv6Address(raw[pos + 1 + i:pos + 17 + i]))
                for i in range(0, addr_len, 16)
            ]
            pos += 1 + addr_len
            if pos + 2 <= len(raw):
                svc_len = int.from_bytes(raw[pos:pos + 2], "big")
                svc_raw = raw[pos + 2:pos + 2 + svc_len]
        return {
            "priority": priority,
            "lifetime": lifetime,
            "adn": adn,
            "addresses": addrs,
            "alpn": _parse_svc_alpn(svc_raw),
        }

    # DHCPv6 OPTION_V6_DNR (144)
    if len(raw) < 4:
        return None
    priority, adn_len = struct.unpack("!HH", raw[:4])
    pos = 4 + adn_len
    if pos > len(raw):
        return None
    adn = decode_dns_wire_name(raw[4:pos])
    addrs = []
    svc_raw = b""
    if pos < len(raw):
        if pos + 2 > len(raw):
            return None
        addr_len = int.from_bytes(raw[pos:pos + 2], "big")
        if addr_len % 16 != 0 or pos + 2 + addr_len > len(raw):
            return None
        pos += 2
        addrs = [str(IPv6Address(raw[pos + i:pos + 16 + i])) for i in range(0, addr_len, 16)]
        pos += addr_len
        svc_raw = raw[pos:]
    return {
        "priority": priority,
        "lifetime": None,
        "adn": adn,
        "addresses": addrs,
        "alpn": _parse_svc_alpn(svc_raw),
    }


def decode_pcp_packet(udp_payload: bytes) -> dict[str, Any] | None:
    """Decode an RFC 6887 PCP v2 header and trailing options (incl. THIRD_PARTY)."""
    if len(udp_payload) < 24 or udp_payload[0] != 2:
        return None
    r_op = udp_payload[1]
    is_response = bool(r_op & 0x80)
    opcode = r_op & 0x7F
    opcode_name = _PCP_OPCODES.get(opcode, f"OP-{opcode}")
    result_code = udp_payload[3] if is_response else None
    lifetime = int.from_bytes(udp_payload[4:8], "big")
    client_ip = _format_pcp_ip(udp_payload[8:24])

    body_len = _PCP_BODY_LENS.get(opcode, 0)
    pos = 24 + body_len
    third_party: str | None = None
    option_codes: list[int] = []
    while pos + 4 <= len(udp_payload):
        opt_code = udp_payload[pos]
        opt_len = int.from_bytes(udp_payload[pos + 2:pos + 4], "big")
        opt_end = pos + 4 + opt_len
        if opt_end > len(udp_payload):
            break
        opt_data = udp_payload[pos + 4:opt_end]
        option_codes.append(opt_code)
        if opt_code == _PCP_OPT_THIRD_PARTY and len(opt_data) == 16:
            third_party = _format_pcp_ip(opt_data)
        pos = opt_end + ((-opt_len) % 4)

    return {
        "version": 2,
        "is_response": is_response,
        "opcode": opcode_name,
        "result_code": result_code,
        "no_resources": result_code == _PCP_RES_NO_RESOURCES,
        "lifetime": lifetime,
        "client_ip": client_ip,
        "third_party": third_party,
        "options": option_codes,
    }


# --------------------------------------------------------------------------- RA / host enrichment

def enrich_ra_router(router_dict: dict[str, Any], ra_layer) -> None:
    """Populate flags, PIO, RDNSS, DNSSL, MTU, RouteInfo, PREF64, and DNR on a router dict."""
    router_dict["lifetime"] = int(getattr(ra_layer, "routerlifetime", 0))
    router_dict["preference"] = int(getattr(ra_layer, "prf", 0))
    router_dict["managed"] = bool(getattr(ra_layer, "M", 0))
    router_dict["other_config"] = bool(getattr(ra_layer, "O", 0))
    router_dict.setdefault("prefixes", [])
    router_dict.setdefault("dns", [])
    router_dict.setdefault("pref64", [])
    router_dict.setdefault("dnssl", [])
    router_dict.setdefault("routes", [])
    router_dict.setdefault("dnr", [])
    if router_dict["lifetime"] == 0:
        router_dict["withdrawn"] = True

    opt = ra_layer.payload
    while opt:
        if isinstance(opt, ICMPv6NDOptPrefixInfo):
            cidr = f"{opt.prefix}/{opt.prefixlen}"
            if cidr not in router_dict["prefixes"]:
                router_dict["prefixes"].append(cidr)
        elif isinstance(opt, ICMPv6NDOptRDNSS):
            for d in getattr(opt, "dns", []) or []:
                if d not in router_dict["dns"]:
                    router_dict["dns"].append(d)
        elif isinstance(opt, ICMPv6NDOptDNSSL):
            for d in getattr(opt, "searchlist", []) or []:
                name = str(d).rstrip(".")
                if name and name not in router_dict["dnssl"]:
                    router_dict["dnssl"].append(name)
        elif isinstance(opt, ICMPv6NDOptMTU):
            router_dict["mtu"] = int(opt.mtu)
        elif isinstance(opt, ICMPv6NDOptRouteInfo):
            route = f"{opt.prefix}/{opt.plen}"
            if route not in router_dict["routes"]:
                router_dict["routes"].append(route)
        elif isinstance(opt, ICMPv6NDOptPREF64):
            plen = _PLC_LEN.get(int(getattr(opt, "plc", 0)), 96)
            p64 = f"{opt.prefix}/{plen}"
            if p64 not in router_dict["pref64"]:
                router_dict["pref64"].append(p64)
            if int(getattr(opt, "scaledlifetime", 1)) == 0:
                router_dict["pref64_withdrawn"] = True
        elif isinstance(opt, ICMPv6NDOptUnknown) and int(getattr(opt, "type", 0)) == 144:
            decoded = decode_dnr_option(bytes(getattr(opt, "data", b"")), is_ra=True)
            if decoded is not None and decoded not in router_dict["dnr"]:
                router_dict["dnr"].append(decoded)
        opt = opt.payload


def enrich_host_finding(host_dict: dict[str, Any]) -> None:
    """Attach IID classification, privacy risk, and embedded IPv4 to a host finding."""
    info = classify_ipv6_address(str(host_dict.get("address", "")))
    host_dict["iid_type"] = info["iid_type"]
    host_dict["privacy_risk"] = info["privacy_risk"]
    if info["embedded_ipv4"]:
        host_dict["embedded_ipv4"] = info["embedded_ipv4"]


# --------------------------------------------------------------------------- passive indicators

def _eh_chain_length(ip6: IPv6) -> int:
    """Return total byte length of IPv6 base header (40) + contiguous extension headers."""
    total = 40
    cur = ip6.payload
    while cur and isinstance(cur, _EH_CLASSES):
        if isinstance(cur, IPv6ExtHdrFragment):
            total += 8
        else:
            total += (int(getattr(cur, "len", 0)) + 1) * 8
        cur = cur.payload
    return total


def _is_fragmented_nd(pkt) -> bool:
    if not pkt.haslayer(IPv6ExtHdrFragment):
        return False
    if any(pkt.haslayer(layer) for layer in _ND_LAYERS):
        return True
    frag = pkt[IPv6ExtHdrFragment]
    if getattr(frag, "nh", -1) == 58 and frag.payload:
        raw = bytes(frag.payload)
        if raw and raw[0] in _ND_TYPES:
            return True
    return False


def _parse_v6_nets(cidrs: list[str] | set[str] | None) -> list[IPv6Network]:
    nets: list[IPv6Network] = []
    for item in cidrs or ():
        try:
            nets.append(IPv6Network(str(item), strict=False))
        except ValueError:
            continue
    return nets


def inspect_transition_indicators(
    packets: list,
    *,
    srv6_prefixes: list[str] | None = None,
    expected_pref64: str | None = None,
    observed_ra_pref64: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Passively detect IPv6 & transition-layer anomalies in captured packets."""
    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    def _emit(indicator: str, address: str | None, severity: str, rfc: str, detail: str) -> None:
        safe = _safe_addr(address)
        key = (indicator, safe)
        if key in seen_keys:
            return
        seen_keys.add(key)
        findings.append({
            "type": "transition-indicator",
            "indicator": indicator,
            "severity": severity,
            "address": safe,
            "rfc": rfc,
            "detail": detail,
        })

    trusted_srv6 = _parse_v6_nets(srv6_prefixes)
    ref_pref64 = _parse_v6_nets([expected_pref64] if expected_pref64 else observed_ra_pref64)

    b4_by_56: dict[str, set[str]] = defaultdict(set)
    frag_seq: dict[str, list[tuple[str, int]]] = defaultdict(list)
    hlim_seq: dict[tuple[str, str, int, bytes], list[int]] = defaultdict(list)

    for pkt in packets:
        layers = pkt.layers()
        ip4_pos = layers.index(IP) if IP in layers else -1
        ip6_pos = layers.index(IPv6) if IPv6 in layers else -1
        ip4 = pkt.getlayer(IP)
        ip6 = pkt.getlayer(IPv6)

        # --- IPv4 outer layer (proto-41 / 6to4 / DHCPv4)
        if ip4 is not None and (ip6 is None or ip4_pos < ip6_pos):
            if int(ip4.proto) == 41:
                _emit(
                    "proto41-tunnel",
                    ip4.src,
                    "info",
                    "RFC 4213 / RFC 6169",
                    f"IPv6-in-IPv4 protocol-41 packet {ip4.src} -> {ip4.dst}",
                )
                try:
                    outer_anycast = (
                        IPv4Address(ip4.src) in _SIXTOFOUR_ANYCAST
                        or IPv4Address(ip4.dst) in _SIXTOFOUR_ANYCAST
                    )
                except ValueError:
                    outer_anycast = False
                inner_6to4 = False
                if ip6 is not None:
                    try:
                        inner_6to4 = (
                            IPv6Address(ip6.src) in _SIXTOFOUR_NET
                            or IPv6Address(ip6.dst) in _SIXTOFOUR_NET
                        )
                    except ValueError:
                        inner_6to4 = False
                if outer_anycast or inner_6to4:
                    _emit(
                        "deprecated-6to4",
                        ip4.src,
                        "medium",
                        "RFC 7526",
                        f"deprecated 6to4 anycast or 2002::/16 traffic {ip4.src} -> {ip4.dst}",
                    )
            if ip6 is not None:
                # Track inner IPv6 hop-limit loop inside proto-41
                fp = (ip6.src, ip6.dst, int(ip6.nh), bytes(ip6.payload)[:24])
                hlim_seq[fp].append(int(ip6.hlim))

        # --- IPv6 outer layer & extension-header checks
        if ip6 is not None and (ip4 is None or ip6_pos < ip4_pos):
            src6 = ip6.src
            dst6 = ip6.dst

            # Softwire IPv4-in-IPv6 (NH 4) and B4 address churn
            frag = pkt.getlayer(IPv6ExtHdrFragment)
            is_softwire = (
                int(ip6.nh) == 4
                or (frag is not None and int(frag.nh) == 4)
                or (ip4 is not None and ip6_pos < ip4_pos)
            )
            if is_softwire:
                _emit(
                    "softwire-ip4in6",
                    src6,
                    "info",
                    "RFC 6333 / RFC 7597",
                    f"IPv4-in-IPv6 softwire packet {src6} -> {dst6}",
                )
                try:
                    p56 = str(IPv6Network(f"{src6}/56", strict=False))
                    b4_by_56[p56].add(src6)
                except ValueError:
                    pass

            # Teredo 2001::/32 prefix check
            try:
                if IPv6Address(src6) in _TEREDO_NET or IPv6Address(dst6) in _TEREDO_NET:
                    _emit(
                        "teredo-tunnel",
                        src6,
                        "medium",
                        "RFC 4380",
                        f"Teredo 2001::/32 address traffic {src6} -> {dst6}",
                    )
            except ValueError:
                pass

            # SRv6 & RH0
            if pkt.haslayer(IPv6ExtHdrSegmentRouting):
                _emit(
                    "srv6-srh",
                    src6,
                    "info",
                    "RFC 8754 / RFC 8986",
                    f"SRv6 Segment Routing Header seen from {src6}",
                )
                if trusted_srv6:
                    try:
                        src_ip = IPv6Address(src6)
                        if not any(src_ip in n for n in trusted_srv6):
                            _emit(
                                "srv6-domain-breach",
                                src6,
                                "high",
                                "RFC 8754 Sec 5",
                                f"SRH from untrusted source {src6} outside srv6-domain",
                            )
                    except ValueError:
                        pass
            elif pkt.haslayer(IPv6ExtHdrRouting):
                rh = pkt[IPv6ExtHdrRouting]
                if int(getattr(rh, "type", -1)) == 0 and int(getattr(rh, "segleft", 0)) > 0:
                    _emit(
                        "deprecated-rh0",
                        src6,
                        "high",
                        "RFC 5095",
                        f"deprecated Routing Header Type 0 (segleft={rh.segleft})",
                    )

            # Extension-header chain > 128 bytes
            chain_len = _eh_chain_length(ip6)
            if chain_len > 128:
                _emit(
                    "oversized-eh-chain",
                    src6,
                    "medium",
                    "RFC 9098 / RFC 9673",
                    f"IPv6 header + extension-header chain is {chain_len} bytes (>128)",
                )

            # HbH / DestOpt options: non-zero PadN and multicast unknown 10xxxxxx
            try:
                dst_mcast = IPv6Address(dst6).is_multicast
            except ValueError:
                dst_mcast = False
            for eh_cls in (IPv6ExtHdrHopByHop, IPv6ExtHdrDestOpt):
                eh = pkt.getlayer(eh_cls)
                while eh is not None:
                    for opt in getattr(eh, "options", []) or []:
                        if isinstance(opt, PadN):
                            optdata = bytes(getattr(opt, "optdata", b""))
                            if any(b != 0 for b in optdata):
                                _emit(
                                    "nonzero-padn",
                                    src6,
                                    "medium",
                                    "RFC 8200",
                                    f"non-zero PadN payload ({len(optdata)} byte(s))",
                                )
                        otype = getattr(opt, "otype", None)
                        if dst_mcast and otype is not None and (int(otype) & 0xC0) == 0x80:
                            _emit(
                                "multicast-unknown-opt-amplification",
                                src6,
                                "high",
                                "RFC 8200 Sec 4.2",
                                f"unknown option 0x{int(otype):02x} (act=10) to multicast {dst6}",
                            )
                    eh = eh.payload.getlayer(eh_cls) if eh.payload else None

            # Fragmentation anomalies
            if frag is not None:
                if _is_fragmented_nd(pkt):
                    _emit(
                        "fragmented-nd",
                        src6,
                        "high",
                        "RFC 6980",
                        f"fragmented Neighbor Discovery message from {src6}",
                    )
                if int(frag.offset) == 0 and int(frag.m) == 0:
                    _emit(
                        "atomic-fragment",
                        src6,
                        "medium",
                        "RFC 6946 / RFC 8021",
                        f"IPv6 atomic fragment (offset=0, M=0, id=0x{int(frag.id):x})",
                    )
                frag_seq[src6].append((dst6, int(frag.id)))

            # Low-MTU ICMPv6 Packet Too Big
            if pkt.haslayer(ICMPv6PacketTooBig):
                mtu = int(pkt[ICMPv6PacketTooBig].mtu)
                if mtu < 1280:
                    _emit(
                        "ptb-below-min-mtu",
                        src6,
                        "high",
                        "RFC 8200 / RFC 8201",
                        f"ICMPv6 Packet Too Big advertises MTU {mtu} (< 1280)",
                    )

            # Routing loop Hop-Limit tracking
            fp = (src6, dst6, int(ip6.nh), bytes(ip6.payload)[:24])
            hlim_seq[fp].append(int(ip6.hlim))

        # --- UDP transition tunnels & PCP
        if pkt.haslayer(UDP):
            udp = pkt[UDP]
            ports = {int(udp.sport), int(udp.dport)}
            pkt_src = ip6.src if ip6 is not None else (ip4.src if ip4 is not None else None)
            if 3544 in ports:
                _emit(
                    "teredo-tunnel",
                    pkt_src,
                    "medium",
                    "RFC 4380",
                    "Teredo UDP port 3544 traffic observed",
                )
            if 3653 in ports:
                _emit(
                    "tsp-tunnel",
                    pkt_src,
                    "info",
                    "RFC 5572",
                    "TSP tunnel broker UDP port 3653 traffic observed",
                )
            if 5072 in ports:
                _emit(
                    "ayiya-tunnel",
                    pkt_src,
                    "info",
                    "draft-massar-v6ops-ayiya",
                    "AYIYA tunnel UDP port 5072 traffic observed",
                )
            if 5351 in ports:
                pcp = decode_pcp_packet(bytes(udp.payload))
                if pcp is not None:
                    if pcp["third_party"]:
                        _emit(
                            "pcp-third-party",
                            pkt_src,
                            "high",
                            "RFC 6887 Sec 13",
                            f"PCP {pcp['opcode']} with THIRD_PARTY={pcp['third_party']}",
                        )
                    if pcp["no_resources"]:
                        _emit(
                            "pcp-no-resources",
                            pkt_src,
                            "medium",
                            "RFC 6887 / RFC 6888",
                            f"PCP {pcp['opcode']} returned NO_RESOURCES (result 8)",
                        )

        # --- DHCPv4 Option 108 (RFC 8925) & Option 212 (RFC 5969)
        if pkt.haslayer(DHCP):
            d4_src = ip4.src if ip4 is not None else None
            for item in getattr(pkt[DHCP], "options", []) or []:
                if not isinstance(item, tuple) or len(item) < 2:
                    continue
                code, val = item[0], item[1]
                if code in (108, "ipv6-only-preferred"):
                    if isinstance(val, int):
                        wait_s = val
                    elif isinstance(val, (bytes, bytearray)) and len(val) == 4:
                        wait_s = int.from_bytes(val, "big")
                    else:
                        continue
                    if wait_s < 300:
                        sev = "high"
                        note = f"V6ONLY_WAIT={wait_s}s (< MIN_V6ONLY_WAIT 300s)"
                    elif wait_s >= 86400:
                        sev = "high"
                        note = f"V6ONLY_WAIT={wait_s}s (extended IPv4 suppression risk)"
                    else:
                        sev = "medium"
                        note = f"V6ONLY_WAIT={wait_s}s (IPv6-mostly link signaled)"
                    _emit("dhcpv4-opt108-v6only", d4_src, sev, "RFC 8925", note)
                elif code in (212, "option-6rd"):
                    _emit(
                        "dhcpv4-opt212-6rd",
                        d4_src,
                        "info",
                        "RFC 5969",
                        f"DHCPv4 OPTION_6RD (212) offered by {_safe_addr(d4_src)}",
                    )

        # --- DNS64 ipv4only.arpa AAAA synthesis vs PREF64
        if pkt.haslayer(DNS) and int(pkt[DNS].qr) == 1 and int(pkt[DNS].ancount) > 0:
            dns_src = ip6.src if ip6 is not None else (ip4.src if ip4 is not None else None)
            raw_an = pkt[DNS].an
            if isinstance(raw_an, list):
                rr_iter = [r for r in raw_an if isinstance(r, DNSRR)]
            else:
                rr_iter = []
                cur_rr = raw_an
                while cur_rr and isinstance(cur_rr, DNSRR):
                    rr_iter.append(cur_rr)
                    cur_rr = cur_rr.payload
            for rr in rr_iter:
                rname = rr.rrname if isinstance(rr.rrname, bytes) else str(rr.rrname).encode()
                if int(rr.type) == 28 and b"ipv4only.arpa" in rname.lower():
                    aaaa = str(rr.rdata)
                    try:
                        addr_obj = IPv6Address(aaaa)
                    except ValueError:
                        continue
                    if ref_pref64 and not any(addr_obj in n for n in ref_pref64):
                        expected = ", ".join(str(n) for n in ref_pref64)
                        _emit(
                            "dns64-pref64-mismatch",
                            dns_src,
                            "high",
                            "RFC 7050 / RFC 8781 / RFC 8880",
                            f"ipv4only.arpa AAAA {aaaa} outside PREF64 ({expected})",
                        )
                    else:
                        synth_p96 = str(IPv6Network(f"{aaaa}/96", strict=False))
                        _emit(
                            "dns64-synthesis",
                            dns_src,
                            "info",
                            "RFC 7050",
                            f"ipv4only.arpa synthesized AAAA prefix {synth_p96}",
                        )

    # --- Post-pass stateful indicators
    for p56, addrs in b4_by_56.items():
        if len(addrs) > 1:
            first = sorted(addrs)[0]
            _emit(
                "b4-address-churn",
                first,
                "medium",
                "RFC 7785",
                f"{len(addrs)} distinct softwire sources seen in {p56}",
            )

    for src6, items in frag_seq.items():
        distinct_dsts = {d for d, _ in items}
        if len(items) >= 3 and len(distinct_dsts) >= 2:
            ids = [fid for _, fid in items]
            deltas = [ids[i + 1] - ids[i] for i in range(len(ids) - 1)]
            if all(1 <= d <= 4 for d in deltas):
                _emit(
                    "predictable-frag-id",
                    src6,
                    "medium",
                    "RFC 7739",
                    f"sequential Fragment IDs {ids[:4]} across {len(distinct_dsts)} destinations",
                )

    for (src6, dst6, _nh, _head), hlims in hlim_seq.items():
        if len(hlims) >= 3 and all(hlims[i] > hlims[i + 1] for i in range(len(hlims) - 1)):
            _emit(
                "routing-loop-hlim",
                src6,
                "high",
                "RFC 6324 / RFC 7084",
                f"decreasing Hop Limit sequence {hlims[:5]} for {src6} -> {dst6}",
            )

    return findings


# --------------------------------------------------------------------------- config & policy audits

def _collect_leaves(obj: Any, out: dict[str, Any]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            short = str(k).split(":", 1)[-1]
            if isinstance(v, (dict, list)):
                _collect_leaves(v, out)
            else:
                out[short] = v
    elif isinstance(obj, list):
        for item in obj:
            _collect_leaves(item, out)


def audit_yang_config(config: dict[str, Any]) -> list[dict[str, Any]]:
    """Validate softwire/NAT JSON/YANG config against RFC 8512/8513/8676 & RFC 6888."""
    leaves: dict[str, Any] = {}
    _collect_leaves(config, leaves)
    issues: list[dict[str, Any]] = []

    def _add(field: str, severity: str, rfc: str, detail: str) -> None:
        issues.append({
            "type": "config-issue",
            "address": "yang-config",
            "field": field,
            "severity": severity,
            "rfc": rfc,
            "detail": detail,
        })

    if "b4-address-change-limit" in leaves:
        val = int(leaves["b4-address-change-limit"])
        if val < 1800:
            _add(
                "b4-address-change-limit",
                "medium",
                "RFC 8513 / RFC 7785",
                f"value {val}s < 1800s permits rapid B4 IPv6 address churn",
            )

    if "max-softwire-per-subscriber" in leaves:
        val = int(leaves["max-softwire-per-subscriber"])
        if val > 1:
            _add(
                "max-softwire-per-subscriber",
                "medium",
                "RFC 8513 / RFC 6333",
                f"value {val} > 1 allows one subscriber to pin multiple softwire slots",
            )

    for mtu_key in ("tunnel-mtu", "softwire-path-mru"):
        if mtu_key in leaves:
            val = int(leaves[mtu_key])
            if val < 1280:
                _add(
                    mtu_key,
                    "high",
                    "RFC 8200 / RFC 8513",
                    f"{mtu_key}={val} violates IPv6 1280-byte minimum MTU",
                )
            elif val < 1400:
                _add(
                    mtu_key,
                    "low",
                    "RFC 6333 / RFC 8513",
                    f"{mtu_key}={val} < 1400 may trigger excessive softwire fragmentation",
                )

    quota_key = next(
        (k for k in ("max-ports-per-subscriber", "port-quota", "port-set-size") if k in leaves),
        None,
    )
    if quota_key is None or int(leaves[quota_key]) <= 0:
        _add(
            "port-quota",
            "medium",
            "RFC 6888 REQ-4 / RFC 8512",
            "no positive per-subscriber CGN/NAT64 port quota configured",
        )

    psid_len = leaves.get("psid-len", leaves.get("psid-length"))
    psid_off = leaves.get("psid-offset", leaves.get("offset"))
    if psid_len is not None and psid_off is not None and int(psid_len) + int(psid_off) > 16:
        _add(
            "psid-len+psid-offset",
            "high",
            "RFC 7597 / RFC 8676",
            f"psid-len ({psid_len}) + psid-offset ({psid_off}) exceeds 16 bits",
        )

    return issues


def audit_icmpv6_policy(blocked_types: list[int]) -> list[dict[str, Any]]:
    """Flag blocked ICMPv6 message types that must be permitted under RFC 4890."""
    issues: list[dict[str, Any]] = []
    for t in sorted({int(x) for x in blocked_types}):
        if t in _RFC4890_REQUIRED:
            name, sev = _RFC4890_REQUIRED[t]
            issues.append({
                "type": "policy-issue",
                "address": "icmpv6-policy",
                "icmpv6_type": t,
                "name": name,
                "severity": sev,
                "rfc": "RFC 4890",
                "detail": f"blocking ICMPv6 type {t} ({name}) violates RFC 4890 guidance",
            })
    return issues
