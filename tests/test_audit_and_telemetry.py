"""Unit and integration tests for defensive telemetry, decoders, RFC audits, and offline CLI."""
from __future__ import annotations

import json
import struct
import sys
from ipaddress import IPv4Address

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dhcp6 import (
    DHCP6_Reply,
    DHCP6OptIA_PD,
    DHCP6OptUnknown,
)
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import (
    HBHOptUnknown,
    ICMPv6EchoRequest,
    ICMPv6ND_NA,
    ICMPv6ND_RA,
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
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from ptjanus6.core import audit, wire
from ptjanus6.main import main
from ptjanus6.output import text as text_out


def _run_main(monkeypatch, argv) -> int:
    monkeypatch.setattr(sys, "argv", ["ptjanus6", *argv])
    try:
        main()
    except SystemExit as exc:
        return exc.code if exc.code is not None else 0
    return 0


def _build_ra_dnr_body(
    *,
    priority: int = 10,
    lifetime: int = 3600,
    adn: bytes = b"\x03dns\x07example\x00",
    addrs: list[bytes] | None = None,
    alpn: list[bytes] | None = None,
) -> bytes:
    body = struct.pack("!HIB", priority, lifetime, len(adn)) + adn
    if addrs is not None:
        raw_addrs = b"".join(addrs)
        body += struct.pack("!B", len(raw_addrs)) + raw_addrs
        svc = b""
        if alpn:
            alpn_val = b"".join(struct.pack("!B", len(a)) + a for a in alpn)
            svc = struct.pack("!HH", 1, len(alpn_val)) + alpn_val
        body += struct.pack("!H", len(svc)) + svc
    return body


def _build_dhcp6_dnr_body(
    *,
    priority: int = 5,
    adn: bytes = b"\x03dot\x07example\x00",
    addrs: list[bytes] | None = None,
    alpn: list[bytes] | None = None,
) -> bytes:
    body = struct.pack("!HH", priority, len(adn)) + adn
    if addrs is not None:
        raw_addrs = b"".join(addrs)
        body += struct.pack("!H", len(raw_addrs)) + raw_addrs
        if alpn:
            alpn_val = b"".join(struct.pack("!B", len(a)) + a for a in alpn)
            body += struct.pack("!HH", 1, len(alpn_val)) + alpn_val
    return body


def _eth() -> Ether:
    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


def _pcp_v4_mapped(ipv4: str) -> bytes:
    return b"\x00" * 10 + b"\xff\xff" + IPv4Address(ipv4).packed


# ===================================================================== address classifier
def test_classify_ipv6_address_all_variants():
    assert audit.classify_ipv6_address("not-an-ip")["scope"] == "invalid"
    assert audit.classify_ipv6_address("::")["scope"] == "unspecified"
    assert audit.classify_ipv6_address("::1")["scope"] == "loopback"
    assert audit.classify_ipv6_address("ff02::1")["scope"] == "multicast"
    assert audit.classify_ipv6_address("fe80::1")["scope"] == "link-local"
    assert audit.classify_ipv6_address("fd00::1234")["scope"] == "ula"

    # Teredo RFC 4380: server 192.0.2.45, flags=0x8000 (cone), port=40000, client=198.51.100.5
    port_xor = 40000 ^ 0xFFFF
    client_xor = bytes(b ^ 0xFF for b in IPv4Address("198.51.100.5").packed)
    teredo_bytes = (
        bytes.fromhex("20010000")
        + IPv4Address("192.0.2.45").packed
        + struct.pack("!HH", 0x8000, port_xor)
        + client_xor
    )
    from ipaddress import IPv6Address

    teredo = audit.classify_ipv6_address(str(IPv6Address(teredo_bytes)))
    assert teredo["iid_type"] == "teredo"
    assert teredo["embedded_ipv4"] == "198.51.100.5"
    assert teredo["details"]["server_ipv4"] == "192.0.2.45"
    assert teredo["details"]["cone_nat"] is True
    assert teredo["details"]["client_port"] == 40000

    # 6to4
    s64 = audit.classify_ipv6_address("2002:c000:0201::1")
    assert s64["iid_type"] == "6to4"
    assert s64["embedded_ipv4"] == "192.0.2.1"

    # NAT64 WKP and local-use
    wkp = audit.classify_ipv6_address("64:ff9b::c000:201")
    assert wkp["iid_type"] == "nat64-wkp"
    assert wkp["embedded_ipv4"] == "192.0.2.1"
    loc = audit.classify_ipv6_address("64:ff9b:1::c000:201")
    assert loc["iid_type"] == "nat64-local"
    assert loc["embedded_ipv4"] == "192.0.2.1"

    # ISATAP
    isatap = audit.classify_ipv6_address("2001:db8::0200:5efe:c000:0205")
    assert isatap["iid_type"] == "isatap"
    assert isatap["embedded_ipv4"] == "192.0.2.5"

    # Modified EUI-64
    eui = audit.classify_ipv6_address("2001:db8::0011:22ff:fe33:4455")
    assert eui["iid_type"] == "eui64"
    assert eui["privacy_risk"] == "high"
    assert eui["details"]["derived_mac"] == "02:11:22:33:44:55"

    # Low-byte / sequential
    low = audit.classify_ipv6_address("2001:db8::53")
    assert low["iid_type"] == "low-byte"
    assert low["scan_risk"] == "high"

    # Embedded IPv4 in low 32 bits
    emb = audit.classify_ipv6_address("2001:db8::192.168.1.10")
    assert emb["iid_type"] == "ipv4-embedded"
    assert emb["embedded_ipv4"] == "192.168.1.10"

    # Opaque / temporary
    op = audit.classify_ipv6_address("2001:db8::a7b3:c9d1:e2f4:5678")
    assert op["iid_type"] == "opaque-or-temporary"
    assert op["privacy_risk"] == "low"
    assert op["scan_risk"] == "low"


# ===================================================================== DNR & PCP decoders
def test_decode_dnr_option_ra_and_dhcpv6():
    addr16 = bytes.fromhex("20010db8000000000000000000000053")

    # RA full with ALPN
    ra_body = _build_ra_dnr_body(addrs=[addr16], alpn=[b"h2", b"doq"])
    dec = audit.decode_dnr_option(ra_body, is_ra=True)
    assert dec == {
        "priority": 10,
        "lifetime": 3600,
        "adn": "dns.example",
        "addresses": ["2001:db8::53"],
        "alpn": ["h2", "doq"],
    }

    # RA ADN-only
    ra_adn = _build_ra_dnr_body(addrs=None)
    dec_adn = audit.decode_dnr_option(ra_adn, is_ra=True)
    assert dec_adn["adn"] == "dns.example"
    assert dec_adn["addresses"] == []

    # RA malformed/truncated
    assert audit.decode_dnr_option(b"\x00\x01", is_ra=True) is None
    assert audit.decode_dnr_option(struct.pack("!HIB", 1, 10, 50), is_ra=True) is None
    bad_addr = struct.pack("!HIB", 1, 10, 1) + b"\x00" + struct.pack("!B", 5) + b"\x00" * 5
    assert audit.decode_dnr_option(bad_addr, is_ra=True) is None

    # DHCPv6 full with ALPN
    d6_body = _build_dhcp6_dnr_body(addrs=[addr16], alpn=[b"dot"])
    d6_dec = audit.decode_dnr_option(d6_body, is_ra=False)
    assert d6_dec == {
        "priority": 5,
        "lifetime": None,
        "adn": "dot.example",
        "addresses": ["2001:db8::53"],
        "alpn": ["dot"],
    }

    # DHCPv6 ADN-only
    d6_adn = _build_dhcp6_dnr_body(addrs=None)
    assert audit.decode_dnr_option(d6_adn, is_ra=False)["addresses"] == []

    # DHCPv6 malformed
    assert audit.decode_dnr_option(b"\x00\x01", is_ra=False) is None
    assert audit.decode_dnr_option(struct.pack("!HH", 1, 20), is_ra=False) is None
    bad_d6_len = struct.pack("!HH", 1, 1) + b"\x00\x01"
    assert audit.decode_dnr_option(bad_d6_len, is_ra=False) is None
    bad_d6_addr = struct.pack("!HH", 1, 1) + b"\x00" + struct.pack("!H", 5) + b"\x00" * 5
    assert audit.decode_dnr_option(bad_d6_addr, is_ra=False) is None

    # DNS wire name edge cases (compression pointer and truncated)
    assert audit.decode_dns_wire_name(b"\xc0\x0c") == ""
    assert audit.decode_dns_wire_name(b"\x05ab") == ""
    assert audit.decode_dns_wire_name(b"\x03dns") == ""
    # Truncated SvcParams / ALPN edge cases
    assert audit._parse_svc_alpn(struct.pack("!HH", 1, 50) + b"\x02h2") == []
    assert audit._parse_svc_alpn(struct.pack("!HH", 1, 2) + b"\x09a") == []


def test_decode_pcp_packet_variants():
    assert audit.decode_pcp_packet(b"\x01" + b"\x00" * 23) is None
    assert audit.decode_pcp_packet(b"\x02\x00\x00") is None

    # PCP v2 MAP request with THIRD_PARTY (IPv4-mapped)
    hdr = struct.pack("!BBHI", 2, 1, 0, 3600) + _pcp_v4_mapped("192.0.2.10")
    map_body = b"\x00" * 36
    opt_tp = struct.pack("!BBH", 1, 0, 16) + _pcp_v4_mapped("192.0.2.99")
    dec = audit.decode_pcp_packet(hdr + map_body + opt_tp)
    assert dec["version"] == 2
    assert dec["is_response"] is False
    assert dec["opcode"] == "MAP"
    assert dec["client_ip"] == "192.0.2.10"
    assert dec["third_party"] == "192.0.2.99"
    assert dec["options"] == [1]

    # PCP v2 response with NO_RESOURCES (result 8) and IPv6 client IP
    ip6_raw = bytes.fromhex("20010db8000000000000000000000002")
    resp = struct.pack("!BBBBI", 2, 0x81, 0, 8, 60) + ip6_raw + b"\x00" * 36
    dec_r = audit.decode_pcp_packet(resp)
    assert dec_r["is_response"] is True
    assert dec_r["result_code"] == 8
    assert dec_r["no_resources"] is True
    assert dec_r["client_ip"] == "2001:db8::2"

    # ANNOUNCE / PEER / truncated trailing option
    ann = struct.pack("!BBHI", 2, 0, 0, 0) + ip6_raw + struct.pack("!BBH", 2, 0, 99)
    dec_a = audit.decode_pcp_packet(ann)
    assert dec_a["opcode"] == "ANNOUNCE"
    assert dec_a["options"] == []


# ===================================================================== passive indicators
def test_inspect_transition_indicators_all_detectors():
    packets = []

    # 1. Softwire NH 4 + B4 address churn in same /56
    packets.append(
        Ether(bytes(
            _eth() / IPv6(src="2001:db8:a0::1", dst="2001:db8:f::1")
            / IP(src="192.0.0.2", dst="203.0.113.1") / UDP(sport=40000, dport=53)
        ))
    )
    packets.append(
        Ether(bytes(
            _eth() / IPv6(src="2001:db8:a0::2", dst="2001:db8:f::1")
            / IP(src="192.0.0.2", dst="203.0.113.1") / UDP(sport=40001, dport=53)
        ))
    )

    # 2. Proto-41 + deprecated 6to4 anycast (192.88.99.1) + inner loop hlim 4->3->2
    for hlim in (4, 3, 2):
        packets.append(
            Ether(bytes(
                _eth() / IP(src="192.88.99.1", dst="198.51.100.1", proto=41)
                / IPv6(src="2002:c058:6301::1", dst="2002:c633:6401::1", hlim=hlim)
                / ICMPv6EchoRequest(id=0x44, seq=1)
            ))
        )

    # 3. Teredo, TSP, AYIYA
    packets.append(Ether(bytes(
        _eth() / IP(src="198.51.100.10", dst="198.51.100.20") / UDP(sport=3544, dport=3544)
    )))
    packets.append(Ether(bytes(
        _eth() / IPv6(src="2001::1", dst="2001:db8::1") / UDP(sport=1234, dport=80)
    )))
    packets.append(Ether(bytes(
        _eth() / IP(src="198.51.100.10", dst="198.51.100.20") / UDP(sport=3653, dport=3653)
    )))
    packets.append(Ether(bytes(
        _eth() / IP(src="198.51.100.10", dst="198.51.100.20") / UDP(sport=5072, dport=5072)
    )))

    # 4. SRv6 untrusted source + RH0
    packets.append(Ether(bytes(
        _eth() / IPv6(src="2001:db8:bad::1", dst="2001:db8:fe00::1")
        / IPv6ExtHdrSegmentRouting(
            addresses=["2001:db8:fe00::1", "2001:db8:fe00::2"], segleft=1, lastentry=1
        ) / UDP(sport=1234, dport=80)
    )))
    packets.append(Ether(bytes(
        _eth() / IPv6(src="2001:db8:1::1", dst="2001:db8:2::1")
        / IPv6ExtHdrRouting(type=0, segleft=1, addresses=["2001:db8:3::1"])
        / ICMPv6EchoRequest()
    )))

    # 5. Oversized EH chain (>128B), non-zero PadN, multicast unknown opt 0x80
    big_pad = PadN(optdata=b"\x01\x02\x03\x04" * 26)
    packets.append(Ether(bytes(
        _eth() / IPv6(src="::", dst="ff02::1")
        / IPv6ExtHdrHopByHop(options=[big_pad, HBHOptUnknown(otype=0x80, optdata=b"\x00\x00")])
        / ICMPv6EchoRequest()
    )))
    # Non-zero PadN in DestOpt
    packets.append(Ether(bytes(
        _eth() / IPv6(src="2001:db8::9", dst="2001:db8::10")
        / IPv6ExtHdrDestOpt(options=[PadN(optdata=b"\xaa\xbb")])
        / ICMPv6EchoRequest()
    )))

    # 6. Fragmented ND (RFC 6980) + atomic fragment + raw ICMPv6 ND first fragment
    packets.append(Ether(bytes(
        _eth() / IPv6(src="fe80::5", dst="ff02::1")
        / IPv6ExtHdrFragment(id=0x1111, offset=0, m=0, nh=58)
        / ICMPv6ND_NA(tgt="fe80::5")
    )))
    packets.append(
        _eth() / IPv6(src="fe80::6", dst="ff02::1")
        / IPv6ExtHdrFragment(id=0x1112, offset=0, m=1, nh=58)
        / Raw(bytes([134, 0, 0, 0]))
    )

    # 7. Low-MTU PTB
    packets.append(Ether(bytes(
        _eth() / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / ICMPv6PacketTooBig(mtu=1000) / IPv6(src="2001:db8::2", dst="2001:db8::3")
    )))

    # 8. Predictable cross-destination Fragment IDs
    for idx, dst in enumerate(("2001:db8:c::1", "2001:db8:c::2", "2001:db8:c::3")):
        packets.append(Ether(bytes(
            _eth() / IPv6(src="2001:db8:b::1", dst=dst)
            / IPv6ExtHdrFragment(id=100 + idx, offset=0, m=1, nh=59)
            / Raw(b"\x00" * 8)
        )))

    # 9. PCP THIRD_PARTY + NO_RESOURCES
    pcp_tp = (
        struct.pack("!BBHI", 2, 1, 0, 120)
        + _pcp_v4_mapped("192.0.2.1")
        + b"\x00" * 36
        + struct.pack("!BBH", 1, 0, 16)
        + _pcp_v4_mapped("192.0.2.77")
    )
    pcp_nr = (
        struct.pack("!BBBBI", 2, 0x81, 0, 8, 60)
        + _pcp_v4_mapped("192.0.2.1")
        + b"\x00" * 36
    )
    packets.append(Ether(bytes(
        _eth() / IP(src="192.0.2.1", dst="192.0.2.254")
        / UDP(sport=50000, dport=5351) / Raw(pcp_tp)
    )))
    packets.append(Ether(bytes(
        _eth() / IP(src="192.0.2.254", dst="192.0.2.1")
        / UDP(sport=5351, dport=50000) / Raw(pcp_nr)
    )))

    # 10. DHCPv4 Option 108 (<300, normal 1800, DoS 86400) & Option 212
    raw212 = wire.sixrd_option(0, 32, "2001:db8::", ["198.51.100.1"])
    for src, wait_val in (
        ("192.0.2.10", 60),
        ("192.0.2.11", 1800),
        ("192.0.2.12", 86400),
    ):
        packets.append(Ether(bytes(
            _eth() / IP(src=src, dst="255.255.255.255") / UDP(sport=67, dport=68)
            / BOOTP(op=2) / DHCP(options=[
                ("message-type", "offer"),
                (108, struct.pack("!I", wait_val)),
                (212, raw212),
                "end",
            ])
        )))

    # 11. DNS64 ipv4only.arpa mismatch & match
    packets.append(Ether(bytes(
        _eth() / IPv6(src="2001:db8::53", dst="2001:db8::2") / UDP(sport=53, dport=5555)
        / DNS(
            qr=1, ancount=1,
            qd=DNSQR(qname="ipv4only.arpa.", qtype="AAAA"),
            an=DNSRR(rrname="ipv4only.arpa.", type="AAAA", rdata="2001:db8:64::192.0.0.170"),
        )
    )))
    packets.append(Ether(bytes(
        _eth() / IPv6(src="2001:db8::54", dst="2001:db8::2") / UDP(sport=53, dport=5556)
        / DNS(
            qr=1, ancount=1,
            qd=DNSQR(qname="ipv4only.arpa.", qtype="AAAA"),
            an=DNSRR(rrname="ipv4only.arpa.", type="AAAA", rdata="64:ff9b::192.0.0.170"),
        )
    )))

    # 12. Edge cases: invalid srv6_prefix, raw bytes opt 108, non-int opt 108,
    # non-fragmented ND helper, and embedded_ipv4 host enrichment
    assert audit._parse_v6_nets(["not-a-cidr"]) == []
    assert audit._is_fragmented_nd(_eth() / IPv6(src="fe80::1", dst="ff02::1")) is False
    emb_host = {"address": "2001:db8::192.168.1.10"}
    audit.enrich_host_finding(emb_host)
    assert emb_host["embedded_ipv4"] == "192.168.1.10"
    raw_d4 = (
        _eth() / IP(src="192.0.2.50", dst="255.255.255.255") / UDP(sport=67, dport=68)
        / BOOTP(op=2) / DHCP(options=[
            ("message-type", "offer"),
            (108, struct.pack("!I", 600)),
            ("ipv6-only-preferred", "bad"),
            "end",
        ])
    )
    # DNS64 linked-list DNSRR form (un-re-dissected packet, Scapy 2.6 compatibility path)
    dns_ll = (
        _eth() / IPv6(src="2001:db8::55", dst="2001:db8::2") / UDP(sport=53, dport=5557)
        / DNS(
            qr=1, ancount=1,
            qd=DNSQR(qname="ipv4only.arpa.", qtype="AAAA"),
            an=DNSRR(rrname="ipv4only.arpa.", type="AAAA", rdata="64:ff9b::192.0.0.171"),
        )
    )
    assert any(
        f["indicator"] == "dns64-synthesis"
        for f in audit.inspect_transition_indicators([dns_ll], expected_pref64="64:ff9b::/96")
    )
    assert any(
        f["indicator"] == "dhcpv4-opt108-v6only"
        for f in audit.inspect_transition_indicators([raw_d4])
    )

    findings = audit.inspect_transition_indicators(
        packets,
        srv6_prefixes=["2001:db8:fe00::/40"],
        expected_pref64="64:ff9b::/96",
    )
    inds = {f["indicator"] for f in findings}
    expected_inds = {
        "softwire-ip4in6",
        "b4-address-churn",
        "proto41-tunnel",
        "deprecated-6to4",
        "teredo-tunnel",
        "tsp-tunnel",
        "ayiya-tunnel",
        "srv6-srh",
        "srv6-domain-breach",
        "deprecated-rh0",
        "oversized-eh-chain",
        "nonzero-padn",
        "multicast-unknown-opt-amplification",
        "fragmented-nd",
        "atomic-fragment",
        "ptb-below-min-mtu",
        "predictable-frag-id",
        "pcp-third-party",
        "pcp-no-resources",
        "dhcpv4-opt108-v6only",
        "dhcpv4-opt212-6rd",
        "dns64-pref64-mismatch",
        "dns64-synthesis",
        "routing-loop-hlim",
    }
    assert expected_inds.issubset(inds), f"missing: {expected_inds - inds}"
    # Every finding must have a non-empty address that is never "::"
    for f in findings:
        assert f["type"] == "transition-indicator"
        assert f["address"] and f["address"] != "::"


# ===================================================================== YANG & RFC 4890 audits
def test_audit_yang_config_and_icmpv6_policy():
    clean = {
        "ietf-dslite:aftr": {
            "b4-address-change-limit": 1800,
            "max-softwire-per-subscriber": 1,
            "tunnel-mtu": 1452,
            "max-ports-per-subscriber": 2048,
            "psid-len": 6,
            "psid-offset": 6,
        }
    }
    assert audit.audit_yang_config(clean) == []

    bad = {
        "rules": [
            {"ietf-dslite:b4-address-change-limit": 600},
            {"max-softwire-per-subscriber": 4},
            {"tunnel-mtu": 1200},
            {"softwire-path-mru": 1350},
            {"psid-len": 12, "psid-offset": 6},
        ]
    }
    issues = audit.audit_yang_config(bad)
    fields = {i["field"] for i in issues}
    assert {
        "b4-address-change-limit",
        "max-softwire-per-subscriber",
        "tunnel-mtu",
        "softwire-path-mru",
        "port-quota",
        "psid-len+psid-offset",
    }.issubset(fields)
    assert all(i["type"] == "config-issue" and i["address"] == "yang-config" for i in issues)

    assert audit.audit_icmpv6_policy([]) == []
    pol = audit.audit_icmpv6_policy([2, 134, 143, 250])
    assert [p["icmpv6_type"] for p in pol] == [2, 134, 143]
    assert all(p["type"] == "policy-issue" and p["address"] == "icmpv6-policy" for p in pol)


# ===================================================================== offline CLI & output
def test_offline_pcap_yang_policy_cli_and_text_json_output(
    monkeypatch, capsys, spy_send, tmp_path
):
    addr16 = bytes.fromhex("20010db8000000000000000000000053")
    ra_body = _build_ra_dnr_body(addrs=[addr16], alpn=[b"h2"])
    pad_len = (-(2 + len(ra_body))) % 8
    ra_dnr = ICMPv6NDOptUnknown(
        type=144, len=(2 + len(ra_body) + pad_len) // 8, data=ra_body + b"\x00" * pad_len
    )
    ra_pkt = (
        Ether(src="02:00:00:00:00:01", dst="33:33:00:00:00:01")
        / IPv6(src="fe80::10", dst="ff02::1", hlim=255)
        / ICMPv6ND_RA(M=1, O=1, routerlifetime=0)
        / ICMPv6NDOptPrefixInfo(prefix="2001:db8:1::", prefixlen=64)
        / ICMPv6NDOptRDNSS(dns=["2001:db8::53"])
        / ICMPv6NDOptDNSSL(searchlist=["corp.example."])
        / ICMPv6NDOptMTU(mtu=1420)
        / ICMPv6NDOptRouteInfo(prefix="2001:db8:cafe::", plen=48, prf=1, rtlifetime=1800)
        / ICMPv6NDOptPREF64(prefix="64:ff9b::", plc=0, scaledlifetime=0)
        / ra_dnr
    )
    d6_body = _build_dhcp6_dnr_body(addrs=[addr16], alpn=[b"dot"])
    d6_pkt = (
        Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:03")
        / IPv6(src="fe80::2", dst="fe80::3")
        / UDP(sport=547, dport=546)
        / DHCP6_Reply(trid=0x1234)
        / DHCP6OptIA_PD(iaid=1)
        / DHCP6OptUnknown(optcode=144, data=d6_body)
    )
    host_pkt = (
        Ether(src="00:11:22:33:44:55", dst="33:33:00:00:00:01")
        / IPv6(src="2001:db8::0011:22ff:fe33:4455", dst="ff02::1")
        / ICMPv6ND_NA(tgt="2001:db8::0011:22ff:fe33:4455")
    )
    pcap_path = tmp_path / "telemetry.pcap"
    wrpcap(str(pcap_path), [ra_pkt, d6_pkt, host_pkt])

    yang_path = tmp_path / "yang.json"
    yang_path.write_text(json.dumps({"tunnel-mtu": 1200}), encoding="utf-8")

    # 1. recon-monitor offline pcap + yang + blocked-icmp6 JSON
    code = _run_main(monkeypatch, [
        "-t", "recon-monitor",
        "--dry-run",
        "--read-pcap", str(pcap_path),
        "--yang-config", str(yang_path),
        "--blocked-icmp6", "2,135",
        "--srv6-domain", "2001:db8:fe00::/40",
        "--expected-pref64", "64:ff9b::/96",
        "-j",
    ])
    out = capsys.readouterr().out
    assert code == 0, out
    assert spy_send.total == 0
    nodes = json.loads(out)["results"]["nodes"]
    ntypes = {n["type"] for n in nodes}
    assert {"attackModule", "Router", "DHCPv6Server", "Host", "ConfigIssue", "PolicyIssue"}.issubset(
        ntypes
    )
    router = next(n["properties"] for n in nodes if n["type"] == "Router")
    assert router["managed"] is True
    assert router["other_config"] is True
    assert router["mtu"] == 1420
    assert router["withdrawn"] is True
    assert router["pref64_withdrawn"] is True
    assert router["dnssl"] == ["corp.example"]
    assert router["routes"] == ["2001:db8:cafe::/48"]
    assert router["dnr"][0]["adn"] == "dns.example"
    d6_srv = next(n["properties"] for n in nodes if n["type"] == "DHCPv6Server")
    assert "ia-pd" in d6_srv["transition"]
    assert "dnr-144" in d6_srv["transition"]
    assert d6_srv["dnr"][0]["adn"] == "dot.example"
    host = next(n["properties"] for n in nodes if n["type"] == "Host")
    assert host["iid_type"] == "eui64"
    assert host["privacy_risk"] == "high"

    # 2. recon-monitor config/policy audit only (no pcap) in human text mode
    code2 = _run_main(monkeypatch, [
        "-t", "recon-monitor",
        "--dry-run",
        "--yang-config", str(yang_path),
        "--blocked-icmp6", "2",
    ])
    out2 = capsys.readouterr().out
    assert code2 == 0
    assert spy_send.total == 0
    assert "yang" in out2
    assert "policy" in out2
    assert "Packet Too Big" in out2

    # 3. recon-discover offline pcap JSON
    code3 = _run_main(monkeypatch, [
        "-t", "recon-discover",
        "--dry-run",
        "--read-pcap", str(pcap_path),
        "-j",
    ])
    out3 = capsys.readouterr().out
    assert code3 == 0
    assert spy_send.total == 0
    disc_nodes = json.loads(out3)["results"]["nodes"]
    assert any(n["type"] == "Router" for n in disc_nodes)
    assert any(n["type"] == "Host" for n in disc_nodes)

    # 4. text_out._print_findings covers transition-indicator, router extras, plain dhcp6-server
    text_out._print_findings([
        {
            "type": "router", "address": "fe80::1", "mac": "02:00:00:00:00:01",
            "lifetime": 1800, "managed": True, "other_config": True, "mtu": 1420,
            "prefixes": ["2001:db8::/64"], "dns": ["2001:db8::53"],
            "pref64": ["64:ff9b::/96"], "dnssl": ["corp.example"],
            "routes": ["2001:db8:cafe::/48"], "dnr": [{"adn": "dns.example"}],
        },
        {"type": "dhcp6-server", "address": "fe80::2", "mac": "02:00:00:00:00:02"},
        {
            "type": "dhcp6-server", "address": "fe80::3", "mac": "02:00:00:00:00:03",
            "transition": ["ia-pd", "dnr-144"],
        },
        {
            "type": "transition-indicator", "address": "2001:db8::9",
            "indicator": "srv6-domain-breach", "severity": "high",
            "rfc": "RFC 8754", "detail": "untrusted SRH",
        },
        {
            "type": "host", "address": "2001:db8::10", "mac": "02:00:00:00:00:10",
            "via": "nd", "iid_type": "low-byte",
        },
    ])
    rendered = capsys.readouterr().out
    assert "flags=MO" in rendered
    assert "pref64" in rendered
    assert "dnssl" in rendered
    assert "srv6-domain-breach" in rendered
    assert "transition=ia-pd,dnr-144" in rendered
    assert "iid low-byte" in rendered
