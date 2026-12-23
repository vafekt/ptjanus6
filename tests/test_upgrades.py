"""Tests for every upgraded capability, RFC encoding, and newly added plugin/CLI option."""
from __future__ import annotations

import json
import sys
from ipaddress import IPv4Address

import pytest
from scapy.asn1.asn1 import ASN1_IPADDRESS, ASN1_OID
from scapy.layers.dhcp import DHCP
from scapy.layers.dhcp6 import (
    DHCP6_InfoRequest,
    DHCP6_Reply,
    DHCP6_Request,
    DHCP6_Solicit,
    DHCP6OptClientId,
    DHCP6OptDNSDomains,
    DHCP6OptDNSServers,
    DHCP6OptIA_NA,
    DHCP6OptIA_PD,
    DHCP6OptRapidCommit,
    DUID_LL,
)
from scapy.layers.inet import TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6NDOptDNSSL,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptMTU,
    ICMPv6NDOptPREF64,
    ICMPv6NDOptRDNSS,
    ICMPv6PacketTooBig,
    IPv6,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
)
from scapy.layers.l2 import Ether
from scapy.layers.snmp import SNMP, SNMPbulk, SNMPget, SNMPset
from scapy.utils import rdpcap

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
from ptjanus6.main import main
from ptjanus6.plugins.dhcpv6.rogue_server import RogueDHCPv6Server
from ptjanus6.plugins.dhcpv6.starvation import DHCPv6Starvation
from ptjanus6.plugins.exthdr.raguard_evasion import RAGuardEvasion
from ptjanus6.plugins.frag.flood import FragmentFlood
from ptjanus6.plugins.frag.tiny import TinyFragment
from ptjanus6.plugins.icmpv6.ptb_blackhole import PacketTooBigBlackhole
from ptjanus6.plugins.mape.s46_spoof import MAPES46Spoof
from ptjanus6.plugins.nat64.pref64_rogue import RoguePref64
from ptjanus6.plugins.nd.dad_dos import DADDenial
from ptjanus6.plugins.nd.na_spoof import NASpoof
from ptjanus6.plugins.nd.ra_rogue import RogueRA
from ptjanus6.plugins.recon.discover import ReconDiscover
from ptjanus6.plugins.recon.host_sweep import ReconHostSweep
from ptjanus6.plugins.recon.monitor import ReconMonitor
from ptjanus6.plugins.snmp.enumerate import SNMPTransitionEnum
from ptjanus6.plugins.snmp.recon import SNMPRecon
from ptjanus6.plugins.snmp.set_abuse import SNMPSetAbuse
from ptjanus6.plugins.tunnels.sixrd_provision_spoof import SixrdProvisionSpoof

SRC_MAC = "02:aa:bb:cc:dd:ee"
SRC_IP = "fe80::1"


def _run_main(monkeypatch, argv) -> int:
    monkeypatch.setattr(sys, "argv", ["ptjanus6", *argv])
    try:
        main()
    except SystemExit as exc:
        return exc.code if exc.code is not None else 0
    return 0


# ===================================================================== wire RFC 6052 + lw4o6
@pytest.mark.parametrize(
    "pref64,ipv4,expected",
    [
        ("2001:db8:122:344::/96", "192.0.2.33", "2001:db8:122:344::c000:221"),
        ("2001:db8:122:344::/64", "192.0.2.33", "2001:db8:122:344:c0:2:2100:0"),
        ("2001:db8:122:300::/56", "192.0.2.33", "2001:db8:122:3c0:0:221::"),
        ("2001:db8:122::/48", "192.0.2.33", "2001:db8:122:c000:2:2100::"),
        ("2001:db8:100::/40", "192.0.2.33", "2001:db8:1c0:2:21::"),
        ("2001:db8::/32", "192.0.2.33", "2001:db8:c000:221::"),
    ],
)
def test_embed_ipv4_all_rfc6052_prefix_lengths(pref64, ipv4, expected):
    assert wire.embed_ipv4(pref64, ipv4) == expected


def test_s46_v4v6bind_exact_tlv():
    tlv = wire.s46_v4v6bind("198.51.100.5", "2001:db8:ce00::", 40)
    assert tlv[:2] == b"\x00\x5c"  # code 92
    assert tlv[4:8] == IPv4Address("198.51.100.5").packed
    assert tlv[8] == 40
    assert tlv[9:] == bytes.fromhex("20010db8ce")


# ===================================================================== CLI multi-pcap + list -ts
def test_cli_multi_module_pcap_combines_packets_and_t_list_filters(
    monkeypatch, capsys, spy_send, tmp_path
):
    pcap = tmp_path / "combined.pcap"
    rc = _run_main(
        monkeypatch,
        ["-t", "nd-ra-rogue", "nat64-pref64-rogue", "-dry-run", "-pcap", str(pcap), "-j"],
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert spy_send.total == 0
    data = json.loads(out)
    assert len(data["results"]["nodes"]) == 2
    assert len(rdpcap(str(pcap))) == 2

    rc_list = _run_main(monkeypatch, ["-t", "list", "nat64", "-j"])
    assert rc_list == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["total"] == 4
    assert all(m["category"] == "nat64" for m in listed["modules"])


# ===================================================================== ND upgrades
def test_nd_ra_rogue_managed_other_dnssl_mtu_multi_rdnss_unicast():
    p = RogueRA()
    ctx = AttackContext(
        interface="lo",
        mode=RunMode.DRYRUN,
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={
            "prefix": "2001:db8:1::/64",
            "lifetime": 1200,
            "preference": "medium",
            "rdnss": "2001:db8::53,2001:db8::54",
            "dnssl": "corp.example,lab.example",
            "mtu": 1400,
            "managed": True,
            "other-config": True,
            "dst": "fe80::55",
            "dst-mac": "02:00:00:00:00:55",
        },
    )
    pkt = Ether(bytes(p.build(ctx)[0]))
    assert pkt[Ether].dst == "02:00:00:00:00:55"
    assert pkt[IPv6].dst == "fe80::55"
    assert pkt[ICMPv6ND_RA].M == 1 and pkt[ICMPv6ND_RA].O == 1
    assert pkt[ICMPv6NDOptRDNSS].dns == ["2001:db8::53", "2001:db8::54"]
    assert [d.decode() if isinstance(d, bytes) else d for d in pkt[ICMPv6NDOptDNSSL].searchlist]
    assert pkt[ICMPv6NDOptMTU].mtu == 1400

    # undo preserves destination and clears DNSSL/RDNSS lifetimes
    sent = []
    orig = wire.sendp_l2
    try:
        wire.sendp_l2 = lambda pk, iface, verbose=False: sent.append(pk)
        p.undo(ctx)()
    finally:
        wire.sendp_l2 = orig
    u = Ether(bytes(sent[0]))
    assert u[IPv6].dst == "fe80::55"
    assert u[ICMPv6ND_RA].routerlifetime == 0
    assert u[ICMPv6NDOptDNSSL].lifetime == 0


def test_nd_dad_dos_target_filter_and_custom_lladdr():
    p = DADDenial()
    ctx = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={"target-addr": "2001:db8::42", "lladdr": "02:de:ad:be:ef:42"},
    )
    trig_other = (
        Ether(src="02:00:00:00:00:aa", dst="33:33:ff:00:00:99")
        / IPv6(src="::", dst="ff02::1:ff00:99", hlim=255)
        / ICMPv6ND_NS(tgt="2001:db8::99")
    )
    assert p.respond(ctx, trig_other) == []
    rep = Ether(bytes(p.respond(ctx, p.synthetic_trigger(ctx))[0]))
    assert rep[ICMPv6ND_NA].tgt == "2001:db8::42"
    assert rep[ICMPv6NDOptDstLLAddr].lladdr == "02:de:ad:be:ef:42"


def test_nd_na_spoof_solicited_and_custom_lladdr():
    p = NASpoof()
    ctx = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={
            "impersonate": "fe80::1",
            "victim": "ff02::1",
            "solicited": True,
            "lladdr": "02:00:00:de:ad:00",
        },
    )
    pkt = Ether(bytes(p.build(ctx)[0]))
    assert pkt[ICMPv6ND_NA].S == 1
    assert pkt[ICMPv6NDOptDstLLAddr].lladdr == "02:00:00:de:ad:00"


# ===================================================================== DHCPv6 upgrades
def test_dhcpv6_rogue_server_inforeq_rapid_commit_and_dnssl():
    p = RogueDHCPv6Server()
    ctx = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={
            "dns": "2001:db8::53,2001:db8::54",
            "domain-search": "corp.example",
            "offer": "2001:db8::1000",
            "lease": True,
            "valid-lifetime": 900,
            "preference": 255,
        },
    )
    inforeq = Ether(
        bytes(
            Ether(src="02:00:00:00:00:11", dst="33:33:00:01:00:02")
            / IPv6(src="fe80::11", dst="ff02::1:2")
            / UDP(sport=546, dport=547)
            / DHCP6_InfoRequest(trid=0x123)
            / DHCP6OptClientId(duid=DUID_LL(lladdr="02:00:00:00:00:11"))
        )
    )
    rep_info = Ether(bytes(p.respond(ctx, inforeq)[0]))
    assert rep_info.haslayer(DHCP6_Reply)
    assert not rep_info.haslayer(DHCP6OptIA_NA)
    assert rep_info[DHCP6OptDNSServers].dnsservers == ["2001:db8::53", "2001:db8::54"]
    assert rep_info.haslayer(DHCP6OptDNSDomains)

    rapid_sol = Ether(
        bytes(
            Ether(src="02:00:00:00:00:12", dst="33:33:00:01:00:02")
            / IPv6(src="fe80::12", dst="ff02::1:2")
            / UDP(sport=546, dport=547)
            / DHCP6_Solicit(trid=0x456)
            / DHCP6OptClientId(duid=DUID_LL(lladdr="02:00:00:00:00:12"))
            / DHCP6OptIA_NA(iaid=1)
            / DHCP6OptRapidCommit()
        )
    )
    rep_rapid = Ether(bytes(p.respond(ctx, rapid_sol)[0]))
    assert rep_rapid.haslayer(DHCP6_Reply)
    assert rep_rapid.haslayer(DHCP6OptRapidCommit)
    assert rep_rapid[DHCP6OptIA_NA].ianaopts[0].validlft == 900

    # lease=False omits IA_NA even on Request
    ctx_nolease = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={"dns": "2001:db8::53", "lease": False, "preference": 255},
    )
    req = Ether(
        bytes(
            Ether(src="02:00:00:00:00:12", dst=SRC_MAC)
            / IPv6(src="fe80::12", dst=SRC_IP)
            / UDP(sport=546, dport=547)
            / DHCP6_Request(trid=0x789)
            / DHCP6OptIA_NA(iaid=1)
        )
    )
    rep_nolease = Ether(bytes(p.respond(ctx_nolease, req)[0]))
    assert not rep_nolease.haslayer(DHCP6OptIA_NA)


def test_dhcpv6_starvation_ia_pd_and_both():
    p = DHCPv6Starvation()
    pkts_pd = p.build(AttackContext(interface="lo", opts={"num": 2, "ia-type": "pd"}))
    assert len(pkts_pd) == 2
    assert all(pk.haslayer(DHCP6OptIA_PD) and not pk.haslayer(DHCP6OptIA_NA) for pk in pkts_pd)

    pkts_both = p.build(AttackContext(interface="lo", opts={"num": 2, "ia-type": "both"}))
    assert all(pk.haslayer(DHCP6OptIA_PD) and pk.haslayer(DHCP6OptIA_NA) for pk in pkts_both)


# ===================================================================== exthdr / frag / ptb / nat64
def test_raguard_evasion_hbh_and_hbh_frag_and_rdnss():
    p = RAGuardEvasion()
    ctx_hbh = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={"method": "hbh", "rdnss": "2001:db8::53"},
    )
    pkts_hbh = p.build(ctx_hbh)
    assert len(pkts_hbh) == 1
    rt = Ether(bytes(pkts_hbh[0]))
    assert rt.haslayer(IPv6ExtHdrHopByHop) and rt.haslayer(ICMPv6NDOptRDNSS)

    ctx_frag = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={"method": "hbh-frag", "fragsize": 64},
    )
    frags = p.build(ctx_frag)
    assert len(frags) > 1
    assert Ether(bytes(frags[0])).haslayer(IPv6ExtHdrFragment)


def test_frag_tiny_tcp_udp_and_frag_flood_src_prefix():
    tiny = TinyFragment()
    tcp_frags = tiny.build(
        AttackContext(
            interface="lo", src_mac=SRC_MAC, src_ip=SRC_IP, opts={"proto": "tcp", "dport": 443}
        )
    )
    assert len(tcp_frags) > 1
    assert any(TCP in f or f[IPv6ExtHdrFragment].nh == 60 for f in tcp_frags)

    udp_frags = tiny.build(
        AttackContext(
            interface="lo", src_mac=SRC_MAC, src_ip=SRC_IP, opts={"proto": "udp", "dport": 53}
        )
    )
    assert len(udp_frags) > 1

    flood = FragmentFlood()
    fpkts = flood.build(
        AttackContext(
            interface="lo",
            src_mac=SRC_MAC,
            src_ip=SRC_IP,
            opts={"num": 4, "size": 64, "src-prefix": "2001:db8:beef::/64"},
        )
    )
    assert len({pk[IPv6].src for pk in fpkts}) > 1


def test_icmpv6_ptb_blackhole_tcp_udp_and_router_src():
    p = PacketTooBigBlackhole()
    raw_tcp = p.build(
        AttackContext(
            interface="lo",
            src_mac=SRC_MAC,
            src_ip=SRC_IP,
            targets=["2001:db8::10"],
            opts={
                "dest": "2001:db8:99::1",
                "mtu": 1280,
                "proto": "tcp",
                "sport": 55555,
                "dport": 8443,
                "router-src": "2001:db8:1::1",
            },
        )
    )[0]
    assert raw_tcp[TCP].sport == 55555 and raw_tcp[TCP].dport == 8443
    pkt = Ether(bytes(raw_tcp))
    assert pkt[IPv6].src == "2001:db8:1::1"
    assert pkt.haslayer(ICMPv6PacketTooBig)

    raw_udp = p.build(
        AttackContext(
            interface="lo",
            src_mac=SRC_MAC,
            src_ip=SRC_IP,
            opts={"proto": "udp", "sport": 4444, "dport": 53},
        )
    )[0]
    assert raw_udp[UDP].sport == 4444 and raw_udp[UDP].dport == 53
    assert Ether(bytes(raw_udp)).haslayer(ICMPv6PacketTooBig)

    raw_icmp = p.build(
        AttackContext(interface="lo", src_mac=SRC_MAC, src_ip=SRC_IP, opts={"proto": "icmp6"})
    )[0]
    assert Ether(bytes(raw_icmp)).haslayer(ICMPv6PacketTooBig)


def test_nat64_pref64_rogue_preference_and_undo():
    p = RoguePref64()
    assert p.undoable is True
    ctx = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={"prefix": "2001:db8:64::/64", "lifetime": 1600, "preference": "low"},
    )
    pkt = Ether(bytes(p.build(ctx)[0]))
    assert pkt[ICMPv6ND_RA].prf == 3
    assert pkt[ICMPv6NDOptPREF64].plc == 1

    sent = []
    orig = wire.sendp_l2
    try:
        wire.sendp_l2 = lambda pk, iface, verbose=False: sent.append(pk)
        p.undo(ctx)()
    finally:
        wire.sendp_l2 = orig
    u = Ether(bytes(sent[0]))
    assert u[ICMPv6ND_RA].routerlifetime == 0
    assert u[ICMPv6NDOptPREF64].scaledlifetime == 0


# ===================================================================== lw4o6 / 6rd / recon / snmp
def test_mape_s46_spoof_lw4o6_container():
    p = MAPES46Spoof()
    ctx = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={
            "mode": "lw4o6",
            "br": "2001:db8:ba5e::1",
            "ce-v4": "198.51.100.77",
            "rule-ipv6": "2001:db8:ce00::",
            "rule-ipv6-len": 40,
            "lease": True,
        },
    )
    adv = Ether(bytes(p.respond(ctx, p.synthetic_trigger(ctx))[0]))
    cont = adv.getlayer("DHCP6OptUnknown")
    assert cont.optcode == wire.OPTION_S46_CONT_LW == 96
    assert wire.s46_v4v6bind("198.51.100.77", "2001:db8:ce00::", 40) in bytes(cont.data)


def test_sixrd_provision_spoof_multi_br_and_dns():
    p = SixrdProvisionSpoof()
    ctx = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={
            "sixrd-br": "192.0.2.254, 198.51.100.2",
            "sixrd-prefix": "2001:6d::",
            "sixrd-prefixlen": 32,
            "ipv4-masklen": 8,
            "dns": "192.0.2.53",
        },
    )
    offer = Ether(bytes(p.respond(ctx, p.synthetic_trigger(ctx))[0]))
    opts_dict = {o[0]: o[1] for o in offer[DHCP].options if isinstance(o, tuple)}
    assert opts_dict["name_server"] == "192.0.2.53"
    opt212 = opts_dict.get(212) or opts_dict.get("option-6rd")
    assert len(opt212) == 2 + 16 + 8


def test_recon_extracts_pref64_and_transition_dhcp_and_sweep_start():
    ra = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:01", dst="33:33:00:00:00:01")
            / IPv6(src="fe80::1", dst="ff02::1", hlim=255)
            / ICMPv6ND_RA(routerlifetime=1800)
            / ICMPv6NDOptPREF64(prefix="64:ff9b::", plc=0, scaledlifetime=225)
        )
    )
    disc = ReconDiscover()
    res = disc.analyze(AttackContext(interface="lo", src_ip="fe80::99"), [ra])
    assert res[0]["pref64"] == ["64:ff9b::/96"]

    adv_aftr = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:53", dst=SRC_MAC)
            / IPv6(src="fe80::53", dst=SRC_IP)
            / UDP(sport=547, dport=546)
            / DHCP6_Reply(trid=1)
            / wire.aftr_name_option("aftr.isp.example")
            / wire.s46_cont_mape([], [wire.s46_br("2001:db8:ba5e::1")])
        )
    )
    mon = ReconMonitor()
    mon_res = mon.analyze(AttackContext(interface="lo"), [ra, adv_aftr])
    router = next(f for f in mon_res if f["type"] == "router")
    srv = next(f for f in mon_res if f["type"] == "dhcp6-server")
    assert router["pref64"] == ["64:ff9b::/96"]
    assert "aftr-name" in srv["transition"]
    assert "s46-94" in srv["transition"]

    sweep = ReconHostSweep()
    cands = sweep._candidates(
        AttackContext(interface="lo", opts={"prefix": "2001:db8::/64", "start": 100, "num": 3})
    )
    assert cands == ["2001:db8::64", "2001:db8::65", "2001:db8::66"]
    with pytest.raises(ValueError, match="start"):
        sweep._candidates(AttackContext(interface="lo", opts={"start": -1}))


def test_snmp_custom_port_and_set_abuse_ip_and_oid_vtypes():
    ctx_r = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={"agent": "2001:db8::1", "communities": "public", "port": 1161},
    )
    recon = SNMPRecon()
    assert "1161" in recon.sniff_filter(ctx_r)
    r_pkt = Ether(bytes(recon.build(ctx_r)[0]))
    assert r_pkt[UDP].dport == 1161
    assert isinstance(SNMP(bytes(r_pkt[UDP].payload)).PDU, SNMPget)

    enum = SNMPTransitionEnum()
    ctx_e = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={"agent": "2001:db8::1", "mib": "dslite", "port": 1161, "max-rows": 10},
    )
    assert "1161" in enum.sniff_filter(ctx_e)
    e_pkt = Ether(bytes(enum.build(ctx_e)[0]))
    assert e_pkt[UDP].dport == 1161
    assert isinstance(SNMP(bytes(e_pkt[UDP].payload)).PDU, SNMPbulk)

    sa = SNMPSetAbuse()
    ctx_ip = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={"agent": "2001:db8::1", "value": "192.0.2.99", "vtype": "ip", "port": 2161},
    )
    pkt_ip = Ether(bytes(sa.build(ctx_ip)[0]))
    assert pkt_ip[UDP].dport == 2161
    snmp_ip = SNMP(bytes(pkt_ip[UDP].payload))
    assert isinstance(snmp_ip.PDU, SNMPset)
    assert isinstance(snmp_ip.PDU.varbindlist[0].value, ASN1_IPADDRESS)

    ctx_oid = AttackContext(
        interface="lo",
        src_mac=SRC_MAC,
        src_ip=SRC_IP,
        opts={"agent": "2001:db8::1", "value": "1.3.6.1.4.1.99", "vtype": "oid"},
    )
    pkt_oid = Ether(bytes(sa.build(ctx_oid)[0]))
    assert isinstance(pkt_oid[SNMP].PDU.varbindlist[0].value, ASN1_OID)
