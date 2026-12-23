"""Comprehensive unit + integration tests for every plugin's options, methods,
results, help text, and real subprocess CLI execution."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest
from scapy.asn1.asn1 import ASN1_OID, ASN1_STRING
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dhcp6 import (
    DHCP6_Renew,
    DHCP6_Reply,
    DHCP6OptIA_NA,
)
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6EchoReply,
    ICMPv6ND_NA,
    ICMPv6ND_RA,
    ICMPv6NDOptRDNSS,
    IPv6,
)
from scapy.layers.l2 import Ether
from scapy.layers.snmp import SNMP, SNMPresponse, SNMPvarbind
from scapy.utils import rdpcap, wrpcap

from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
from ptjanus6.core.registry import load_registry
from ptjanus6.main import main
from ptjanus6.plugins.dslite.aftr_name_spoof import DSLiteAFTRNameSpoof
from ptjanus6.plugins.mape.ce_exhaust import CEExhaust
from ptjanus6.plugins.mape.s46_spoof import MAPES46Spoof
from ptjanus6.plugins.nd.ra_rogue import RogueRA
from ptjanus6.plugins.recon.discover import ReconDiscover
from ptjanus6.plugins.recon.host_sweep import ReconHostSweep
from ptjanus6.plugins.recon.monitor import ReconMonitor
from ptjanus6.plugins.snmp import _snmp
from ptjanus6.plugins.snmp.enumerate import SNMPTransitionEnum
from ptjanus6.plugins.snmp.recon import SNMPRecon
from ptjanus6.plugins.snmp.set_abuse import SNMPSetAbuse
from ptjanus6.plugins.tunnels.sixrd_provision_spoof import SixrdProvisionSpoof

_REGISTRY = load_registry()
_PLUGINS = _REGISTRY.all()
_PLUGIN_IDS = [p.id for p in _PLUGINS]


def _run_main(monkeypatch, argv) -> int:
    monkeypatch.setattr(sys, "argv", ["ptjanus6", *argv])
    try:
        main()
    except SystemExit as exc:
        return exc.code if exc.code is not None else 0
    return 0


# ===================================================================== plugin branch coverage
def test_nd_ra_rogue_undo_with_rdnss_includes_lifetime_zero_rdnss(spy_send):
    plugin = RogueRA()
    sent = []
    # Capture the packet passed to wire.sendp_l2 by patching it locally
    orig = wire.sendp_l2
    try:
        wire.sendp_l2 = lambda pkt, iface, verbose=False: sent.append(pkt)
        ctx = AttackContext(
            interface="lo",
            mode=RunMode.DRYRUN,
            src_mac="02:aa:bb:cc:dd:ee",
            src_ip="fe80::1",
            opts={
                "prefix": "2001:db8:dead:beef::/64",
                "rdnss": "2001:db8::53",
            },
        )
        undo_fn = plugin.undo(ctx)
        assert undo_fn is not None
        undo_fn()
    finally:
        wire.sendp_l2 = orig
    assert len(sent) == 1
    assert sent[0].haslayer(ICMPv6NDOptRDNSS)
    assert sent[0][ICMPv6NDOptRDNSS].lifetime == 0
    assert sent[0][ICMPv6NDOptRDNSS].dns == ["2001:db8::53"]


def test_mape_ce_exhaust_full_ipv4_and_invalid_psid_bounds():
    plugin = CEExhaust()
    ctx = AttackContext(
        interface="",
        mode=RunMode.DRYRUN,
        src_mac="02:aa:bb:cc:dd:ee",
        src_ip="fe80::1",
        opts={
            "br": "2001:db8:a::1",
            "ce-prefix": "2001:db8:ce00::/40",
            "inner-src": "198.51.100.5",
            "resolver": "8.8.8.8",
            "psid": 0,
            "psid-len": 0,
            "psid-offset": 6,
            "num": 3,
        },
    )
    pkts = plugin.build(ctx)
    assert len(pkts) == 3
    assert [p[UDP].sport for p in pkts] == [1024, 1025, 1026]

    ctx_bad = AttackContext(
        interface="",
        mode=RunMode.DRYRUN,
        src_mac="02:aa:bb:cc:dd:ee",
        src_ip="fe80::1",
        opts={"psid-len": 12, "psid-offset": 6, "num": 1},
    )
    with pytest.raises(ValueError, match="exceed"):
        plugin.build(ctx_bad)


def test_provision_spoof_renew_and_cli_lease_false(monkeypatch, capsys):
    # CLI --lease false must genuinely disable IA_NA (regression test for type=bool fix)
    for mod_id, extra in [
        ("dslite-aftr-name-spoof", ["-aftr-name", "evil.aftr.test", "-lease", "false"]),
        ("mape-s46-spoof", ["-mode", "mape", "-lease", "false"]),
    ]:
        code = _run_main(monkeypatch, ["-t", mod_id, *extra, "-dry-run", "-vv"])
        out = capsys.readouterr().out
        assert code == 0
        assert "Option --lease" not in out or "False" in out

    # Direct verify: Renew handled, Request with lease=False omits IA_NA, None -> []
    aftr = DSLiteAFTRNameSpoof()
    ctx_no_lease = AttackContext(
        interface="", mode=RunMode.DRYRUN, src_mac="02:00:00:00:00:01", src_ip="fe80::1",
        opts={"aftr-name": "evil.test", "preference": 255, "offer": "2001:db8::b4", "lease": False},
    )
    renew = Ether(src="02:00:00:00:00:b4", dst="02:00:00:00:00:01") / IPv6(
        src="fe80::b4", dst="fe80::1"
    ) / UDP(sport=546, dport=547) / DHCP6_Renew(trid=0x777)
    rep = Ether(bytes(aftr.respond(ctx_no_lease, renew)[0]))
    assert rep.haslayer(DHCP6_Reply) and not rep.haslayer(DHCP6OptIA_NA)

    mape = MAPES46Spoof()
    assert mape.respond(ctx_no_lease, None) == []
    rep_m = Ether(bytes(mape.respond(ctx_no_lease, renew)[0]))
    assert rep_m.haslayer(DHCP6_Reply) and not rep_m.haslayer(DHCP6OptIA_NA)
    assert mape.respond(ctx_no_lease, Ether() / IPv6() / UDP()) == []

    # 6rd provision spoof: missing message-type or missing BOOTP returns []
    sixrd = SixrdProvisionSpoof()
    no_mt = Ether() / IP() / UDP(sport=68, dport=67) / BOOTP() / DHCP(options=["end"])
    assert sixrd.respond(ctx_no_lease, no_mt) == []
    no_bootp = Ether() / IP() / UDP(sport=68, dport=67) / DHCP(options=[("message-type", 1), "end"])
    assert sixrd.respond(ctx_no_lease, no_bootp) == []


def test_recon_and_snmp_edge_branches():
    ctx = AttackContext(interface="lo", src_mac="02:11:22:33:44:55", src_ip="fe80::1")
    non_v6 = Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / TCP()

    # recon-discover: non-IPv6 ignored; host without Ether then with Ether fills mac
    disc = ReconDiscover()
    no_eth = IPv6(src="2001:db8::9", dst="fe80::1") / ICMPv6EchoReply()
    with_eth = Ether(src="aa:bb:cc:dd:ee:09", dst="02:11:22:33:44:55") / IPv6(
        src="2001:db8::9", dst="fe80::1"
    ) / ICMPv6EchoReply()
    findings = disc.analyze(ctx, [non_v6, no_eth, with_eth])
    assert len(findings) == 1 and findings[0]["mac"] == "aa:bb:cc:dd:ee:09"

    # recon-host-sweep: empty iids token, non-IPv6, non-NA/Echo packet, missing mac fill
    sweep = ReconHostSweep()
    cands = sweep._candidates(
        AttackContext(interface="lo", opts={"prefix": "2001:db8::/64", "num": 0, "iids": "1,,2"})
    )
    assert cands == ["2001:db8::1", "2001:db8::2"]
    na_no_eth = IPv6(src="fe80::2", dst="fe80::1") / ICMPv6ND_NA(tgt="2001:db8::2")
    na_with_eth = Ether(src="aa:bb:cc:dd:ee:02", dst="02:11:22:33:44:55") / na_no_eth
    unrelated_v6 = Ether() / IPv6(src="2001:db8::5", dst="fe80::1") / UDP(sport=53, dport=53)
    sweep_res = sweep.analyze(ctx, [non_v6, unrelated_v6, na_no_eth, na_with_eth])
    assert len(sweep_res) == 1 and sweep_res[0]["mac"] == "aa:bb:cc:dd:ee:02"

    # recon-monitor: non-IPv6 ignored
    mon = ReconMonitor()
    assert mon.analyze(ctx, [non_v6]) == []

    # snmp sniff filters & sysDescr fill-in on second packet + decode fallback
    recon = SNMPRecon()
    assert "161" in recon.sniff_filter(ctx)
    p1 = Ether() / IPv6(src="2001:db8:a::1", dst="fe80::1") / UDP(sport=161, dport=0xA161) / SNMP(
        version=1, community="public", PDU=SNMPresponse(error=0, varbindlist=[
            SNMPvarbind(oid=ASN1_OID(_snmp.OID_SYSOBJECTID), value=ASN1_OID("1.3.6.1.4.1.1"))
        ])
    )
    p2 = Ether() / IPv6(src="2001:db8:a::1", dst="fe80::1") / UDP(sport=161, dport=0xA161) / SNMP(
        version=1, community="public", PDU=SNMPresponse(error=0, varbindlist=[
            SNMPvarbind(oid=ASN1_OID(_snmp.OID_SYSDESCR), value=ASN1_STRING(b"LateDescr"))
        ])
    )
    res_snmp = recon.analyze(
        AttackContext(interface="lo", opts={"agent": "2001:db8:a::1"}), [p1, p2]
    )
    assert res_snmp[0]["sysDescr"] == "LateDescr"

    enum = SNMPTransitionEnum()
    assert "161" in enum.sniff_filter(ctx)
    set_ab = SNMPSetAbuse()
    assert "161" in set_ab.sniff_filter(ctx)

    bad_utf8 = Ether(bytes(Ether() / IPv6() / UDP() / SNMP(
        version=1, community="public", PDU=SNMPresponse(error=0, varbindlist=[
            SNMPvarbind(oid=ASN1_OID("1.3.6.1.2.1.1.1.0"), value=ASN1_STRING(b"\xff\xfe\xfd"))
        ])
    )))
    vbs = list(_snmp.response_varbinds(bad_utf8))
    assert len(vbs) == 1 and "\ufffd" in vbs[0][1]


# ===================================================================== ALL 49 plugins: help/opts
@pytest.mark.parametrize("cls", _PLUGINS, ids=_PLUGIN_IDS)
def test_every_plugin_help_lists_all_its_options(cls, monkeypatch, capsys):
    p = cls()
    code = _run_main(monkeypatch, ["-t", cls.id, "-h"])
    out = capsys.readouterr().out
    assert code == 0, f"{cls.id}: -t <id> -h failed"
    assert cls.id in out
    for opt in p.options():
        assert opt.name in out, f"{cls.id}: option '{opt.name}' missing from -h output"

    with pytest.raises(SystemExit) as exc:
        monkeypatch.setattr(sys, "argv", ["ptjanus6", cls.category, cls.id, "--help"])
        main()
    assert exc.value.code == 0
    sub_out = capsys.readouterr().out
    for opt in p.options():
        assert f"--{opt.name}" in sub_out


def _sample_opt_args(cls, tmp_path=None) -> list[str]:
    """Generate non-default valid CLI flags for every option declared by ``cls``."""
    argv: list[str] = []
    for opt in cls().options():
        flag = f"--{opt.name}"
        if opt.is_flag:
            argv.append(flag)
        elif opt.choices:
            # Pick a non-default choice when multiple exist
            non_def = [c for c in opt.choices if c != opt.default]
            argv.extend([flag, str(non_def[0] if non_def else opt.choices[0])])
        elif opt.type is bool:
            argv.extend([flag, "false" if opt.default else "true"])
        elif opt.type is int:
            val = (
                2
                if opt.name == "num"
                else (int(opt.default) + 1 if opt.default is not None else 1234)
            )
            # Keep bounded fields valid
            if opt.name == "preference":
                val = 200
            elif opt.name == "segleft":
                val = 2
            elif opt.name in ("psid-len",):
                val = 4
            elif opt.name in ("psid-offset",):
                val = 6
            elif opt.name in ("rule-ipv6-len", "sixrd-prefixlen"):
                val = 40
            elif opt.name in ("rule-ipv4-len", "ipv4-masklen"):
                val = 16
            elif opt.name in ("dmr-len",):
                val = 96
            elif opt.name in ("ea-len",):
                val = 12
            elif opt.name in ("fragsize",):
                val = 48
            elif opt.name in ("size",):
                val = 256
            elif opt.name in ("hoplimit",):
                val = 64
            argv.extend([flag, str(val)])
        elif opt.name in ("id", "otype"):
            argv.extend([flag, "0x80" if opt.name == "otype" else "0x1234"])
        elif opt.name in ("prefix", "src-prefix", "delegated-prefix", "clat-prefix",
                          "ce-prefix", "isatap-prefix", "sixrd-prefix"):
            if opt.default and "/96" in str(opt.default):
                argv.extend([flag, "2001:db8:64::/96"])
            elif opt.default and "/40" in str(opt.default):
                argv.extend([flag, "2001:db8:cf00::/40"])
            elif opt.default and "/32" in str(opt.default):
                argv.extend([flag, "2001:db8:7000::/32"])
            elif opt.default and "/" not in str(opt.default):
                argv.extend([flag, "2001:db8:6001::"])
            else:
                argv.extend([flag, "2001:db8:42::/64"])
        elif opt.name in ("mac", "dst-mac", "router-mac", "victim-mac",
                          "aftr-mac", "br-mac", "agent-mac", "server-mac"):
            argv.extend([flag, "02:de:ad:be:ef:01"])
        elif opt.name in ("inner-src", "inner-dst") and cls.category == "tunnels":
            argv.extend([flag, "2001:db8:99::1" if opt.name == "inner-src" else "2001:db8:99::2"])
        elif opt.name == "resolver" and cls.category in ("dhcpv6", "nd"):
            argv.extend([flag, "2001:db8:dead::99"])     # DNR encrypted-DNS resolver is IPv6
        elif opt.name == "flowlabel":
            argv.extend([flag, "0xabcde"])               # 20-bit IPv6 Flow Label (hex)
        elif opt.name == "target4":
            argv.extend([flag, "198.51.100.42"])         # policy-parity dual-stack IPv4 target
        elif opt.name == "target6":
            argv.extend([flag, "2001:db8:99::99"])       # policy-parity dual-stack IPv6 target
        elif opt.name == "ports":
            argv.extend([flag, "22,443"])                # policy-parity TCP port list
        elif opt.name == "dns" and cls.category == "tunnels":
            argv.extend([flag, "198.51.100.53"])
        elif opt.name in ("v4-src", "v4-dst", "inner-src", "inner-dst", "resolver",
                          "outer-src", "outer-dst", "spoof-v4", "r1-v4", "r2-v4",
                          "server-ip", "router", "sixrd-br", "netmask", "rule-ipv4", "ce-v4"):
            if opt.name == "netmask":
                argv.extend([flag, "255.255.0.0"])
            elif opt.name == "router" and cls.category == "nd":
                argv.extend([flag, "fe80::2"])
            elif opt.name == "offer" and cls.category == "tunnels":
                argv.extend([flag, "192.0.2.155"])
            else:
                argv.extend([flag, "198.51.100.42"])
        elif opt.name == "offer":
            off = ("192.0.2.155" if cls.category in ("tunnels", "dhcpv4")
                   else "2001:db8:dead::200")
            argv.extend([flag, off])
        elif opt.name in ("group",):
            argv.extend([flag, "ff02::1"])
        elif opt.name in ("waypoints",):
            argv.extend([flag, "2001:db8::10,2001:db8::20"])
        elif opt.name in ("iids",):
            argv.extend([flag, "1,fffe"])
        elif opt.name in ("communities",):
            argv.extend([flag, "public,secret"])
        elif opt.name in ("oid", "base-oid"):
            argv.extend([flag, "1.3.6.1.2.1.1.1.0"])
        elif opt.name in ("value",):
            argv.extend([flag, "1"])
        elif opt.name in ("aftr-name",):
            argv.extend([flag, "rogue.aftr.test"])
        elif opt.name == "read-pcap":
            in_pcap = tmp_path / f"{cls.id}-sample-in.pcap"
            pkt = (
                Ether(src="02:00:00:00:00:01", dst="33:33:00:00:00:01")
                / IPv6(src="fe80::1", dst="ff02::1", hlim=255)
                / ICMPv6ND_RA(routerlifetime=1800)
            )
            wrpcap(str(in_pcap), [pkt])
            argv.extend([flag, str(in_pcap)])
        elif opt.name == "yang-config":
            yang_file = tmp_path / f"{cls.id}-sample-yang.json"
            yang_file.write_text(json.dumps({
                "ietf-dslite:b4-address-change-limit": 1800,
                "max-softwire-per-subscriber": 1,
                "tunnel-mtu": 1452,
                "port-quota": 2048,
            }), encoding="utf-8")
            argv.extend([flag, str(yang_file)])
        elif opt.name == "blocked-icmp6":
            argv.extend([flag, "2,134"])
        elif opt.name == "srv6-domain":
            argv.extend([flag, "2001:db8:fe00::/40"])
        elif opt.name == "expected-pref64":
            argv.extend([flag, "64:ff9b::/96"])
        elif opt.name in ("data", "name", "community"):
            argv.extend([flag, "customval"])
        elif opt.default is None or ":" in str(opt.default):
            # IPv6 address option (src, dst, reflect, rdnss, victim, etc.)
            argv.extend([flag, "2001:db8:99::99"])
        else:
            argv.extend([flag, "0x80" if "otype" in opt.name else "custom"])
    return argv


@pytest.mark.parametrize("cls", _PLUGINS, ids=_PLUGIN_IDS)
def test_every_plugin_custom_options_cli_dryrun_json_and_pcap(
    cls, monkeypatch, capsys, spy_send, tmp_path
):
    """Exercise EVERY plugin's custom options through real CLI parsing -> build/respond ->
    JSON output + pcap serialization, ensuring zero sends."""
    opt_argv = _sample_opt_args(cls, tmp_path)
    pcap = tmp_path / f"{cls.id}-custom.pcap"
    code = _run_main(monkeypatch, ["-t", cls.id, *opt_argv, "-dry-run", "-pcap", str(pcap), "-j"])
    out = capsys.readouterr().out

    assert code == 0, f"{cls.id} failed with custom options {opt_argv}: {out}"
    assert spy_send.total == 0
    data = json.loads(out)
    props = data["results"]["nodes"][0]["properties"]
    assert props["id"] == cls.id
    assert props["mode"] == "dry-run"
    assert props["packetsSent"] == 0
    if pcap.exists():
        pkts = rdpcap(str(pcap))
        assert len(pkts) == props["packetsBuilt"]
        for pkt in pkts:
            assert bytes(pkt)


# ===================================================================== real subprocess integration
def test_real_subprocess_cli_end_to_end(tmp_path):
    """Invoke the real CLI in fresh OS child processes to verify packaging, entrypoint,
    stdout/JSON contracts, artifact generation, and the send-precondition exit code."""
    # 1. list -j
    r_list = subprocess.run(
        [sys.executable, "-m", "ptjanus6", "list", "-j"],
        capture_output=True, text=True, check=False, timeout=20,
    )
    assert r_list.returncode == 0, r_list.stderr
    listed = json.loads(r_list.stdout)
    assert listed["total"] == 57

    # 2. flat dry-run with -o artifact dir + -j
    outdir = tmp_path / "subproc_out"
    r_dry = subprocess.run(
        [
            sys.executable, "-m", "ptjanus6",
            "-t", "nd-ra-rogue",
            "-prefix", "2001:db8:cafe::/64",
            "-dns", "2001:db8:cafe::53",
            "-o", str(outdir),
            "-dry-run",
            "-j",
        ],
        capture_output=True, text=True, check=False, timeout=20,
    )
    assert r_dry.returncode == 0, r_dry.stderr
    dry_json = json.loads(r_dry.stdout)
    props = dry_json["results"]["nodes"][0]["properties"]
    assert props["id"] == "nd-ra-rogue"
    assert props["mode"] == "dry-run"
    assert props["packetsBuilt"] == 1
    assert props["packetsSent"] == 0
    assert (outdir / "nd-ra-rogue.pcap").exists()
    assert (outdir / "ptjanus6-output.json").exists()
    assert len(rdpcap(str(outdir / "nd-ra-rogue.pcap"))) == 1

    # 3. attack is the default, but sending with no --interface refuses (exit 2, pure JSON)
    r_refuse = subprocess.run(
        [sys.executable, "-m", "ptjanus6", "nat64", "pref64-rogue", "-j"],
        capture_output=True, text=True, check=False, timeout=20,
    )
    assert r_refuse.returncode == 2
    err_json = json.loads(r_refuse.stdout)
    assert err_json["status"] == "error"
    assert "interface" in err_json["message"].lower()
