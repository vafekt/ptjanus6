"""Comprehensive tests for output/text.py, output/json.py, and main.py CLI paths."""
from __future__ import annotations

import argparse
import builtins
import json
import logging
import os
import sys

import pytest
from ptlibs.ptjsonlib import PtJsonLib
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6

from ptjanus6 import main as cli
from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, AttackResult, RunMode
from ptjanus6.core.registry import load_registry
from ptjanus6.output import json as json_out
from ptjanus6.output import text as text_out
from ptjanus6.plugins.nd.ra_rogue import RogueRA


def _run_main(monkeypatch, argv) -> int:
    monkeypatch.setattr(sys, "argv", ["ptjanus6", *argv])
    try:
        cli.main()
    except SystemExit as exc:
        return exc.code if exc.code is not None else 0
    return 0


# ===================================================================== output/json.py
def test_json_skips_non_dict_findings_and_maps_all_node_types():
    plugin = RogueRA()
    ctx = AttackContext(interface="", ipv4=True, ipv6=True)
    result = AttackResult(
        plugin_id=plugin.id,
        mode=RunMode.DRYRUN,
        packets_built=1,
        findings=[
            "not-a-dict",
            {"type": "router", "address": "fe80::1"},
            {"type": "host", "address": "fe80::2"},
            {"type": "snmp-agent", "address": "2001:db8::1"},
            {"type": "mib-object", "oid": "1.3.6", "value": "x"},
            {"type": "snmp-set-result", "oid": "1.3.6", "value": "2"},
            {"type": "dhcp6-server", "address": "fe80::53"},
            {"type": "dhcp6-client", "address": "fe80::99"},
            {"type": "custom-unknown", "address": "fe80::77"},
        ],
    )
    data = json.loads(json_out.build_json(PtJsonLib(), plugin, result, ctx=ctx))
    assert data["results"]["properties"]["ipMode"] == "IPv4+IPv6"
    types = [n["type"] for n in data["results"]["nodes"]]
    assert types == [
        "attackModule",
        "Router",
        "Host",
        "SNMPAgent",
        "MIBObject",
        "SNMPSetResult",
        "DHCPv6Server",
        "DHCPv6Client",
        "Finding",
    ]


# ===================================================================== output/text.py
def test_text_logo_guard_warnings_errors_and_tables(monkeypatch, capsys):
    text_out.reset_logo_state()
    text_out.display_logo("ptjanus6", "0.1.0")
    first = capsys.readouterr().out
    assert first != ""
    text_out.display_logo("ptjanus6", "0.1.0")
    assert capsys.readouterr().out == ""
    text_out.reset_logo_state()

    text_out.print_warnings([], condition=True)
    text_out.print_warnings(["w"], condition=False)
    text_out.print_errors([], condition=True)
    text_out.print_errors(["e"], condition=False)
    assert capsys.readouterr().out == ""

    text_out.print_warnings(["warn one"], condition=True)
    text_out.print_errors(["err one"], condition=True)
    out = capsys.readouterr().out
    assert "warn one" in out and "err one" in out

    # Empty grid table / kv rows
    text_out._grid_table([], ["A", "B"])
    text_out._print_kv_rows([])
    assert capsys.readouterr().out == ""

    # Fallback when tabulate cannot be imported
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "tabulate":
            raise ImportError("no tabulate")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    text_out._grid_table([["c1", "c2"]], ["H1", "H2"])
    assert "c1 | c2" in capsys.readouterr().out
    monkeypatch.setattr(builtins, "__import__", real_import)

    # _align_help_sections with empty col1
    aligned = text_out._align_help_sections([[("-a", "", "description")]])
    assert aligned == [[["-a", "description"]]]


def test_text_print_report_attack_interrupted_gt20_and_all_findings(capsys):
    plugin = RogueRA()
    pkt = wire.ether_for(wire.ALL_NODES, wire.PLACEHOLDER_MAC) / IPv6(
        src="fe80::1", dst=wire.ALL_NODES
    ) / ICMPv6EchoRequest()
    result = AttackResult(
        plugin_id=plugin.id,
        mode=RunMode.ATTACK,
        packets=[pkt] * 25,
        packets_built=25,
        packets_sent=10,
        pcap_path="/tmp/test.pcap",
        interrupted=True,
        notes=["note 1"],
        findings=[
            {"type": "router", "address": "fe80::1", "mac": "aa:bb:cc:dd:ee:01",
             "lifetime": 1800, "prefixes": ["2001:db8::/64"], "dns": ["2001:db8::53"]},
            {"type": "host", "address": "2001:db8::2",
             "mac": "aa:bb:cc:dd:ee:02", "via": "echo-reply"},
            {"type": "snmp-agent", "address": "2001:db8::3",
             "community": "public", "sysDescr": "RouterOS"},
            {"type": "mib-object", "mib": "dslite",
             "oid": "1.3.6.1.2.1.240.1.2.1", "value": "10.0.0.1"},
            {"type": "snmp-set-result", "oid": "1.3.6.1.2.1.2.2.1.7.2", "value": "2",
             "accepted": True, "detail": "agent ACCEPTED"},
            {"type": "snmp-set-result", "oid": "1.3.6.1.2.1.2.2.1.7.3", "value": "2",
             "accepted": False, "detail": "refused"},
            {"type": "other-item", "address": "fe80::99", "mac": "aa:bb:cc:dd:ee:99"},
        ],
    )
    text_out.print_report(
        plugin,
        result,
        json_mode=False,
        verbose=True,
        less=False,
        started_at="2026-12-19 10:00:00",
        ended_at="2026-12-19 10:00:01",
        elapsed_s=1.0,
    )
    out = capsys.readouterr().out
    assert "attack: built 25, sent 10" in out
    assert "pcap written: /tmp/test.pcap" in out
    assert "interrupted" in out
    assert "... (+5 more packet(s))" in out
    assert "2001:db8::/64" in out
    assert "RouterOS" in out
    assert "agent ACCEPTED" in out
    assert "refused" in out
    assert "other-item" in out
    assert "Elapsed duration" in out


def test_text_empty_coverage_and_module_help_without_options(capsys):
    text_out.print_coverage([])
    assert "total modules: 0 (0 categories)" in capsys.readouterr().out

    class _NoOptPlugin(AttackPlugin):
        id = "no-opt"
        name = "No Options"
        category = "nd"

    sections = text_out.get_module_help(_NoOptPlugin())
    mod_opts = next(s["module_options"] for s in sections if "module_options" in s)
    assert any("(none)" in row[0] for row in mod_opts)


# ===================================================================== main.py unit & integration
def test_main_helpers_debug_handler_normalize_and_parse_bool(capsys):
    handler = cli._PtprintDebugHandler()
    info_rec = logging.LogRecord("ptjanus6", logging.INFO, __file__, 1, "ignored", (), None)
    handler.emit(info_rec)
    assert capsys.readouterr().out == ""

    try:
        raise ValueError("bad val")
    except ValueError:
        err_rec = logging.LogRecord(
            "ptjanus6", logging.DEBUG, __file__, 2, "oops", (), sys.exc_info()
        )
    handler.emit(err_rec)
    assert "[debug] oops: bad val" in capsys.readouterr().out

    # Defensive emit when getMessage raises
    bad_rec = logging.LogRecord(
        "ptjanus6", logging.DEBUG, __file__, 3, "%s %s", ("only-one",), None
    )
    handler.emit(bad_rec)

    norm = cli._normalize_argv(
        ["-1", "-5.5", "--flag", "-x", "-prefix=2001:db8::/64", "-unknown"], {"prefix"}
    )
    assert norm == ["-1", "-5.5", "--flag", "-x", "--prefix=2001:db8::/64", "-unknown"]
    assert cli._flatten_targets(["a", ["b", "c"]]) == ["a", "b", "c"]
    assert cli._parse_bool("true") is True
    assert cli._parse_bool("0") is False
    assert cli._parse_bool("OFF") is False
    with pytest.raises(argparse.ArgumentTypeError):
        cli._parse_bool("maybe")


def test_resolve_module_token_and_extract_selectors():
    reg = load_registry()
    mods, err = cli._resolve_module_token(reg, "nd")
    assert err is None and len(mods) == 7
    mods2, err2 = cli._resolve_module_token(reg, "ra-rogue")
    assert err2 is None and mods2 == [RogueRA]

    # Ambiguous short name across categories: 'recon' exists as category, so test custom registry
    class _A:
        id = "c1-shared"
        category = "c1"
        aliases = ("dup",)

    class _B:
        id = "c2-shared"
        category = "c2"
        aliases = ("dup",)

    class _R:
        def categories(self):
            return {"c1": [_A], "c2": [_B]}

        def all(self):
            return [_A, _B]

    _, amb_err = cli._resolve_module_token(_R(), "dup")
    assert "Ambiguous" in amb_err
    _, miss_err = cli._resolve_module_token(reg, "ra-rogu")
    assert "Nearest match(es):" in miss_err

    sel, rest, had = cli._extract_flat_selectors(["-t=nd-ra-rogue,nd-dad-dos", "--ts=dslite", "-j"])
    assert had is True
    assert sel == ["nd-ra-rogue", "nd-dad-dos", "dslite"]
    assert rest == ["-j"]


def test_cli_flat_modes_list_help_errors_and_output_dir(monkeypatch, capsys, spy_send, tmp_path):
    # -t -h shows top-level help
    assert _run_main(monkeypatch, ["-t", "-h"]) == 0
    assert "Usage:" in capsys.readouterr().out

    # -t list and -t list -j and -t list -j -vv
    assert _run_main(monkeypatch, ["-t", "list", "-j"]) == 0
    assert json.loads(capsys.readouterr().out)["total"] == 56
    assert _run_main(monkeypatch, ["-t", "list", "-j", "-vv"]) == 0
    out_lvv = capsys.readouterr().out
    assert "Json output" in out_lvv and "nd-ra-rogue" in out_lvv

    # list -j -vv (subcommand)
    assert _run_main(monkeypatch, ["list", "-j", "-vv"]) == 0
    assert "Json output" in capsys.readouterr().out

    # Multi-module -h shows top-level help
    assert _run_main(monkeypatch, ["-t", "nd-ra-rogue", "dslite-b4-spoof", "-h"]) == 0
    assert "Categories:" in capsys.readouterr().out

    # Multi-module unknown flag rejected
    rc_unk = _run_main(
        monkeypatch, ["-t", "nd-ra-rogue", "dslite-b4-spoof", "--bogus-opt", "-j"]
    )
    assert rc_unk == 2
    assert json.loads(capsys.readouterr().out)["status"] == "error"

    # -j -t=nd-ra-rogue (previously fell out of flat mode!)
    assert _run_main(monkeypatch, ["-j", "-t=nd-ra-rogue", "-dry-run"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["results"]["nodes"][0]["properties"]["id"] == "nd-ra-rogue"

    # -o <outdir> writes both pcap and ptjanus6-output.json
    outdir = tmp_path / "artifacts"
    assert _run_main(monkeypatch, ["-t", "nd-ra-rogue", "-dry-run", "-o", str(outdir), "-j"]) == 0
    capsys.readouterr()
    assert (outdir / "nd-ra-rogue.pcap").exists()
    assert (outdir / "ptjanus6-output.json").exists()

    # Negative count fails with exit 2
    assert _run_main(monkeypatch, ["-t", "nd-ra-rogue", "-c", "-1", "-j"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "error"
    assert spy_send.total == 0


def test_cli_attack_mode_end_to_end_mocked_root_and_wire(monkeypatch, capsys, tmp_path):
    sent = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(wire, "validate_interface", lambda iface: (True, ["lo"]))
    monkeypatch.setattr(wire, "get_src_mac", lambda iface: "02:aa:bb:cc:dd:ee")
    monkeypatch.setattr(wire, "get_link_local", lambda iface: "fe80::aa")
    monkeypatch.setattr(wire, "interface_is_up", lambda iface: False)
    monkeypatch.setattr(
        wire, "sendp_l2", lambda pkt, iface, verbose=False: sent.append((pkt, iface))
    )

    code = _run_main(
        monkeypatch,
        [
            "-t", "nd-ra-rogue",
            "-i", "lo",
            "-target", "2001:db8::/64",
            "-rdnss", "2001:db8::53",
            "-c", "2",
            "-j", "-vv",
            "-o", str(tmp_path / "atk_out"),
        ],
    )
    out = capsys.readouterr().out
    assert code == 0
    assert len(sent) == 2
    assert "ACTIVE ATTACK" in out
    assert "appears DOWN" in out
    assert "Missing source MAC" in out
    assert "Missing source IP" in out
    json_part = out.split("Json output")[1]
    # Find the JSON object starting at the first '{'
    payload = json.loads(json_part[json_part.index("{"):])
    props = payload["results"]["nodes"][0]["properties"]
    assert props["mode"] == "attack"
    assert props["packetsSent"] == 2
    assert (tmp_path / "atk_out" / "nd-ra-rogue.pcap").exists()


def test_run_attack_keyboard_interrupt_and_io_errors(monkeypatch, capsys, tmp_path):
    parser = cli.build_parser(load_registry())
    args = parser.parse_args(
        ["nd", "nd-ra-rogue", "--dry-run", "--pcap", str(tmp_path / "out.pcap")]
    )

    def _interrupt_run(self, ctx):
        raise KeyboardInterrupt

    monkeypatch.setattr(RogueRA, "run", _interrupt_run)
    rc = cli.run_attack(args, RogueRA, PtJsonLib())
    assert rc == 130
    assert "interrupted" in capsys.readouterr().out

    # OSError during pcap write and json artifact persistence does not crash run_attack
    monkeypatch.undo()
    from ptjanus6.output import pcap as pcap_out

    def _disk_full(*_a, **_k):
        raise OSError("disk full")

    def _cannot_mkdir(**_k):
        raise OSError("cannot mkdir")

    monkeypatch.setattr(pcap_out, "write_pcap", _disk_full)
    monkeypatch.setattr(cli, "get_run_dir", _cannot_mkdir)
    args2 = parser.parse_args(
        ["nd", "nd-ra-rogue", "--dry-run", "--pcap", "/bad/p.pcap", "-o", "/bad/dir", "-j", "-vv"]
    )
    rc2 = cli.run_attack(args2, RogueRA, PtJsonLib())
    assert rc2 == 0
    out2 = capsys.readouterr().out
    assert "could not write pcap artifact" in out2
    assert "could not write JSON artifact" in out2
