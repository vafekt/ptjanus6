"""CLI / argparse wiring: dynamic parser build, subparser dispatch, short-name + alias
resolution, collision-free aliases within a category (I4), dry-run without -i, the
`list` commands, and run_attack's error / authorization / identity handling (I6)."""
import json
import re
import sys

import pytest
from ptlibs.ptjsonlib import PtJsonLib

from ptjanus6 import main as cli
from ptjanus6.core import wire
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin
from ptjanus6.core.registry import load_registry
from ptjanus6.main import _aliases_for, _resolve_identity, build_parser, main, run_attack
from ptjanus6.plugins.nd.ra_rogue import RogueRA


# =========================================================================== build + dispatch
def test_build_parser_builds():
    build_parser(load_registry())  # must not raise


def test_subparser_dispatch_sets_plugin_cls():
    parser = build_parser(load_registry())
    args = parser.parse_args(["nd", "nd-ra-rogue"])
    assert args._plugin_cls is RogueRA
    assert args.attack == "nd-ra-rogue"


@pytest.mark.parametrize("name", ["nd-ra-rogue", "ra-rogue", "ra"])
def test_short_name_and_alias_resolution(name):
    parser = build_parser(load_registry())
    args = parser.parse_args(["nd", name])
    assert args._plugin_cls is RogueRA


def test_dryrun_parses_without_interface():
    parser = build_parser(load_registry())
    args = parser.parse_args(["nd", "nd-ra-rogue", "--dry-run"])  # no -i
    assert args.interface is None
    assert args.mode_dryrun is True
    # attack is the default: without --dry-run the flag resolves False
    assert parser.parse_args(["nd", "nd-ra-rogue"]).mode_dryrun is False


# =========================================================================== alias collisions (I4)
class _CatA(AttackPlugin):
    id = "x-alpha"
    name = "A"
    category = "x"
    aliases = ("shared",)

    def build(self, ctx):
        return []


class _CatB(AttackPlugin):
    id = "x-beta"
    name = "B"
    category = "x"
    aliases = ("shared", "alpha")   # 'shared' collides with A; 'alpha' collides with A's short

    def build(self, ctx):
        return []


class _FakeRegistry:
    def __init__(self, cats):
        self._cats = cats

    def categories(self):
        return self._cats


def test_build_parser_survives_colliding_aliases():
    """I4: two plugins in one category whose aliases collide must NOT raise an argparse
    'conflicting subparser' error - the builder hands argparse a collision-free set."""
    parser = build_parser(_FakeRegistry({"x": [_CatA, _CatB]}))

    assert parser.parse_args(["x", "x-alpha"])._plugin_cls is _CatA
    assert parser.parse_args(["x", "x-beta"])._plugin_cls is _CatB
    # 'shared' and the auto-short 'alpha' go to the first claimant (A); B keeps 'beta'.
    assert parser.parse_args(["x", "shared"])._plugin_cls is _CatA
    assert parser.parse_args(["x", "alpha"])._plugin_cls is _CatA
    assert parser.parse_args(["x", "beta"])._plugin_cls is _CatB


def test_aliases_for_is_collision_free_within_category():
    used = set()
    a = _aliases_for(_CatA(), used)
    b = _aliases_for(_CatB(), used)
    assert "alpha" in a and "shared" in a            # A gets its short + declared alias
    assert set(a).isdisjoint(b), "no alias may be handed out twice in one category"
    assert "beta" in b


# =========================================================================== list / list -j
def test_list_text_runs(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["ptjanus6", "list"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "coverage" in out.lower()
    assert "nd-ra-rogue" in out


def test_list_json_is_valid_json(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["ptjanus6", "list", "-j"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["total"] >= 1
    assert any(m["id"] == "nd-ra-rogue" for m in data["modules"])


def test_no_command_prints_help_and_exits_zero(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["ptjanus6"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0


# =========================================================================== run_attack (I6)
def _parse(argv):
    return build_parser(load_registry()).parse_args(argv)


def test_run_attack_dryrun_without_interface_sends_nothing(spy_send):
    """I6: a --dry-run preview works with no interface and puts nothing on the wire."""
    args = _parse(["nd", "nd-ra-rogue", "--dry-run"])
    rc = run_attack(args, args._plugin_cls, PtJsonLib())
    assert rc == 0
    assert spy_send.total == 0


def test_run_attack_default_attack_without_interface_refuses(spy_send):
    """I6: attack is the default, but sending needs an --interface: the precondition
    refuses (rc 2) before anything is built or sent."""
    args = _parse(["nd", "nd-ra-rogue"])  # attack by default, no -i
    rc = run_attack(args, args._plugin_cls, PtJsonLib())
    assert rc == 2
    assert spy_send.total == 0


def test_run_attack_handles_module_error_cleanly(monkeypatch, spy_send):
    """I6: a module that blows up in build() yields a clean non-zero exit, not a crash."""
    class Boom(AttackPlugin):
        id = "t-boom"
        name = "boom"
        category = "t"
        dangerous = False

        def build(self, ctx):
            raise RuntimeError("kaboom")

    parser = build_parser(_FakeRegistry({"t": [Boom]}))
    args = parser.parse_args(["t", "t-boom", "--dry-run"])
    ptjson = PtJsonLib()
    rc = run_attack(args, args._plugin_cls, ptjson)
    assert rc == 1
    assert spy_send.total == 0


def test_run_attack_json_mode_emits_json(monkeypatch, capsys, spy_send):
    args = _parse(["nd", "nd-ra-rogue", "--dry-run", "-j"])
    rc = run_attack(args, args._plugin_cls, PtJsonLib())
    assert rc == 0
    out = capsys.readouterr().out
    assert json.loads(out)  # valid JSON, no human report mixed in


# =========================================================================== identity (I6)
def test_resolve_identity_placeholders_without_interface():
    ctx = AttackContext(interface="")
    _resolve_identity(ctx)
    assert ctx.src_mac == wire.PLACEHOLDER_MAC
    assert ctx.src_ip == "fe80::1"


def test_resolve_identity_queries_interface_once(monkeypatch):
    calls = {"mac": 0, "ll": 0}

    def _mac(iface):
        calls["mac"] += 1
        return "aa:bb:cc:dd:ee:ff"

    def _ll(iface):
        calls["ll"] += 1
        return "fe80::abcd"

    monkeypatch.setattr(cli.wire, "get_src_mac", _mac)
    monkeypatch.setattr(cli.wire, "get_link_local", _ll)

    ctx = AttackContext(interface="eth0")
    _resolve_identity(ctx)
    assert ctx.src_mac == "aa:bb:cc:dd:ee:ff"
    assert ctx.src_ip == "fe80::abcd"
    assert calls == {"mac": 1, "ll": 1}, "source identity is resolved exactly once"


# =============================================== ptnetinspector-style CLI & parameters
def _run_main(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["ptjanus6", *argv])
    try:
        main()
    except SystemExit as exc:
        return exc.code if exc.code is not None else 0
    return 0


def test_flat_t_invocation_with_single_dash_penterep_flags(monkeypatch, capsys, spy_send):
    code = _run_main(monkeypatch, [
        "-t", "nd-ra-rogue",
        "-prefix", "2001:db8:99::/64",
        "-dns", "2001:db8:99::53",
        "-rpref", "low",
        "-smac", "02:11:22:33:44:55",
        "-sip", "fe80::99",
        "-d", "5",
        "-period", "0.5",
        "-6",
        "-target", "2001:db8:99::/64", "fe80::/64",
        "-dry-run",
        "-vv",
    ])
    out = capsys.readouterr().out
    assert code == 0
    assert spy_send.total == 0
    assert "Information about inserted parameters" in out
    assert re.search(r"Source MAC:\s+02:11:22:33:44:55", out)
    assert re.search(r"Source IP:\s+fe80::99", out)
    assert "IPv6-only mode" in out
    assert re.search(r"Period:\s+0\.5s \(2 pps\)", out)
    assert re.search(r"Duration/timeout:\s+5s", out)
    assert "Packet preview (-vv)" in out
    assert "2001:db8:99::/64" in out


def test_multi_module_flat_t_emits_single_json_with_both_modules(monkeypatch, capsys, spy_send):
    code = _run_main(monkeypatch, ["-t", "nd-ra-rogue", "dslite-b4-spoof", "-dry-run", "-j"])
    out = capsys.readouterr().out
    assert code == 0
    assert spy_send.total == 0
    data = json.loads(out)
    ids = [n["properties"]["id"] for n in data["results"]["nodes"] if n["type"] == "attackModule"]
    assert ids == ["nd-ra-rogue", "dslite-b4-spoof"]


def test_list_ts_filters_by_category_or_module(monkeypatch, capsys):
    code = _run_main(monkeypatch, ["list", "-ts", "dslite", "-j"])
    out = capsys.readouterr().out
    assert code == 0
    data = json.loads(out)
    assert data["total"] == 4
    assert all(m["category"] == "dslite" for m in data["modules"])


def test_help_and_module_help_use_penterep_format(monkeypatch, capsys):
    assert _run_main(monkeypatch, ["-h"]) == 0
    top_out = capsys.readouterr().out
    assert "Description:" in top_out and "General parameters:" in top_out

    assert _run_main(monkeypatch, ["-t", "nd-ra-rogue", "-h"]) == 0
    mod_out = capsys.readouterr().out
    assert "Module options:" in mod_out and "nd-ra-rogue" in mod_out


@pytest.mark.parametrize(
    "argv",
    [
        ["-t", "nd-ra-rogue", "-rate", "5", "-period", "1"],
        ["-t", "nd-ra-rogue", "-smac", "not-a-mac"],
        ["-t", "nd-ra-rogue", "-sip", "not-an-ip"],
        ["-t", "nd-ra-rogue", "-i", "nonexistent_iface_xyz0"],
        ["-t", "ra-roguee"],
        ["-t"],
    ],
)
def test_validation_errors_exit_2_and_emit_pure_json_under_j(monkeypatch, capsys, spy_send, argv):
    code = _run_main(monkeypatch, [*argv, "-j"])
    out = capsys.readouterr().out
    assert code == 2
    assert spy_send.total == 0
    data = json.loads(out)
    assert data["status"] == "error"


def test_vv_and_less_conflict_exits_2(monkeypatch, capsys, spy_send):
    code = _run_main(monkeypatch, ["-t", "nd-ra-rogue", "-vv", "-less"])
    out = capsys.readouterr().out
    assert code == 2
    assert "cannot be set at the same time" in out
    assert spy_send.total == 0

    code_j = _run_main(monkeypatch, ["-t", "nd-ra-rogue", "-vv", "-less", "-j"])
    out_j = capsys.readouterr().out
    assert code_j == 2
    assert '"status": "error"' in out_j
    assert spy_send.total == 0


def test_less_and_j_vv_output_modes(monkeypatch, capsys, spy_send):
    assert _run_main(monkeypatch, ["-t", "nd-ra-rogue", "-dry-run", "-less"]) == 0
    less_out = capsys.readouterr().out
    assert "Information about inserted parameters" not in less_out
    assert "Remediation" not in less_out
    assert "dry-run:" in less_out

    assert _run_main(monkeypatch, ["-t", "nd-ra-rogue", "-dry-run", "-j", "-vv"]) == 0
    jvv_out = capsys.readouterr().out
    assert "Information about inserted parameters" in jvv_out
    assert "Json output" in jvv_out
    assert '"attackModule"' in jvv_out
    assert spy_send.total == 0


def test_v023_vvv_j_less_ipv6_default_and_chl_alias(monkeypatch, capsys, spy_send):
    # -vvv alias enables chatty DEBUG diagnostics
    assert _run_main(monkeypatch, ["-t", "nd-ra-rogue", "-dry-run", "-vvv"]) == 0
    vvv_out = capsys.readouterr().out
    assert "Chatty DEBUG diagnostics enabled (-vv)" in vvv_out
    assert "IPv6-only mode" in vvv_out
    assert "Execution Summary" in vvv_out
    assert "Time running" in vvv_out

    # -j -less emits minimal terminal output + Json output + valid JSON
    assert _run_main(monkeypatch, ["-t", "nd-ra-rogue", "-dry-run", "-j", "-less"]) == 0
    jless_out = capsys.readouterr().out
    assert "dry-run:" in jless_out
    assert "Information about inserted parameters" not in jless_out
    assert "Json output" in jless_out
    assert '"ipMode": "IPv6"' in jless_out

    # -4 and -4 -6 IP mode reporting
    assert _run_main(monkeypatch, ["-t", "nd-ra-rogue", "-dry-run", "-4", "-j"]) == 0
    assert json.loads(capsys.readouterr().out)["results"]["properties"]["ipMode"] == "IPv4"
    assert _run_main(monkeypatch, ["-t", "nd-ra-rogue", "-dry-run", "-4", "-6", "-j"]) == 0
    assert json.loads(capsys.readouterr().out)["results"]["properties"]["ipMode"] == "IPv4+IPv6"

    # -chl maps to --hoplimit on tunnels-loop
    assert _run_main(monkeypatch, ["-t", "tunnels-loop", "-dry-run", "-chl", "4", "-vv"]) == 0
    chl_out = capsys.readouterr().out
    assert re.search(r"Option --hoplimit:\s+4", chl_out)
    assert spy_send.total == 0


def test_narrow_terminal_uses_compact_banner(monkeypatch, capsys):
    import os
    from ptjanus6.output import text as text_out

    monkeypatch.setattr(
        text_out.shutil,
        "get_terminal_size",
        lambda fallback=(100, 24): os.terminal_size((40, 24)),
    )
    text_out.print_banner_fitting_width("ptjanus6", "0.1.0")
    out = capsys.readouterr().out
    assert "ptjanus6 v0.1.0" in out
    assert "____" not in out


def test_help_description_focused_and_columns_aligned(monkeypatch, capsys):
    assert _run_main(monkeypatch, ["-h"]) == 0
    out = capsys.readouterr().out
    desc_block = out.split("Usage:")[0].split("Description:")[1]
    assert "IPv6 and IPv6 transition technologies" in desc_block
    assert "SNMP" not in desc_block and "Recon" not in desc_block

    t_line = next(ln for ln in out.splitlines() if ln.lstrip().startswith("-t "))
    c_line = next(ln for ln in out.splitlines() if ln.lstrip().startswith("-c "))
    d_line = next(ln for ln in out.splitlines() if ln.lstrip().startswith("dhcpv6 "))
    assert t_line.index("<module>") == c_line.index("<count>") == d_line.index("( 3)")
    assert (
        t_line.index("Select IPv6")
        == c_line.index("Repeats")
        == d_line.index("dhcpv6-dnr-spoof")
    )


def test_parameter_info_values_start_at_aligned_column(monkeypatch, capsys, spy_send):
    assert _run_main(monkeypatch, ["-t", "nd-ra-rogue", "-dry-run", "-vv"]) == 0
    out = capsys.readouterr().out
    info_section = out.split("Information about inserted parameters")[1].split("nd-ra-rogue")[0]
    value_cols = {
        line.index(":", line.index("[+]")) + 1
        + (len(line.split(":", 1)[1]) - len(line.split(":", 1)[1].lstrip()))
        for line in info_section.splitlines()
        if "[+]" in line and ":" in line and "[debug]" not in line
    }
    assert len(value_cols) == 1
