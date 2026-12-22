"""End-to-end integration test for the REAL ptjanus6 CLI pipeline.

Unlike the per-category unit tests (which call ``plugin.build()`` / ``plugin.run()``
directly with a hand-built ``opts`` dict), this module drives the whole chain a user
actually hits::

    argv  ->  ptjanus6.main.main()  ->  build_parser (dynamic per-plugin flags)
          ->  argparse option plumbing (incl. the hyphen->underscore rename in
              run_attack's opts comprehension)  ->  _resolve_mode / _resolve_identity
          ->  enforce_authorization  ->  plugin.run()  ->  output (text / -j JSON / pcap)

It is parametrised over EVERY plugin discovered in the registry (never a hardcoded
list), so a regression names the offending module. Three global safety properties are
asserted for every case:

* exit code is what the pipeline contract promises (0 for a dry-run, 3 for an
  unauthorised attack, ...);
* the ``spy_send`` counter stays at 0 - nothing ever reaches the wire (the same spy the
  rest of the suite uses: ``wire.sendp_l2`` + the raw scapy send primitives + the ND
  resolver);
* every built packet serialises (``bytes(pkt)`` / a readable pcap), so a stray
  serialize-time Neighbor Solicitation would be caught too.

Speed / determinism notes
-------------------------
* The RNG is seeded per test (autouse ``_seeded_rng``) so randomised builds are
  reproducible and a failure is never a flake.
* Modules that advertise a ``--num`` flood knob are driven with ``--num 4``: the point
  of an *integration* test is that the full argv->build->serialise->output chain works
  for every module, not that a 2000-packet flood is rebuilt (the unit tests already pin
  the flood maths and counts). Building every module at its shipped default adds ~4-6 s
  for no extra pipeline coverage; see the audit note on a slow-marked "default build"
  test if that gap is ever closed.

Known pipeline wart (reported, not asserted here): on the ``--attack`` refusal path and
the module-error path, ``run_attack`` prints a human ``[ERROR]`` line to **stdout**
*before* the JSON blob (``ptjanus6/main.py`` ~L155 and ~L178 call
``ptprinthelper.ptprint(..., "ERROR")`` with no ``condition`` guard). That makes
``<cat> <attack> --attack -j`` emit output that is not parseable as a single JSON
document. The refusal tests below therefore assert the exit code + zero-send guarantee
(the safety contract) and the human refusal message, and do NOT assert JSON validity on
that path. ``tests/test_coverage_gaps.py`` tracks the defect with a strict ``xfail``.
"""
from __future__ import annotations

import json
import os
import random
import sys

import pytest
from scapy.utils import rdpcap

from ptjanus6.core.registry import load_registry
from ptjanus6.main import build_parser, main

# Discover once at collection time; parametrise over the real registry (not a list).
_REGISTRY = load_registry()
_PLUGINS = _REGISTRY.all()
_PLUGIN_IDS = [p.id for p in _PLUGINS]
# One real parser, built from the registry exactly as main() builds it, reused for the
# pure-parsing alias-resolution checks (no pipeline run, so a shared parser is safe).
_PARSER = build_parser(load_registry())


def _pid(cls) -> str:
    return cls.id


@pytest.fixture(autouse=True)
def _seeded_rng():
    """Make every randomised build deterministic so a failure is real, never a flake."""
    random.seed(0xBADC0DE)
    yield


def _main_exit(monkeypatch, argv) -> int:
    """Run the real ``main()`` with ``argv`` and return its process exit code."""
    monkeypatch.setattr(sys, "argv", ["ptjanus6", *argv])
    try:
        main()
    except SystemExit as exc:
        return exc.code if exc.code is not None else 0
    return 0


def _argv(cls, *extra) -> list[str]:
    """A user-style argv: ``<category> <id> [--num 4] <extra...>``.

    The ``--num 4`` cap is applied only to modules that advertise a ``num`` knob, to keep
    the end-to-end sweep fast and deterministic without changing the code path exercised.
    """
    argv = [cls.category, cls.id]
    if any(o.name == "num" for o in cls().options()):
        argv += ["--num", "4"]
    return [*argv, *extra]


def test_registry_discovers_the_expected_plugins():
    assert _PLUGINS, "the registry must discover at least one plugin"
    assert _REGISTRY.import_errors == [], f"shipped plugins must import cleanly: {_REGISTRY.import_errors}"
    assert _REGISTRY.warnings == [], f"shipped registry must build without warnings: {_REGISTRY.warnings}"


# ===================================================================== dry-run: build + pcap
@pytest.mark.parametrize("cls", _PLUGINS, ids=_PLUGIN_IDS)
def test_dryrun_pipeline_builds_serialises_and_writes_pcap(cls, monkeypatch, capsys,
                                                           spy_send, tmp_path):
    """The whole dry-run chain works for every module and stays on the safe side.

    Drives ``main()`` with ``--pcap`` so the authoritative build is written out, then
    reads it back and serialises every packet. Covers proactive ``build()`` and reactive
    ``synthetic_trigger()/respond()`` previews alike (both populate ``result.packets``).
    """
    pcap = tmp_path / f"{cls.id}.pcap"
    code = _main_exit(monkeypatch, _argv(cls, "--pcap", str(pcap)))
    out = capsys.readouterr().out

    assert code == 0, f"{cls.id}: dry-run must exit 0 (got {code})\n{out}"
    assert spy_send.total == 0, f"{cls.id}: dry-run sent packets: {dict(spy_send)}"
    assert "dry-run" in out, f"{cls.id}: human report did not render the dry-run summary"

    # A purely passive active module (e.g. recon-monitor) builds no probes - it only
    # listens - so it legitimately writes no pcap in dry-run; every sending module must.
    if not pcap.exists():
        assert getattr(cls, "active", False), \
            f"{cls.id}: --pcap produced no file in dry-run"
        return
    packets = rdpcap(str(pcap))
    assert len(packets) >= 1, f"{cls.id}: dry-run built/previewed zero packets"
    for pkt in packets:
        assert bytes(pkt), f"{cls.id}: a built packet failed to serialise"
    # Reading + serialising the pcap must not have triggered any send/resolve either.
    assert spy_send.total == 0


# ============================================================================ -j JSON output
@pytest.mark.parametrize("cls", _PLUGINS, ids=_PLUGIN_IDS)
def test_json_output_is_valid_and_reports_dryrun(cls, monkeypatch, capsys, spy_send):
    """``-j`` emits a single valid JSON document describing a no-send dry-run."""
    code = _main_exit(monkeypatch, _argv(cls, "-j"))
    out = capsys.readouterr().out

    assert code == 0, f"{cls.id}: -j dry-run must exit 0 (got {code})"
    assert spy_send.total == 0, f"{cls.id}: -j dry-run sent packets: {dict(spy_send)}"

    data = json.loads(out)  # raises if the human report leaked into stdout
    node = data["results"]["nodes"][0]
    assert node["type"] == "attackModule"
    props = node["properties"]
    assert props["id"] == cls.id
    assert props["mode"] == "dry-run"
    assert props["packetsSent"] == 0, f"{cls.id}: JSON claims packets were sent"
    # Sending modules build >=1 in dry-run; a purely passive active module (recon-monitor)
    # builds none (it only listens).
    min_built = 0 if getattr(cls, "active", False) else 1
    assert props["packetsBuilt"] >= min_built, f"{cls.id}: JSON reports zero packets built"


# ==================================================== SAFETY: --attack refuses without auth
@pytest.mark.parametrize("cls", _PLUGINS, ids=_PLUGIN_IDS)
def test_attack_without_authorization_refuses_and_sends_nothing(cls, monkeypatch,
                                                                capsys, spy_send):
    """SAFETY-CRITICAL: ``--attack`` with no ``--i-am-authorized``/``--target`` must
    refuse (exit 3) and put NOTHING on the wire, for every dangerous module."""
    assert cls.dangerous, f"{cls.id}: every shipped attack module is expected to be dangerous"
    code = _main_exit(monkeypatch, [cls.category, cls.id, "--attack"])
    out = capsys.readouterr().out

    assert code == 3, f"{cls.id}: unauthorised --attack must exit 3 (refusal), got {code}"
    assert spy_send.total == 0, f"{cls.id}: refusal path still sent: {dict(spy_send)}"
    # The status reflects refusal: the human-readable reason names the missing consent.
    assert "i-am-authorized" in out or "authorized" in out, (
        f"{cls.id}: refusal did not explain the authorization requirement"
    )


# ========================================================= SAFETY: the full CLI gate matrix
# A representative dangerous module is enough to pin the ordering/semantics of the gates
# in run_attack; the per-plugin test above already proves gate #1 fires for all 38.
_GATE_PLUGIN = "nd-ra-rogue"
_GATE_CAT = "nd"


def test_attack_authorized_without_target_refuses(monkeypatch, capsys, spy_send):
    code = _main_exit(monkeypatch,
                      [_GATE_CAT, _GATE_PLUGIN, "--attack", "--i-am-authorized"])
    out = capsys.readouterr().out
    assert code == 3, "authorized but no --target scope must still refuse (exit 3)"
    assert "target" in out.lower()
    assert spy_send.total == 0


def test_attack_authorized_with_target_but_no_interface(monkeypatch, capsys, spy_send):
    code = _main_exit(monkeypatch, [_GATE_CAT, _GATE_PLUGIN, "--attack",
                                    "--i-am-authorized", "--target", "2001:db8::/64"])
    assert code == 2, "sending without an --interface must fail the precondition (exit 2)"
    assert spy_send.total == 0


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 0)() == 0,
                    reason="root gate only fires for a non-root euid")
def test_attack_requires_root_gate_blocks_send_as_non_root(monkeypatch, capsys, spy_send):
    """With authorization + target + interface satisfied, a root-requiring module must
    still be blocked (exit 4) for a non-root user - and send nothing."""
    code = _main_exit(monkeypatch, [_GATE_CAT, _GATE_PLUGIN, "--attack",
                                    "--i-am-authorized", "--target", "2001:db8::/64",
                                    "-i", "lo"])
    assert code == 4, "a requires_root module run by a non-root user must exit 4"
    assert spy_send.total == 0, "the root gate must fire before anything is sent"


# ===================================================================== registry integrity
def test_all_ids_unique_and_category_prefixed():
    seen: set[str] = set()
    for cls in _PLUGINS:
        assert cls.id, f"{cls} has no id"
        assert cls.id not in seen, f"duplicate plugin id {cls.id}"
        assert cls.id.startswith(cls.category + "-"), (
            f"{cls.id} is not prefixed with its category '{cls.category}-'"
        )
        seen.add(cls.id)
    assert len(seen) == len(_PLUGINS)


@pytest.mark.parametrize("cls", _PLUGINS, ids=_PLUGIN_IDS)
def test_every_advertised_alias_resolves_through_the_cli(cls):
    """Each module's id, its auto-short name, and every declared alias must parse back to
    exactly that plugin class through the real (dynamically built) parser."""
    short = cls.id.split("-", 1)[1] if "-" in cls.id else cls.id
    names = {cls.id, short, *cls.aliases}
    for name in names:
        args = _PARSER.parse_args([cls.category, name])
        assert getattr(args, "_plugin_cls", None) is cls, (
            f"CLI name '{name}' did not resolve to {cls.id} "
            f"(got {getattr(getattr(args, '_plugin_cls', None), 'id', None)})"
        )


# ================================================================================= list
def test_list_runs_clean(monkeypatch, capsys):
    code = _main_exit(monkeypatch, ["list"])
    out = capsys.readouterr().out
    assert code == 0
    assert "coverage" in out.lower()
    for cls in _PLUGINS:
        assert cls.id in out, f"{cls.id} missing from the coverage matrix"


def test_list_json_is_valid_and_complete(monkeypatch, capsys):
    code = _main_exit(monkeypatch, ["list", "-j"])
    out = capsys.readouterr().out
    assert code == 0
    data = json.loads(out)
    assert data["total"] == len(_PLUGINS)
    listed = {m["id"] for m in data["modules"]}
    assert listed == set(_PLUGIN_IDS)
