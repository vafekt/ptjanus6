"""Closes a few concrete gaps found while auditing the suite (see the SDET report).

These are behaviours of the real ``main()`` pipeline that the existing tests never
exercise, plus an in-suite tracker for a real output-contract defect. Nothing here
touches ``ptjanus6/`` or rewrites an existing test.
"""
from __future__ import annotations

import json
import sys

import pytest

from ptjanus6.main import main


def _main_exit(monkeypatch, argv) -> int:
    monkeypatch.setattr(sys, "argv", ["ptjanus6", *argv])
    try:
        main()
    except SystemExit as exc:
        return exc.code if exc.code is not None else 0
    return 0


# --------------------------------------------------------------- untested CLI dispatch branches
def test_category_without_an_attack_prints_help_and_exits_zero(monkeypatch, capsys):
    """``ptjanus6 <category>`` with no attack selected hits the ``not args.attack`` branch
    in main() (it reparses with --help and exits 0). Previously uncovered."""
    code = _main_exit(monkeypatch, ["nd"])
    out = capsys.readouterr().out
    assert code == 0
    # argparse prints the category's own usage, which lists its <attack> metavar.
    assert "attack" in out.lower() or "usage" in out.lower()


def test_unknown_attack_name_is_an_argparse_error(monkeypatch, capsys):
    """An unknown attack under a real category is an argparse usage error (exit 2),
    not a traceback - the dynamic subparser rejects it."""
    with pytest.raises(SystemExit) as exc:
        monkeypatch.setattr(sys, "argv", ["ptjanus6", "nd", "does-not-exist"])
        main()
    assert exc.value.code == 2


def test_unknown_top_level_command_is_an_argparse_error(monkeypatch):
    with pytest.raises(SystemExit) as exc:
        monkeypatch.setattr(sys, "argv", ["ptjanus6", "not-a-category"])
        main()
    assert exc.value.code == 2


# ------------------------------------------------------- the -j error-path contract (now fixed)
def test_json_mode_refusal_should_emit_pure_json(monkeypatch, capsys):
    """On a send-precondition refusal (attack is the default, but no --interface was given),
    -j suppresses the human [ERROR] line and emits a single JSON error document (run_attack
    routes every precondition failure through _emit_error, which guards human output with
    condition=not args.j). The exit code + zero-send guarantee is asserted in
    test_integration_pipeline.py."""
    code = _main_exit(monkeypatch, ["nd", "nd-ra-rogue", "-j"])
    out = capsys.readouterr().out
    data = json.loads(out)          # must parse as a single JSON document
    assert data["status"] == "error"
    assert code == 2
