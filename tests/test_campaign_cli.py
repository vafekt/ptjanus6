"""Campaign C4: the ``ptjanus6 campaign`` subcommand wiring.

Drives the real CLI (parse -> dispatch -> run_campaign -> summary / report / JSON) with
``--dry-run``, so nothing is sent (``spy_send``). Detection/selection logic itself is
covered by the campaign unit tests; here we check the command is wired correctly.
"""
from __future__ import annotations

import json

import pytest

from ptjanus6.core.registry import load_registry
from ptjanus6.main import build_parser, main, run_campaign_command

try:
    from ptlibs.ptjsonlib import PtJsonLib
except Exception:  # pragma: no cover
    PtJsonLib = None


def _parse(argv):
    return build_parser(load_registry()).parse_args(argv)


def test_campaign_parser_builds():
    args = _parse(["campaign", "-i", "eth0"])
    assert args.command == "campaign"
    assert args.mode_dryrun is False                 # attack by default; --dry-run opts out


def test_campaign_dryrun_runs_and_sends_nothing(monkeypatch, capsys, spy_send):
    import sys

    monkeypatch.setattr(sys, "argv", ["ptjanus6", "campaign", "--dry-run"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "Campaign [dry-run]" in out
    assert "0 mechanism(s) detected" in out
    assert spy_send.total == 0                        # nothing on the wire


def test_campaign_json_is_valid(monkeypatch, capsys, spy_send):
    import sys

    monkeypatch.setattr(sys, "argv", ["ptjanus6", "campaign", "--dry-run", "-j"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["mode"] == "dry-run"
    for key in ("detections", "selected_modules", "outcomes", "rollup", "notes"):
        assert key in data
    assert spy_send.total == 0


def test_campaign_writes_report(monkeypatch, capsys, tmp_path, spy_send):
    import sys

    monkeypatch.setattr(sys, "argv", ["ptjanus6", "campaign", "--dry-run", "-o", str(tmp_path)])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0
    report = tmp_path / "campaign-report.html"
    assert report.exists()
    assert report.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert spy_send.total == 0


def test_campaign_attack_without_interface_is_refused(spy_send):
    # Attack is the default: running a campaign with no --interface must refuse (exit 2).
    args = _parse(["campaign", "--target", "2001:db8::/64"])
    rc = run_campaign_command(args, PtJsonLib())
    assert rc == 2                                    # interface required to send
    assert spy_send.total == 0
