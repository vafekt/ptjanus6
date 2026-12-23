"""Unit tests for the pure trial scorer (labs/harness/eval_oracle.py).

These prove the SCORER LOGIC and the honesty rules on synthetic probe inputs - not that any
attack works. Real results require feeding the scorer probe signals derived from golden
captures on the reference testbed.
"""
from __future__ import annotations

import importlib.util
import os

_PATH = os.path.join(os.path.dirname(__file__), "..", "labs", "harness", "eval_oracle.py")
_spec = importlib.util.spec_from_file_location("eval_oracle", _PATH)
eo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(eo)


def test_not_provable_here_is_never_success_even_if_probe_claims_both():
    entry = {"evidence_ceiling": "not-provable-here", "mechanism": "exthdr"}
    r = eo.score_trial(entry, {"reaction": True, "consequence": True,
                               "observed_class": "attacker-observable"})
    assert r["success"] is False
    assert r["status"] == "not-provable-here"
    assert r["evidence_class"] == "not-provable-here"


def test_reaction_without_consequence_is_reaction_only_not_success():
    entry = {"evidence_ceiling": "lab-instrumented", "mechanism": "nd"}
    r = eo.score_trial(entry, {"reaction": True, "consequence": False})
    assert r["success"] is False
    assert r["status"] == "reaction-only"
    assert r["evidence_class"] == "reaction-only"


def test_success_requires_reaction_and_consequence():
    entry = {"evidence_ceiling": "attacker-observable", "mechanism": "dslite"}
    r = eo.score_trial(entry, {"reaction": True, "consequence": True,
                               "observed_class": "attacker-observable"})
    assert r["success"] is True
    assert r["status"] == "success"
    assert r["evidence_class"] == "attacker-observable"


def test_evidence_class_capped_by_registry_ceiling():
    # observed claims attacker-observable, but the module's ceiling is lab-instrumented.
    entry = {"evidence_ceiling": "lab-instrumented", "mechanism": "nd"}
    r = eo.score_trial(entry, {"reaction": True, "consequence": True,
                               "observed_class": "attacker-observable"})
    assert r["success"] is True
    assert r["evidence_class"] == "lab-instrumented"  # capped down, never up


def test_no_reaction_is_no_effect():
    entry = {"evidence_ceiling": "attacker-observable", "mechanism": "icmpv6"}
    r = eo.score_trial(entry, {"reaction": False, "consequence": False})
    assert r["status"] == "no-effect"
    assert r["success"] is False


def test_wilson_interval_bounds():
    assert eo.wilson_interval(0, 30)[0] == 0.0          # k=0 -> lower bound 0
    assert eo.wilson_interval(30, 30)[1] == 1.0         # k=N -> upper bound 1
    lo, hi = eo.wilson_interval(15, 30)
    assert 0.0 < lo < 0.5 < hi < 1.0                    # straddles 0.5
    assert eo.wilson_interval(0, 0) == (0.0, 0.0)       # no trials


def test_aggregate_drops_unrestored_trials_and_reports_interval():
    entry = {"evidence_ceiling": "lab-instrumented", "mechanism": "dhcpv6"}
    trials = [
        {"success": True, "evidence_class": "lab-instrumented", "baseline_restored": True},
        {"success": True, "evidence_class": "lab-instrumented", "baseline_restored": True},
        {"success": False, "evidence_class": "reaction-only", "baseline_restored": True},
        {"success": True, "evidence_class": "lab-instrumented", "baseline_restored": False},  # dropped
    ]
    agg = eo.aggregate(entry, trials)
    assert agg["n_valid"] == 3
    assert agg["k_success"] == 2
    assert agg["trials_dropped_not_restored"] == 1
    assert agg["success_rate"] == 2 / 3
    assert len(agg["wilson95"]) == 2 and agg["wilson95"][0] <= agg["wilson95"][1]
    assert agg["provable_here"] is True


def test_aggregate_marks_not_provable():
    entry = {"evidence_ceiling": "not-provable-here", "mechanism": "mld"}
    agg = eo.aggregate(entry, [eo.score_trial(entry, {"reaction": True, "consequence": True})])
    assert agg["provable_here"] is False
    assert agg["k_success"] == 0
