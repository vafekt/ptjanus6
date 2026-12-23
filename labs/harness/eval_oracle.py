"""Pure trial scorer for the observe-consequence harness.

Given one trial's observed probe signals and the module's EXTERNAL oracle entry
(labs/oracles/oracles.json), decide the trial outcome under fixed honesty rules, and
aggregate N trials into a success rate with a Wilson 95% interval.

This module is pure (no network, no I/O beyond its inputs) and is unit-tested on synthetic
probe inputs. That proves the SCORER LOGIC and the honesty rules only - it does NOT prove any
attack works. A real result requires feeding this scorer the probe signals derived from
golden captures taken on the reference testbed (root/NIC/Docker); see labs/MEASUREMENT-DESIGN.md.
"""
from __future__ import annotations

import math
from typing import Optional

CEILING_RANK = {
    "not-provable-here": 0,
    "reaction-only": 1,
    "lab-instrumented": 2,
    "attacker-observable": 3,
}


def _cap(observed: Optional[str], ceiling: str) -> Optional[str]:
    """An observed evidence class may never exceed the module's registry ceiling."""
    if observed is None:
        return None
    if observed not in CEILING_RANK:
        raise ValueError(f"unknown observed class {observed!r}")
    if CEILING_RANK[observed] <= CEILING_RANK[ceiling]:
        return observed
    return ceiling


def score_trial(entry: dict, probe: dict) -> dict:
    """Score one trial.

    entry: the module's registry dict (needs 'evidence_ceiling').
    probe: observed signals for this trial -
        reaction:    bool | None  - did the expected on-wire reaction occur?
        consequence: bool | None  - did the real-world consequence occur (legit-client probe)?
        observed_class: str | None - evidence class actually collected this trial.
        baseline_restored: bool | None - post-teardown re-baseline passed (state == control)?
    Returns a per-trial record with an honest status; success is deliberately conservative.
    """
    ceiling = entry["evidence_ceiling"]
    reaction = bool(probe.get("reaction"))
    consequence = bool(probe.get("consequence"))
    restored = probe.get("baseline_restored")

    # Rule 1: a module whose consequence is not definable on this testbed can never be a
    # success here, regardless of what any probe claims.
    if ceiling == "not-provable-here":
        return {
            "status": "not-provable-here",
            "success": False,
            "evidence_class": "not-provable-here",
            "reaction": reaction,
            "consequence": False,
            "baseline_restored": restored,
            "note": "consequence not definable on this testbed (missing device/node)",
        }

    # Rule 2: success requires BOTH an observed reaction AND an observed consequence.
    success = reaction and consequence
    # Rule 3: evidence class is capped by the registry ceiling; a bare reaction tops out at
    # reaction-only.
    observed = probe.get("observed_class")
    if observed is None and reaction and not consequence:
        observed = "reaction-only"
    eff_class = _cap(observed, ceiling)

    if success:
        status = "success"
    elif reaction:
        status = "reaction-only"
    else:
        status = "no-effect"

    return {
        "status": status,
        "success": success,
        "evidence_class": eff_class,
        "reaction": reaction,
        "consequence": consequence,
        "baseline_restored": restored,
    }


def wilson_interval(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score 95% interval for k successes in n trials. Robust near 0/1 and small n."""
    if n <= 0:
        return (0.0, 0.0)
    phat = k / n
    denom = 1 + z * z / n
    center = (phat + z * z / (2 * n)) / denom
    half = (z * math.sqrt(phat * (1 - phat) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def aggregate(entry: dict, trials: list[dict]) -> dict:
    """Aggregate scored trials into one profile row. Never reports a bare proportion.

    Trials that did not restore to baseline are dropped (biased) and counted separately,
    per the honesty rules - not silently kept.
    """
    valid = [t for t in trials if t.get("baseline_restored") is not False]
    dropped = len(trials) - len(valid)
    n = len(valid)
    k = sum(1 for t in valid if t["success"])
    lo, hi = wilson_interval(k, n)
    classes = sorted({t["evidence_class"] for t in valid if t["evidence_class"]})
    return {
        "mechanism": entry.get("mechanism"),
        "evidence_ceiling": entry["evidence_ceiling"],
        "n_valid": n,
        "k_success": k,
        "success_rate": (k / n) if n else None,
        "wilson95": [round(lo, 4), round(hi, 4)],
        "evidence_classes_observed": classes,
        "trials_dropped_not_restored": dropped,
        "provable_here": entry["evidence_ceiling"] != "not-provable-here",
    }


def _load_entry(registry_path: str, module: str) -> dict:
    import json
    with open(registry_path) as fh:
        reg = json.load(fh)
    table = reg.get("modules", reg)
    if module not in table:
        raise SystemExit(f"no oracle entry for {module!r} in {registry_path}")
    return table[module]


def main(argv: Optional[list] = None) -> int:
    """CLI: score probe files for one module and print the aggregated row as JSON.

    Usage: eval_oracle.py <registry.json> <module-id> <probe1.json> [<probe2.json> ...]
    Each probe file is the JSON emitted by run_trial.sh's emit_probe. Prints nothing fabricated:
    with zero probe files it reports n_valid 0 and a null success_rate.
    """
    import json
    import sys

    argv = argv if argv is not None else sys.argv[1:]
    if len(argv) < 2:
        raise SystemExit("usage: eval_oracle.py <registry.json> <module-id> <probe.json>...")
    registry_path, module, probe_files = argv[0], argv[1], argv[2:]
    entry = _load_entry(registry_path, module)
    scored = []
    for pf in probe_files:
        with open(pf) as fh:
            scored.append(score_trial(entry, json.load(fh)))
    print(json.dumps(aggregate(entry, scored), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
