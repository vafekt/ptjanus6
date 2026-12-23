# Observe-consequence measurement harness

This harness turns "the module sent a packet" into "the target actually reacted, and there was
a measurable consequence" — the gap that produced ptjanus6's false positives. Design and
rationale: [`../MEASUREMENT-DESIGN.md`](../MEASUREMENT-DESIGN.md). Per-module oracle:
[`../oracles/oracles.json`](../oracles/oracles.json).

## What is validated, and where

| Component | Validated in cloud? | How |
|---|---|---|
| `eval_oracle.py` scorer + honesty rules | **Yes** | `tests/test_eval_oracle.py` (8 unit tests, synthetic probes) |
| `eval_oracle.py` CLI glue | **Yes** | runs on synthetic `*.probe.json` files |
| oracle registry completeness + stimulus structure | **Yes** | `tests/test_oracle_registry.py` |
| lab invocations parse (no dead flags) | **Yes** | `tests/test_labs_invocations.py` |
| `run_trial.sh`, `lib.sh` | **No — syntax only** (`bash -n`) | need root, real NIC/netns, tcpdump/tshark, a running reference testbed |

Nothing here was run against a live target in the cloud build container: it has no root, no real
NIC, and `deb.debian.org` is outside the network allowlist so the lab images cannot even build.
**Every measurement must be produced on Jensen's Kali.** The scripts emit no number they did not
observe; an unimplemented mechanism hook calls `not_impl` and VOIDS the trial rather than
inventing a pass.

## Pipeline

```
run_trial.sh <module> <iface> <idx> <out>     # 1 trial -> <out>/<module>.<idx>.probe.json  + .pcap
  1 baseline      collect_baseline + positive-control probe (legit path must work first)
  2 capture       tcpdump at the oracle's vantage
  3 stimulus      python -m ptjanus6 <module ...>   (ATTACK mode, bounded by timeout)
  4 teardown      stop capture; module auto-undo fires; restore victim state (crash-safe trap)
  5 oracle        re-baseline (state==control?); score reaction + consequence; emit probe JSON

eval_oracle.py oracles.json <module> <probe...>.json   # N probes -> aggregated row (k/N + Wilson 95%)
```

## Honesty rules the scorer enforces (and tests prove)

1. A module whose registry ceiling is `not-provable-here` can never be scored a success here.
2. `success` requires **both** an observed reaction **and** an observed consequence; a bare
   reaction tops out at `reaction-only`.
3. The observed evidence class is **capped** by the registry ceiling — a module cannot claim
   more than its vantage allows.
4. Trials that did not restore to baseline are **dropped** (and counted), never kept.
5. Aggregates report `k/N` with a Wilson 95% interval, never a bare proportion.

## Adding a mechanism

Implement its branch in each hook in `lib.sh`: `collect_baseline`, `consequence_probe`,
`start_capture` (vantage), `check_reaction`, `teardown`. `nd` and `nat64/dns64` are worked
references. Keep each hook deterministic so `baseline == re-baseline` is meaningful.

## Required on Kali

`jq`, `tcpdump`, `tshark`, root/`CAP_NET_ADMIN`, the reference testbed up (see
[`../REFERENCE-TESTBED.md`](../REFERENCE-TESTBED.md)), and these env vars per mechanism:
`LAB_LEGIT_GW`, `LAB_IPV4ONLY_NAME`, `LAB_MODULE_ARGS`, `LAB_TRIAL_TIMEOUT`.
