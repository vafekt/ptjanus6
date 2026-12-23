> _In-repo location: `ptjanus6/labs/`. This is the measurement protocol; the live run needs the containerlab environment under this directory plus a root-capable host (Jensen's Kali)._

# Exploitability measurement campaign — protocol
_As of 2026-12-23. Operationalises the paper's §3.3 metrics and §3.4 methodology into a concrete, runnable procedure. Defines what to run and how to collect data; the live run needs the companion testbed environment (Docker/containerlab), which is deferred until that environment is provisioned. No results here — this is the protocol, not a report._

## 1. Preconditions (gate the campaign)
A run starts only when all hold, so measurements are not confounded:
1. The mechanism under test is instantiated on the companion testbed (SPEC.md §5) and its **conformance check passes** (SPEC.md §6) — the environment behaves to spec before any attack.
2. ptjanus6 is installed from a pinned commit; the module set and versions are recorded.
3. The attacker vantage is fixed and recorded (link-local on the CE segment, or on-path on a named signalling path).
4. Defences are in a known state (baseline = off; mitigation runs = the one standard defence enabled).

## 2. Unit of measurement
One measurement targets a **(mechanism, attack, defence-state)** triple. For each triple we run **N independent trials** (default **N = 30**, giving usable binomial confidence intervals; raise N where the interval is too wide to separate a profile). Each trial is independent: before it, the undo kill-switch restores any stateful change the previous trial caused, and the environment is re-checked for conformance.

## 3. Per-trial procedure
1. Arm the kill-switch; snapshot relevant state.
2. Run the ptjanus6 module from the fixed vantage with fixed parameters; start packet capture.
3. The module's impact-verification loop evaluates the **effect predicate** — the module-specific, pre-registered condition for "effect achieved" (e.g. a redirected/synthesised response observed from the attacker vantage, a mapping installed, traffic halted). The predicate is defined and frozen before the campaign, per module.
4. Record the per-trial record (schema §5): pass/fail, packets sent, time-to-first-effect, evidence class, pcap path.
5. Fire the kill-switch to restore state; re-run the conformance check; abort and flag if the environment did not restore.

## 4. Metrics computed (maps 1:1 to paper §3.3)
| Metric (§3.3) | How computed from trials | Reported as |
| --- | --- | --- |
| Attacker precondition | fixed per triple (categorical) | the vantage class |
| Success rate | k successes / N trials | k/N + 95% **Wilson** interval (Clopper–Pearson when k∈{0,N}) |
| Impact class | fixed per attack; blast radius from topology | STRIDE + CIA + single-client/provider-wide |
| Evidence strength | per-trial evidence class, aggregated | attacker-observable / lab-instrumented / pcap-only |
| Cost-to-effect | packets sent and time-to-first-effect | median + IQR across successful trials |
| Mitigation sensitivity | success rate with the standard defence on | k'/N' + interval; Δ vs baseline |

An exploitability **profile** for a mechanism = the set of these rows over its applicable attacks (baseline and mitigation states).

## 5. Data schema (reproducibility dataset)
Per-trial JSON record:
```
{ "mechanism": "nat64", "attack": "dns64_dnssec_downgrade", "defence": "baseline",
  "trial": 7, "vantage": "on-path-dns", "effect_achieved": true,
  "packets_sent": 3, "time_to_effect_s": 0.42, "evidence": "attacker-observable",
  "pcap": "runs/2027-.../nat64/dns64_dnssec_downgrade/baseline/trial-07.pcap",
  "ptjanus6_commit": "<sha>", "env_conformance": "pass", "ts": "<iso8601>" }
```
Aggregation produces one profile row per (mechanism, attack, defence) with k, N, success-rate CI, cost stats, evidence mix. The published dataset = per-trial JSON + pcaps + the testbed configs + the conformance reports, so a third party can rebuild and re-measure (paper §7.2).

## 6. Statistics and honesty rules
- Success-rate interval: Wilson score (robust at small N and near 0/1); never report a bare proportion.
- Conditional effects (e.g. DHCPv6 starvation only under rapid-commit) are reported **as conditions on the row**, never collapsed into "compromised" (paper §3.4, §7.1).
- Never aggregate attacker-observable and lab-instrumented successes into one number without labelling the mix.
- A non-conformant or non-restoring environment invalidates the affected trials — they are dropped and re-run, not silently kept.
- No number enters the paper that is not produced by this procedure on a conformant environment. Until the live environment exists, the paper's per-mechanism figures remain the engine-level checks of §5.2, explicitly labelled as such.

## 7. Scope to run first (order)
1. Translation family on Jool (NAT64/DNS64, 464XLAT, MAP-T) — the conformance-validated core; attacks: DNS64/DNSSEC downgrade, Pref64 tampering, NAT64 state exhaustion, CLAT provisioning, MAP-T mapping abuse.
2. First-hop layer on any mechanism's access segment (ND, RA/SLAAC, DHCPv6, DNR) — shared across deployments.
3. Encapsulation family (DS-Lite, lw4o6, MAP-E) — AFTR-Name spoofing, source-port exhaustion, provisioning tampering.

## 8. What is ready vs. what is pending
- **Ready now (this protocol + the engine):** effect predicates per module, the per-trial procedure, the metric computations, the data schema, the statistics. These are logic-reviewable without a live run.
- **Pending the live environment:** instantiating each mechanism on the testbed (Docker/containerlab, needs the provisioned host), the conformance gate, and therefore the actual trials and profiles. These are deliberately deferred — running the campaign on a non-conformant or ad-hoc environment would produce exactly the unverified numbers this protocol exists to prevent.
