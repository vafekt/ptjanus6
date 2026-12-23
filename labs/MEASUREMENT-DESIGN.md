# Measurement design — observe-consequence harness + reference testbed

_Status: DESIGN (for review). Nothing here claims a measured result. It defines HOW each
module will be proven to have (or not have) a real consequence, and what the reference
testbed must provide. Live measurement needs a root/NIC/Docker host (Kali); this repo builds
the framework so the run is turnkey there._

## 0. The problem this fixes

A well-formed packet is **not** an effect. Dry-run builds, pcap round-trips, checksum
checks and green unit tests prove only that the stimulus is *valid*. They say nothing about
whether a target *reacts* or *suffers a consequence*. Prior "verification" conflated the two.
Every efficacy claim must now come from an **observed** baseline→consequence cycle with a
pre-registered oracle, or be labelled **not yet proven**.

## 1. The five-step verification cycle (per module, per trial)

1. **Baseline** — before any stimulus, record the target's relevant state and start a
   capture: routing table, neighbor cache, DHCPv6 leases, conntrack/NAT table, DNS answers,
   tunnel/softwire state, and a reachability probe from a *legit client* (the traffic
   generator) through the mechanism. This is the control.
2. **Stimulus** — run the ptjanus6 module from a fixed, recorded attacker vantage with
   recorded parameters. Arm the kill-switch first.
3. **Capture** — tcpdump on every segment for the whole trial (attacker, victim, server,
   CE/PE), plus each node's daemon logs and live state during the run.
4. **Reaction oracle** — did the *expected on-wire reaction* occur? (The server replied, the
   victim emitted/accepted what the attack intends.) Pre-registered per module. Reaction
   present but no consequence still means the attack "landed" but may be inert.
5. **Consequence oracle** — did the target's *behaviour actually change for real traffic*?
   Re-run the legit client probe and diff against baseline: connectivity broken, redirected
   through the attacker, lease denied to a fresh client, DNS downgraded, mapping installed,
   pool exhausted. **This is the step that decides "effective".**

Success = reaction oracle TRUE **and** consequence oracle TRUE, over N trials. Anything less
is reported as its true partial state, never as "compromised".

**Trial independence does NOT come from the kill-switch.** The kill-switch reverts only
*attacker-injected* state (its own rogue route, a withdraw RA). It cannot undo *target* state
the attack caused: a poisoned neighbor cache, autoconfigured rogue-prefix addresses with long
lifetimes, committed DHCPv6 leases, conntrack/NAT bindings, reassembly buffers. So each oracle
contract carries an explicit **`teardown`** (flush the cache, release leases / restart the
daemon, delete the tunnel/route, `conntrack -F`, remove any injected cap) run in a crash-safe
trap, followed by a mandatory **post-teardown re-baseline assertion** (observed state ==
control, not merely "conformance still passes"). Modules whose target state cannot be reset by
GC/timeout alone (nd-ra-flood, nd-cache-exhaust, the exhaust family) require a hard reset
between trials or their trial N+1 is biased by trial N. Reactive/race modules
(dhcpv6-rogue-server, nd-dad-dos, clat-dad, na-spoof vs a legit responder) must randomise the
race phase per trial and report **race-win probability separately** from effect-given-win —
otherwise 30/30 is a property of a fixed arming order, not the attack.

### Evidence taxonomy (label every result)
- **attacker-observable** — the attacker sees it directly from its own vantage (a reply, redirected traffic arriving, a synthesized DNS answer). Strongest; matches a field attacker.
- **lab-instrumented** — only visible by reading victim-internal state (neighbor cache, lease table, conntrack). Real, but needs both-sides instrumentation.
- **reaction-only** — a reaction was (or can only be) observed, but the real-world consequence was not, because the thing that would feel it is absent (no CLAT/DNS64 client for PREF64, etc.). One notch above a bare dry-run; NOT efficacy.
- **not-provable-here** — the consequence is only definable against a device/node the testbed lacks (an IDS to evade, an RA-Guard, an MLD-snooping querier, a non-compliant stack, a real resource ceiling). Reported as such, never as success. This is the honest home of the covert/evasion/flood families today.

A well-formed-but-unobservable predicate is unfalsifiable, so every `consequence_probe` must have a **positive control**: it must yield signal A at baseline and a *different* signal B under a known-good attack, or the oracle does not count. And a module never grades its own evidence class: the external registry (`labs/oracles/oracles.json`) assigns the ceiling, and the harness overrides any `vantage`/`severity` a module's own `verify()` asserts.

## 2. Per-module oracle registry

Each of the 56 modules declares a measurement contract, stored declaratively and validated
for completeness against the live registry (a module with no oracle fails the check, so the
set can never silently drift). Fields:

```
module_id:
  mechanism:           # nat64 | dslite | nd | ...
  vantage:             # link-local-ce | on-path-dns | on-path-dhcp | ...
  expected_reaction:   # the on-wire reaction that proves the stimulus landed
  reaction_probe:      # how step 4 observes it (pcap filter / node command)
  consequence:         # the real-world effect on the target
  consequence_probe:   # how step 5 observes it (legit-client probe + state diff)
  evidence_class:      # attacker-observable | lab-instrumented | reaction-only | not-provable-here
                       # assigned EXTERNALLY by the registry; a module cannot raise its own ceiling
  success_oracle:      # boolean predicate over the probes
  caveats:             # conditions the effect depends on (e.g. rapid-commit on)
```

### Worked examples (to be reviewed, then completed for all 56)

- **nd-ra-rogue** — vantage link-local-ce. expected_reaction: victim sends a Router
  Solicitation / accepts the rogue RA (pcap: RA from attacker MAC, victim later sources from
  rogue prefix). consequence: victim installs a default route via the attacker AND/OR
  autoconfigures the rogue prefix, so the legit client's off-link traffic now transits the
  attacker. consequence_probe: diff `ip -6 route`/`ip -6 addr` on victim + confirm attacker
  tcpdump sees the victim's forwarded traffic (attacker-observable once forwarding is on).
  Current lab checks the state change (lab-instrumented) but NOT that traffic actually
  transits the attacker — that is the gap to close.

- **nat64-pref64-rogue** — vantage link-local-ce. expected_reaction: victim adopts the rogue
  PREF64 (RA PREF64 option accepted). consequence: client's AAAA synthesis / NAT64 path now
  uses the attacker-chosen prefix, so IPv4-only destinations route to the attacker or break.
  consequence_probe: legit client resolves+connects to an IPv4-only server; baseline succeeds
  via real NAT64, after-stimulus it fails or lands on the attacker. (lab needs a DNS64
  resolver node + real IPv4 server — see testbed gaps.)

- **dslite-b4-spoof** — vantage link-local-ce (forges the B4 outer IPv6 source). expected_
  reaction: AFTR decapsulates the attacker's softwire packet as if from the real B4 (pcap at
  AFTR uplink shows the inner IPv4 egressing from the CGN). consequence: attacker's inner
  traffic is NATed out the subscriber's public IPv4 (attribution/abuse) and/or the real B4's
  CGN state is polluted. consequence_probe: server sees attacker inner traffic from the
  subscriber CGN address; diff conntrack on AFTR. (attacker-observable at the server.)

- **dhcpv6-starvation** — vantage link-local-ce. expected_reaction: server commits a lease
  per forged Rapid-Commit Solicit (pcap: Reply per Solicit). consequence: pool exhausts — a
  fresh legit client is DENIED an address. consequence_probe: after the flood, a new client
  solicits; baseline it gets a lease, after it gets none / NoAddrsAvail. caveat: against a
  server that ignores Rapid Commit this is only an Advertise/CPU flood — must be reported as
  such, not as exhaustion.

## 3. Harness architecture

```
labs/harness/
  run_trial.sh            # one (module, defence) trial: baseline→stimulus→capture→oracles→restore
  collect_baseline.sh     # snapshot target state + start per-node tcpdump + legit-client probe
  eval_oracle.py          # pure: reads baseline+after state/pcap, applies success_oracle -> JSON
  traffic_gen.sh          # background legit client(s) generating real through-mechanism traffic
  oracles/<mechanism>.yml # the per-module contracts of §2
  schema.json             # per-trial record schema (matches CAMPAIGN.md §5)
```

- `eval_oracle.py` is **pure and unit-testable in the cloud** (feed it recorded
  baseline/after fixtures; assert the right pass/fail), so the harness LOGIC is proven here
  even though the live run is not.
- `run_trial.sh` loops N trials (default 30), re-checks conformance and fires the kill-switch
  between trials, and emits one JSON record per trial (Wilson-CI aggregation per CAMPAIGN.md).
- Capture plane: every node runs tcpdump to a shared volume; logs collected per node.
- Traffic generator: a legit client continuously exercises the mechanism so step 5 can see a
  consequence on *real* traffic, not just a state table.

## 4. Reference testbed requirements (and current gaps)

| Mechanism | Real victim datapath REQUIRED on Kali | Cloud-buildable approximation today | Gap to close |
|---|---|---|---|
| NAT64/DNS64 | Jool NAT64 (or tayga) **+ a real DNS64 resolver** (bind9/unbound) + IPv4 server | tayga NAT64 present; **no DNS64 resolver node** | add resolver node, IPv4-only server, client |
| 464XLAT | Jool CLAT (SIIT) + PLAT (NAT64) | tayga clat/plat present | add legit IPv4 client proving double-translation consequence |
| MAP-T | Jool MAP-T (stateless NAT46 double-translation) | **ABSENT** - the `mape` lab is a MAP-E-shaped ip6tnl+NAPT, not MAP-T; the gap table previously mislabelled it | stand up real Jool MAP-T, or drop MAP-T from claimed coverage |
| lw4o6 | lwAFTR with A+P {source+IPv4+port-set} binding | **ABSENT** - and it is the *control* that makes the DS-Lite b4-spoof finding comparative (lw4o6-b4-spoof must FAIL where DS-Lite succeeds) | add a kernel/VPP lwAFTR, or an NFQUEUE A+P binding-validator wired into the datapath |
| MAP-E | real MAP CE/BR (OpenWrt/VPP) | **approximated** by ip6tnl + restricted MASQUERADE | real MAP-E implementation |
| DS-Lite | isc-aftr / kernel AFTR+B4 | kernel ip6tnl + CGN NAT44 (real datapath) | real AFTR daemon optional; add traffic-level consequence |
| lw4o6 | snabb lwAFTR | **absent** | add lw4o6 topology + daemon |
| 6rd/6in4/ISATAP | kernel sit/ip6tnl | kernel tunnels present | add consequence probe |
| ND / DHCPv6 / MLD / ICMPv6 / frag / exthdr | radvd + kea + real victim stack | present | add traffic-level consequence (not just state diff) |

Honest summary: the current labs use real kernel datapaths for DS-Lite/tunnels and real
daemons (radvd/kea/tayga) for first-hop/NAT64, but (a) MAP-E/MAP-T are approximations not
real MAP, (b) there is no DNS64 resolver / lw4o6 node, (c) provisioning uses a scapy
responder not a real S46 server, and (d) consequence is proven for only some modules (ping
through the mechanism) and not uniformly. A reference testbed closes all four.

## 5. What runs in the cloud now vs awaits Kali

- **Cloud now (real):** `eval_oracle.py` unit tests on recorded fixtures; YAML/clab lint;
  static validation that every lab tool-invocation uses a real module + real CLI flag
  (guards the C1 class); completeness check that every registry module has an oracle.
- **Awaits Kali (marked, never fabricated):** every live trial — baseline, stimulus on the
  wire, capture, reaction/consequence oracles — because it needs root + NICs + containerlab,
  and the lab image build needs Debian apt mirrors this cloud network blocks.

## 6. Design-review outcome (3 reviewers, cross-examined) and the honest ledger

Three independent reviewers attacked this design (oracle rigor, testbed realism, harness
honesty) and converged. Corrections now folded in above:
- trial independence must come from explicit per-module **teardown + re-baseline**, not the
  kill-switch (which reverts only attacker state);
- the **external registry owns `evidence_class`** — a module's own `verify()`/`severity` may
  never raise its ceiling, and the harness overrides it;
- added **reaction-only** and **not-provable-here** terminal states, and the **positive-control**
  requirement for every consequence probe;
- fixed the gap table: **MAP-T and lw4o6 do not exist** on the testbed (MAP-T was mislabelled
  as "approximated"); **DNS64 resolver + IPv4-only client** is the #1 missing datapath;
  provisioning is scapy-vs-scapy, not a real S46 client/server; the exhaustion "denial" rests
  on an **artificial `connlimit` cap** (real ceiling needs a writable `nf_conntrack_max` or a
  real Jool `pool4` limit); oracles must standardise on **pcap + parser**, not `grep` of
  tcpdump text; every MITM/hijack must also measure the **negative half** (the legit path
  stops seeing the subscriber), not just the redirect.

### Honest ledger of what is provable, per the registry (`labs/oracles/oracles.json`)
Externally-assigned evidence ceilings across the 56 modules:
- **attacker-observable (14)** — a crisp consequence the attacker/server can see (e.g.
  dslite-b4-spoof, tunnels-proto41-inject, recon/SNMP disclosure).
- **lab-instrumented (23)** — real but only visible in victim-internal state; needs both-sides
  instrumentation and (for the exhaust family) a real ceiling.
- **reaction-only (6)** — stimulus lands but the consequence needs a client the testbed lacks
  (nat64-pref64-rogue, dns64-dnssec, hairpin, clat-source-outside, opt108, mape-port-inject).
- **not-provable-here (13)** — consequence is only definable against an absent device (all
  covert/evasion exthdr+frag modules, the MLD family). These must never be reported as working.

### What the cloud build proves vs what awaits Kali (no overclaim)
- **Cloud, real, runs now:** the registry completeness/consistency check; the **stimulus-structure
  introspection** (`tests/test_oracle_registry.py`) that each emitted frame carries the layers its
  reaction needs (catches "the packet cannot produce the claimed reaction" — e.g. a regression
  dropping Rapid-Commit or the PREF64 option); the static lab-invocation check (guards the
  nonexistent-flag class); YAML/clab lint. These prove **structure and scorer logic only — not
  that any target reacts.**
- **Awaits Kali (marked, never fabricated):** every baseline→stimulus→capture→reaction→consequence
  trial, because it needs root + NICs + containerlab (and the lab image build needs Debian apt
  mirrors this cloud network blocks). No efficacy number exists until oracles are re-run against
  golden captures from a real run on the reference testbed built per §4.
