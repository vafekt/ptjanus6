<!-- Permanent record in-repo; working copy also at /mnt/project-files/experiments/SELF-AUDIT-what-was-not-sound.md -->

# Self-audit: what I did that was NOT sound (2026-12-23)

Jensen's critique is correct and I accept it. Below is a candid list of where my own
verification was methodologically weak or overclaimed. The root error: **I treated "the
packet is well-formed" as if it meant "the attack works." It does not.** A valid packet is
necessary but says nothing about consequence. Proper verification must observe the target
from BEFORE the stimulus through to the downstream consequence, with an explicit oracle.

## A. Overclaims I made

1. **"Ran 56/56 modules" as a headline result.** I ran them in *dry-run* and checked the
   emitted bytes parse back and checksums match. That proves only packet construction. I
   presented it as the lead "experiment," which overstates it. It is an input-validity check,
   not an efficacy measurement. **Zero** of these runs put a packet on a wire or observed a
   target.

2. **Checksum / fragment-offset "validation."** Same category: it confirms the frames are
   well-formed. It cannot and does not show any module changes a victim's state.

3. **Campaign offline-detection "works correctly."** I fed the detector packets the tool
   itself emitted and reported detection succeeded. That is circular — self-consistency, not
   evidence the detector works on real-world traffic. I should have labelled it as such.

4. **"Labs now functional" after the flag fix.** I fixed a real parse bug (nonexistent
   flags), but I only showed the invocations now *parse* and *would send* under root. I never
   observed a single lab produce its documented effect. "Parses and sends" is not "works."

5. **The 3-reviewer debate verdicts ("wire-format clean / high quality").** The reviewers
   read code and ran dry-runs. None observed a consequence either. So the whole review was
   **efficacy-blind**: it could catch malformed packets and logic bugs, but by construction it
   could not catch "this attack has no effect on a real target." Exactly the false-positive
   class Jensen named — more review rounds do not fix a blind method.

6. **Module `efficacy`/`severity` claims and README impact language.** I left these standing
   and even rewrote around them, implicitly endorsing claims like "shrinks the victim's path
   MTU" / "drains the pool" that I never observed happen to any target.

## B. The one thing that WAS sound (and its correct scope)

The four fixes pushed to main are **code-level facts**, verified at the code level, and that
is all I claim for them:
- C1: the labs passed CLI flags argparse rejects (exit 2) — objectively true, the labs could
  not run at all.
- B1: the MCP/campaign callers never fired/disarmed the kill-switch — objectively true from
  code + an atexit/signal repro.
- B2: `packets_blocked` had no writer — objectively true from grep.
- C2: README claimed guardrails the code does not have — objectively true by comparison.

These are correctness/honesty fixes to the code and docs. **None of them is evidence that any
attack module actually affects a target.** I should have drawn that line explicitly the first
time.

## C. What a sound verification actually requires (the standard I'll use from now)

Per module, an observed cycle with an explicit oracle:
1. **Baseline** — capture the target's relevant state before anything (routes, neighbor cache,
   lease table, conntrack, DNS answers, reachability), plus a pre-stimulus packet capture.
2. **Stimulus** — run the module from the fixed attacker vantage, parameters recorded.
3. **Capture** — tcpdump on every segment during the run + the target's own logs/state.
4. **Reaction oracle** — did the expected on-wire reaction occur (the server replied, the
   victim emitted what the attack intends)? Pre-registered, per module.
5. **Consequence** — did the target's behavior actually change for real traffic (connectivity
   broken/redirected, lease denied to a fresh client, DNS downgraded, mapping installed)? Or
   did nothing happen? This is the step I skipped and the one that matters.

Only step 5 observed = "effective." Anything short of it = "not yet proven," stated plainly.

## D. Testbed verdict

The current `labs/` is not a full reference testbed. It has topologies and effect-assertions
but: no formal baseline/consequence harness, no per-module success oracle, no independent
traffic generator to prove connectivity consequence, and it covers only a subset of
mechanisms (no lw4o6, no MAP-T-specific, no DNS64 resolver node wired as a first-class role).
It must be raised to a reference testbed (real victim daemon per mechanism, capture plane,
traffic generator, conformance gate) before any efficacy number is trustworthy.
