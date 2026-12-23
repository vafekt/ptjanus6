# Reference testbed — build plan (awaits Kali)

**Status.** This is the build plan for the *full* reference testbed the measurement harness
needs. None of it is validated in the cloud build container: it has no root, no real NIC, and
`deb.debian.org` is outside the network allowlist, so the images cannot be built or run here.
Every config below is written to be **statically reviewable** (syntax, addressing, intent) and
then **built and validated on Jensen's Kali**. Nothing here produces a measurement; it produces
the *targets* the harness measures against.

Why this exists: the 3-reviewer design review found the existing `labs/` are poor as a
*reference* testbed — several mechanisms have no real victim daemon, so "the attack did nothing"
and "we had nothing for it to affect" are indistinguishable. A false positive hides in exactly
that gap. Each node below exists so a specific consequence becomes *observable* or is honestly
declared *not-provable-here*.

## Gap table — what each reviewer finding demands

| Mechanism | Prior state in `labs/` | Why it was unprovable | This plan adds |
|---|---|---|---|
| MAP-T | **absent** (mislabelled "approximated") | no translator → no binding to violate | real **Jool MAP-T** instance + BMR |
| lw4o6 | absent | — | lwAFTR + binding table, as a **binding-check control** |
| NAT64/DNS64 | NAT64 only, **no DNS64** | client never gets a synthesized AAAA | **DNS64 resolver** + IPv4-only server + CLAT client |
| S46 provisioning (DHCPv6) | scapy-vs-scapy | no real DHCPv6 server state to disrupt | real **kea**/`odhcpd` S46 option-defs |
| MAP binding check | decoupled from datapath | binding "rejected" by a toy check, not the forwarder | **NFQUEUE**-wired validator in the real path |
| resource exhaustion | `nf_conntrack_max` unwritable in netns | fake cap → fake "denied" | privileged netns / real `pool4` + writable `conntrack_max` |
| consequence probe | none / per-mechanism ad hoc | — | uniform **application-level** traffic generator |

## Topology (containerlab, additive to the existing `labs/` images)

```
attacker ── L2 ──┬── CE/CLAT ──(softwire)── BR/AFTR ──(IPv4 or XLAT)── IPv4-only-server
                 └── resolver(DNS64) ── legit-client
```

- **attacker** — ptjanus6 runs here, in ATTACK mode (not `-dry-run`).
- **CE/CLAT** — customer edge: 464XLAT CLAT (`jool siit`), MAP-E/MAP-T CE, lw4o6 lwB4.
- **BR/AFTR** — border relay: Jool MAP-T/MAP-E BR, lwAFTR, DS-Lite AFTR.
- **resolver** — DNS64 (`jool`/`unbound` with `dns64`), authoritative for an IPv4-only name.
- **IPv4-only-server** — has only an A record; reachable from v6 only through the translator.
- **legit-client** — runs the traffic generator; its success/failure is the consequence oracle.

## Node configs (reviewable; validate on Kali)

### Jool MAP-T BR (real translator — closes the "MAP-T absent" gap)
```bash
# BR node. Replace the example BMR with the lab's chosen domain.
modprobe jool_mapt
jool_mapt instance add br --netfilter --global-mtu 1500
jool_mapt -i br mapt bmr add \
    --prefix6 2001:db8:ce::/48 \
    --prefix4 192.0.2.0/24 \
    --ea-bits-length 16
jool_mapt -i br mapt dmr add 64:ff9b::/96
# CE side mirrors this BMR; CLAT via `jool siit`.
```
Proves: a MAP-T **port-inject** either lands inside the CE's PSID port range (translated and
delivered to the IPv4 server → consequence) or outside it (dropped by the BR → *no* consequence).
The registry entry for `mape port-inject` stays `lab-instrumented` and its consequence is "did a
TCP SYN reach the IPv4-only server", read from the server-side pcap — **not** a toy binding check.

### lw4o6 lwAFTR (binding-check **control**)
```
# lwaftr.conf (snabb/kea-style) — one binding entry; the control is: a source outside the
# binding table MUST be dropped, a source inside it MUST be forwarded.
binding-table { softwire { ipv4 192.0.2.10; psid 0; b4-ipv6 2001:db8:ce::10; br 2001:db8:br::1; } }
```
Proves (control): if a spoofed binding is "accepted" by ptjanus6 but the lwAFTR still drops the
traffic, the module is a **false positive** — this node is what makes that visible.

### DNS64 resolver + IPv4-only target (closes the "no DNS64" gap)
```
# unbound.conf
server:
  module-config: "dns64 iterator"
  dns64-prefix: 64:ff9b::/96
# authoritative zone: v4only.lab.  IN A 203.0.113.10   (NO AAAA)
```
Proves: a DNS64/NAT64 attack's consequence is "did the legit-client's AAAA for `v4only.lab`
change / did its connection get redirected or dropped", measured by the traffic generator, not by
inspecting the attacker's own packet.

### Real S46 DHCPv6 (closes the scapy-vs-scapy gap)
```json
// kea-dhcp6 option-defs for S46 (RFC 7598): OPTION_S46_CONT_MAPT(95), S46_RULE(89), ...
{ "Dhcp6": { "option-def": [
  {"name":"s46-cont-mapt","code":95,"space":"dhcp6","type":"empty","encapsulate":"s46-cont-mapt-options"}
], "subnet6":[{"subnet":"2001:db8:ce::/64","pools":[{"pool":"2001:db8:ce::100 - 2001:db8:ce::200"}]}] } }
```
Proves: a DHCPv6/S46 starvation or rogue-provision attack's consequence is a real lease-table or
provisioning change on kea, read from kea's lease file / logs — a declared target state exists to
disrupt.

### NFQUEUE-wired binding validator (closes the "decoupled check" gap)
```bash
# Put the binding check IN the datapath, not beside it:
ip6tables -t mangle -A FORWARD -j NFQUEUE --queue-num 0
# validator verdicts ACCEPT/DROP per the real binding table; the forwarder obeys the verdict.
```
Proves: "binding rejected" means the packet was actually dropped by the forwarder, so the
consequence probe can distinguish a real rejection from a cosmetic one.

### Real ceilings (closes the fake-cap gap)
Run the exhaustion labs in a **privileged** netns (or on the host namespace) where
`net.netfilter.nf_conntrack_max` and Jool `pool4` are writable, set a known small cap, and read
the real drop/eviction counters (`conntrack -S`, `jool -i … stats`). A "subscriber denied" claim
is only valid against a real, writable cap.

## Traffic generator (uniform consequence oracle)

One application-level generator on `legit-client`, used identically for every mechanism, so the
consequence is comparable:

```bash
# traffic_gen.sh: N sequential app-level requests through the mechanism under test.
for i in $(seq "${N:-20}"); do
  curl -6 -s -o /dev/null -w '%{http_code} %{time_total}\n' --max-time 3 \
       "http://${LAB_IPV4ONLY_NAME}/probe?i=$i" || echo "FAIL"
done
```
Consequence = a statistically clear drop in success rate / rise in latency *during* the stimulus
versus the baseline window, read by the scorer — not the attacker asserting success.

## Build & validate order (on Kali)

1. `containerlab deploy` the topology; confirm every node is up and the **positive control**
   passes (legit-client reaches `v4only.lab` *before* any attack).
2. For each `lab-instrumented` / `reaction-only` module: run `labs/harness/run_trial.sh` ≥20×,
   then `eval_oracle.py` to aggregate.
3. Record which modules reach `success`, which stay `reaction-only`, and which the testbed still
   cannot prove — and **say so**. Do not upgrade a ceiling to make a number look better.
