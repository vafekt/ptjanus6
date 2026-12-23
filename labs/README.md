# ptjanus6 impact testbed

This directory holds the **impact-verification** layer: reproducible containerlab
topologies that prove each attack actually *affects a live target*, not merely that it
builds a well-formed packet.

ptjanus6 is verified at two layers:

| Layer | Where | Proves | Root? |
|---|---|---|---|
| **Construction + safety** | `tests/` (pytest, 984 tests) | each function builds the exact RFC-correct packet, options plumb through, dry-run sends nothing, kill-switch/auth work | no |
| **Impact** | `labs/` (containerlab) | firing the attack produces its documented effect on a real Linux target / service | yes |

> **Attacker vantage: what these labs prove vs. what a field attacker sees.** A real
> pentester sits **only on their own side** of the link (they are not on the victim unless
> they control it or run C2 there). They can confirm only what they *send* and what *comes
> back to them*: an SNMP response, redirected traffic arriving, a probe reply. The labs here
> are **instrumented on both sides**, so they can *verify* more than a field attacker could
> (read the victim's neighbor cache, tunnel config, conntrack table). Where a result depends
> on reading victim-internal state it is labelled **lab-instrumented**; where the attacker
> observes it directly (a reply, redirected traffic landing on the attacker) it is
> **attacker-observable**. The toolkit itself reports only what it sent and what it observed
> back. It does not assert victim-internal effects it cannot see, and does not claim 100%
> where the vantage does not support it.

**Design & methodology.** The rationale, RFC mapping and target architecture for this
testbed are in [`SPEC.md`](SPEC.md); the end-to-end exploitability-measurement protocol
(per-trial procedure, metrics, data schema, honesty rules) is in [`CAMPAIGN.md`](CAMPAIGN.md).
The containerlab topologies below are the concrete realization; a full multi-mechanism
measurement run additionally needs a root-capable host.

**Observe-consequence layer (2026-12).** A design review found the checking method itself was
weak: a well-formed packet was being read as a working attack. The corrected method — observe
the target from *before* the stimulus through to the downstream *consequence*, with a
pre-registered oracle — and an honest accounting of what this testbed can and cannot prove are
in [`MEASUREMENT-DESIGN.md`](MEASUREMENT-DESIGN.md). Per-module oracles and honest evidence
ceilings: [`oracles/oracles.json`](oracles/oracles.json). The runnable harness (scorer validated
in CI; trial scripts await Kali): [`harness/`](harness/README.md). The full reference testbed
still to be built (real MAP-T, lw4o6 control, DNS64, S46, NFQUEUE binding, real ceilings):
[`REFERENCE-TESTBED.md`](REFERENCE-TESTBED.md). A candid self-audit of what was *not* sound in
the first verification pass: [`SELF-AUDIT.md`](SELF-AUDIT.md).

## Requirements
- Docker, and [containerlab](https://containerlab.dev) (`bash -c "$(curl -sL https://get.containerlab.dev)"`).
- The lab image: `docker build -t ptjanus6-lab:latest labs/image`.
- Root (containerlab needs it): run the `clab`/`impact.sh` commands with `sudo`.

One image (`labs/image/Dockerfile`) serves every role (router/victim/attacker/DHCP
server/AFTR/B4): iproute2, radvd, kea-dhcp6, tcpdump, **iptables + conntrack** (for the
DS-Lite CGN NAT44), scapy and ptjanus6 (bind-mounted).

## Neighbor Discovery lab (`nd/`)
Shared L2 segment built by a self-contained `switch` node (no host bridge needed):
`router` (radvd, prefix `2001:db8:aaaa::/64`) → `victim` (SLAAC) → `attacker` (ptjanus6).

```bash
docker build -t ptjanus6-lab:latest image
cd nd
sudo clab deploy -t nd.clab.yml
sudo bash impact.sh          # snapshot -> attack -> re-snapshot -> assert
sudo clab destroy -t nd.clab.yml --cleanup
```

`impact.sh` verifies, against the live victim/router kernel state:

| Module | Success signal asserted | Result |
|---|---|---|
| `nd-ra-rogue` | victim autoconfigures an address in the attacker's rogue prefix | PASS |
| `nd-na-spoof` | victim's neighbor cache maps the gateway to the attacker's MAC | PASS |
| `nd-cache-exhaust` | router neighbor cache fills with hundreds of unresolvable entries | PASS |
| `nd-ra-flood` | victim autoconfigures many extra addresses (to its `max_addresses` cap) | PASS |
| `nd-dad-dos` | victim's new address goes `dadfailed` (DAD denied) | PASS |

Latest run: **5 passed, 0 failed.**

## DHCPv6 lab (`dhcpv6/`)
Same shared-L2 `switch` pattern (no host bridge). A real **kea-dhcp6** server leases a
small pool on `2001:db8:bbbb::/64` (`::100`–`::11f`, 32 addresses) with a LEGIT DNS
`2001:db8:bbbb::53`; the victim runs ISC **`dhclient -6`**; the attacker runs ptjanus6.

```bash
docker build -t ptjanus6-lab:latest image
cd dhcpv6
sudo clab deploy -t dhcpv6.clab.yml
sudo bash impact.sh          # starts kea, then snapshot -> attack -> re-snapshot -> assert
sudo clab destroy -t dhcpv6.clab.yml --cleanup
```

`impact.sh` verifies against the live kea server and the victim's real `dhclient -6` lease:

| Module | Success signal asserted | Result |
|---|---|---|
| `dhcpv6-rogue-server` | victim's `dhclient6` lease + `/etc/resolv.conf` carry the attacker's **rogue DNS** `2001:db8:bbbb::66` instead of the legit `::53` | PASS |
| `dhcpv6-starvation` | distinct-DUID Solicits + Rapid Commit drain kea's 32-address pool; kea logs `NoAddrsAvail` and a fresh victim is denied a lease | PASS *(conditional, see note)* |

Latest run: **4 passed, 0 failed** (1 baseline sanity check + rogue-server + starvation).

**Determinism (rogue-server).** DHCPv6 selection is a race, so the harness makes it
reproducible without weakening the result: (1) the reactive rogue listener is armed ~3 s
*before* the victim solicits; (2) the victim is forced into a clean `INIT → Solicit` via a
fresh `dhclient` lease file (a stale lease makes `dhclient` send `Confirm`/`Rebind`, which
this reactive module does not answer). kea stays **up** throughout. The rogue wins on
merit: kea Advertises first (pref 0) but the rogue's **Preference-255** Advertise makes
`dhclient` select it immediately (RFC 8415 §18.2.9) and bind to the rogue DNS. Observed
on the victim: `option dhcp6.name-servers 2001:db8:bbbb::66`.

**Starvation, depends on Rapid Commit (disclosed).** `dhcpv6-starvation` floods **Solicits**
with distinct DUIDs/IAIDs, each carrying a **Rapid Commit** option by default (RFC 8415
§18.3.1; `ptjanus6/plugins/dhcpv6/starvation.py`, disable with `--no-rapid-commit`). A server
that honours Rapid Commit answers each forged Solicit with a committed **Reply**, so the pool
drains. Measured: kea committed leases **0 → 32 distinct** (the memfile CSV shows ~96 rows
because LFC compaction is off, de-duplicated by address it is the 32-address pool), kea logs
`NoAddrsAvail` (576 hits), and a fresh victim afterwards gets **no** lease (`global_addr=''`,
0 bound events).

**Honest caveat.** This lab's kea runs with `rapid-commit: true`, a **non-default** option. It is the single server-side knob that lets a Solicit flood commit leases. Against a
**default** DHCPv6 server (Rapid Commit off, the common case) the same flood is only an
Advertise-generation / CPU / bandwidth flood, **not** guaranteed pool exhaustion; true
exhaustion there needs the stateful Solicit→Request (SARR) completion, which the module does
not yet implement. The PASS above is therefore conditional on a Rapid-Commit-honouring server.

## DS-Lite lab (`dslite/`)
A full **RFC 6333 DS-Lite softwire on plain Linux** (no Jool): the AFTR and B4 are kernel
`ipip6` tunnels (IPv4-in-IPv6, outer Next Header 4) and the AFTR does CGN NAT44 with
`iptables -t nat MASQUERADE` + `nf_conntrack`. The shared L2 **access** segment is the usual
self-contained `switch` node; the IPv4 `server` hangs off the AFTR's v4 uplink (a separate
link). The point-to-point softwire is keyed on the **victim B4's outer IPv6**, which is
exactly what makes the B4-spoof test meaningful (the attacker forges that same source).

```
  b4 (B4) ───────┐
  attacker ──────┼─ switch ── aftr:eth1   aftr:eth2 ── server (IPv4 203.0.113.1)
  aftr:eth1 ─────┘   (softwire concentrator + CGN NAT44)

  access (IPv6) 2001:db8:a::/64  aftr=::1  b4=::2 (victim)
  softwire      192.0.0.1 (AFTR) / 192.0.0.2 (B4)      inner customer 192.168.1.100
  v4 uplink     203.0.113.0/24  aftr=.254 (CGN public)  server=.1
```

```bash
docker build -t ptjanus6-lab:latest image   # now also installs iptables + conntrack
cd dslite
sudo clab deploy -t dslite.clab.yml
sudo bash impact.sh          # baseline -> snapshot -> attack -> re-snapshot -> assert (~1.5-2 min)
sudo clab destroy -t dslite.clab.yml --cleanup
```

`impact.sh` first proves the softwire is live (a legit B4→server flow decapsulates, NAT44s
and round-trips), then fires each attack and asserts its effect on the live AFTR:

| Module | Success signal asserted | Result |
|---|---|---|
| `dslite-b4-spoof` | forging the victim B4's outer IPv6, the inner packet **emerges at the server from the CGN address** `203.0.113.254` | PASS |
| `dslite-b4-spoof` | the server's reply is **delivered back to the real victim B4** `2001:db8:a::2` over the softwire (attribution/MITM, §5.2) | PASS |
| `dslite-b4-spoof` | the AFTR gains a **CGN conntrack binding attributed to the spoofed softwire** (`src=192.168.1.100`) | PASS |
| `dslite-aftr-exhaust` | the AFTR's shared CGN **state table climbs sharply** (0 → ~800+ bindings from one flood) | PASS |
| `dslite-aftr-exhaust` | under a small state cap, state pins **at** the cap (`CAPPED=50`) and, gated on `CAPPED ≥ CAP`, a **fresh legit B4 UDP/53 flow is REFUSED** (0 reach the server; uncapped control = 1) | PASS |
| `dslite-softwire-frag` | the AFTR's **IPv6 reassembly counter** `Ip6ReasmReqds` climbs by ~`--num` (buffers tied up, then `Ip6ReasmTimeout`/`Fails`) | PASS |

Latest run: **7 passed, 0 failed.** No `dslite` module bug found. The cap-denial sub-test was
**made deterministic this pass** (it previously pinned *below* the cap and reported a false PASS, see note); all three modules behaved as documented against the live softwire.

**b4-spoof (headline, §5.2).** The AFTR identifies a customer solely by the outer IPv6
source (RFC 6333 §6.6, no SAVI). The attacker, on the access segment, sends
`IPv6(src=victim-B4, dst=AFTR)/IPv4(192.168.1.100→server)` (outer NH 4). The AFTR
decapsulates it (it matches the point-to-point tunnel's `remote`), NAT44s it, and the inner
SYN reaches the server as `203.0.113.254.40000 > 203.0.113.1.80 [S]`; the reply goes to the
**real** B4 (`IP6 2001:db8:a::1 > 2001:db8:a::2: IP 203.0.113.1.80 > 192.168.1.100.40000`).
Deterministic: the attacker passes `--aftr-mac` (no ND race) and we snapshot conntrack
before/after.

**aftr-exhaust (§5.1): note on the cap.** The primary signal is the *raw* CGN state climb
(0 → ~800+ bindings from a single `--num 1000` flood of distinct inner ports), measured with
`conntrack -C`. To also demonstrate subscriber-facing **denial** at small scale we install an
**artificial** `iptables ... -m connlimit --connlimit-above 50 -j DROP` cap on the AFTR. The
flood must leave *lasting* state for the cap to bite: the server therefore **silently drops** the
flooded UDP/53 for the sub-test, otherwise its ICMP port-unreachables tore the bindings down early
and committed state pinned *below* the cap (measured 43–46 < 50), so the cap never fired and the
fresh flow wrongly passed. (That false PASS was a real defect in this harness, found and fixed this
pass.) With the drop in place, committed state pins **exactly at the cap (50)**. The conclusion is
now **gated**: the harness asserts `CAPPED ≥ CAP` *before* declaring denial, and probes the fresh
flow with the **same protocol**, a real DNS/UDP-53 query from the B4 over its softwire, which is
then refused (0 reach the server; uncapped control = 1). The cap stands in for the real
`net.netfilter.nf_conntrack_max` / RFC 6888 per-AFTR state budget because **that sysctl is
read-only in the clab container netns** (`sysctl -w` → `Invalid argument`); it is clearly
labelled as a stand-in in the harness output.

**softwire-frag (§5.3): cleanly observable on Linux.** Each incomplete first fragment
(`IPv6ExtHdrFragment(offset=0, m=1, nh=4)`) destined to the AFTR enters its IPv6 reassembly
path; `Ip6ReasmReqds` in `/proc/net/snmp6` climbs by exactly `--num`, and as the never-
completed datagrams age out, `Ip6ReasmTimeout`/`Ip6ReasmFails` climb by the same amount, the reassembly-buffer DoS is directly visible in the kernel counters.

### DS-Lite provisioning-plane: AFTR-Name hijack (`impact_provision.sh`)
A second topology node (`provisioner`, `2001:db8:a::53`) and two independent lab scripts
(`legit_prov.py`, `b4_provision.py`) add the **management/provisioning plane** DS-Lite needs:
the B4 learns its AFTR by **DHCPv6 OPTION_AFTR_NAME** (RFC 6334, opt 64). The legit server
is a scripted scapy responder (serving the real AFTR name at Preference 100, chosen over
kea because encoding opt-64 and driving the Preference lever through kea config is brittle;
noted in the file). Run: `cd labs/dslite && sudo clab deploy -t dslite.clab.yml &&
sudo bash impact_provision.sh ; sudo clab destroy -t dslite.clab.yml --cleanup`.

| Module | Success signal asserted | Result |
|---|---|---|
| *(baseline)* | B4 learns `aftr.real.example → 2001:db8:a::1`, builds `dslite0` **remote = real AFTR**, B4→server IPv4 **2/2** round-trips over the softwire | PASS |
| `dslite-aftr-name-spoof` | the Pref-255 rogue Advertise (`aftr.evil.example`) **beats the legit Pref-100**; the B4 rebuilds `dslite0` with **remote = 2001:db8:a::666 (attacker)** | PASS |
| `dslite-aftr-name-spoof` | **2 encapsulated IPv4-in-IPv6 packets** (`192.168.1.100→203.0.113.1`) are captured **at the attacker**, the subscriber's entire IPv4 service is now tunnelled to the attacker (full softwire MITM) | PASS |

Latest run: **4 passed, 0 failed.** **Attacker vantage (honest):** the *field-observable* proof
is the redirected traffic **arriving at the attacker** (the 2 encapsulated packets captured here), exactly what a real attacker, who sits only on their own side, sees directly. The claim that the
B4's kernel tunnel endpoint "moved" is read from the **lab's instrumentation** (both sides visible);
a field attacker does not see the B4's config and infers the hijack from the traffic they now
receive. We do not claim victim-internal state the attacker could not observe.

### DS-Lite management plane: SNMP / transition-MIB attacks (`impact_snmp.sh`)
An SNMP agent on the AFTR (`labs/dslite/snmp/aftr_snmp_agent.py`, a scripted IPv6/UDP-161
SNMPv2c responder, net-snmp can't easily serve the RFC 7870 tables; independent lab code)
rebuilds every table row **on each request from the AFTR's live kernel state** (`ip -6 tunnel
show` + `conntrack -L`): sysDescr, the DS-Lite MIB `1.3.6.1.2.1.240.1.*`, the NAT session
table `1.3.6.1.2.1.123.1.9.*`, and a writable `ifAdminStatus` wired to the real `aftr0`
netdev (`public`=read-only, `private`=read-write). Run: `cd labs/dslite && sudo clab deploy
-t dslite.clab.yml && sudo bash impact_snmp.sh ; sudo clab destroy -t dslite.clab.yml
--cleanup`. The three attacks, with results split by **vantage** (see the top-of-file note):

| Module | Success signal asserted | Vantage | Result |
|---|---|---|---|
| `snmp-recon` | agent found; **`public` and `private` both answer** with sysDescr ("ptjanus6 DS-Lite AFTR …, 1 softwire, N CGN bindings"); bogus communities silent | attacker-observable | PASS |
| `snmp-transition-enum` | `--community public` dumps **39 rows** across both MIB subtrees carrying the **real** flow: inner `192.168.1.100:47123`, CGN `203.0.113.254`, dst `203.0.113.1`, and the subscriber's B4 outer IPv6 `2001:db8:a::2`, the live subscriber map leaked to a read community | attacker-observable | PASS |
| `snmp-set-abuse` | `private` SET `ifAdminStatus.2=2` → **error-status 0 (ACCEPTED)**; the attacker's **own follow-up GET** reads the object flipped **1→2** | attacker-observable | PASS |
| `snmp-set-abuse` | `public` (read-only) SET → **REFUSED (error-status 17, notWritable)**; follow-up read shows it unchanged (RO/RW split real) | attacker-observable | PASS |
| `snmp-set-abuse` | the accepted SET drove `aftr0` admin-**DOWN** and the dependent B4→server ping dropped **2/2 → 0/2** | **lab-instrumented** | PASS |

Latest run: **17 passed, 0 failed.** The recon/enum/SET-accepted/RO-RW results are **attacker-
observable**, the agent's replies come back to the attacker, and the SET effect is confirmed by
the attacker's *own* follow-up read, not by peeking at the victim. The interface-down DoS is
**lab-instrumented** (both sides visible); a field attacker would infer it from the follow-up read
or the device going unreachable. **Honest note on SET depth:** bringing `aftr0` down also flushed
the kernel route `192.168.1.0/24 dev aftr0`, so a later `link up` alone does not heal the datapath
(the script's restore re-adds the route). The real effect is deeper than the flag.

## NAT64 lab (nat64/)
A **composite NAT64 emulation on plain Linux** (no Jool, no kernel module): the translator is
**tayga** (userspace stateless **SIIT**, RFC 7915, over a TUN device) plus `iptables -t nat
MASQUERADE` + `nf_conntrack` on the IPv4 side. Note the honest distinction: tayga itself is SIIT +
a 1:1 dynamic-pool binding, **not** an RFC 6146 stateful NAT64, the N:1 port-multiplexed sharing,
per-flow state and TCP semantics come from the kernel **NAT44** (MASQUERADE/conntrack). The
composite is a faithful *analog* for the port/state-exhaustion vector (the conntrack table on the
shared public IPv4 is a legitimate stand-in for the NAT64 port budget); Jool stateful mode is the
reference RFC 6146 implementation. On the IPv4 side, tayga maps each distinct IPv6 source to an IPv4 from its `dynamic-pool`; the
MASQUERADE/conntrack table on the v4 uplink is the measurable **shared NAT44 state / pool** that
`nat64-pool-exhaust` fills. The shared L2 **access** segment is the usual self-contained `switch`
node; the IPv4 `server4` hangs off the translator's v4 uplink (a separate link). clab `linux`
nodes already run with full caps and a `/dev/net/tun` node, so tayga needs no extra privileges.

```
  client6 (IPv6-only) ─┐
  attacker ────────────┼─ switch ── nat64:eth1   nat64:eth2 ── server4 (IPv4 100.64.0.1)
  nat64:eth1 ──────────┘   (tayga SIIT + CGN NAT44 / MASQUERADE)

  access (IPv6)  2001:db8:64::/64   nat64=::1  client6=::2  attacker=::666
  Pref64         64:ff9b::/96       (RFC 6052 Well-Known Prefix; embeds the IPv4 dst)
  tayga TUN      ipv4-addr 192.168.255.1 ; dynamic-pool 192.168.0.0/16
  v4 uplink      100.64.0.0/24      nat64=.254 (MASQUERADE/CGN public)  server4=.1
```

The uplink is **100.64.0.0/10** (RFC 6598 CGN shared space), *not* the usual `203.0.113.0/24`.
tayga applies a **non-global-IPv4 filter** loosely related to RFC 6052 §3.1: it refuses to
translate `64:ff9b::` to RFC1918/TEST-NET, but it **permits** CGN `100.64.0.0/10`, which RFC
6598 also calls "not globally routable", so this is a pragmatic filter (CGN is the real
provider-side range and keeps the lab isolated), **not** a strict §3.1 implementation. (The
harness exercises only a non-global *source*; it does not currently send to a non-global WKP
*destination*, so treat the TEST-NET-refusal as tayga's documented behavior, not a lab assertion.)

```bash
docker build -t ptjanus6-lab:latest image   # now also installs tayga + scapy>=2.6.0
cd nat64
sudo clab deploy -t nat64.clab.yml
sudo bash impact.sh          # (re)starts tayga, then baseline -> snapshot -> attack -> re-snapshot -> assert (~2 min)
sudo clab destroy -t nat64.clab.yml --cleanup
```

`impact.sh` first proves the translator is live (a legit IPv6-only `client6`→`server4` ping is
SIIT-translated, NAT44'd and round-trips), then fires each attack and asserts its effect on the
live tayga translator:

| Module | Success signal asserted | Result |
|---|---|---|
| `nat64-pool-exhaust` | the translator's shared **NAT44 state table climbs sharply** (0 → **~791** half-open CGN bindings from one `--num 1000` flood, each holding a port of the public IPv4; ~20% of frames don't land, see note) | PASS |
| `nat64-pool-exhaust` | under a small state cap, a **fresh legit client6 flow is refused** once the budget is reached (0/2 echoes) | PASS |
| `nat64-hairpin` | the translator **forwards a source-in-Pref64 packet** (translates `64:ff9b::6440:9` → `100.64.0.9` → server4), **no source-in-Pref64 ingress guard** (RFC 6052 §5 ingress validation / loop-prevention is SHOULD-level, *not* an RFC 6146 §5.4 hairpin MUST on this case) | PASS |
| `nat64-pref64-rogue` | the rogue **RFC 8781 PREF64 option** (prefix `2001:db8:66::`, plc 0) is delivered on-wire to client6 and is well-formed | PASS *(construction/delivery check, the impact is the row below)* |
| `nat64-pref64-rogue` | client6's kernel **accepts the rogue RA** (installs a default route via the attacker) | PASS *(the actual device impact)* |

Latest run: **6 passed, 0 failed** (1 baseline sanity check + 5 asserted signals). **No `nat64`
module bug found**. All three modules built exactly the RFC-correct packets and behaved as
documented against the live translator. (Lab-image fix only: Debian bookworm ships **scapy
2.5.0**, which lacks `ICMPv6NDOptPREF64` (RFC 8781, added in scapy 2.6.0), so `nat64-pref64-rogue`
was silently skipped at import; the image now pins `scapy>=2.6.0`. This is an image gap, not a
toolkit bug. The module registers and runs on the test env's scapy 2.6.1.)

**pool-exhaust (§3.1): the headline.** Each distinct random IPv6 source/port is SIIT-translated
to a distinct tayga pool IPv4 and then MASQUERADE'd, creating one `nf_conntrack` binding on the
shared public IPv4 `100.64.0.254`, measured **0 → ~791** from one `--num 1000` flood (`conntrack
-L -f ipv4`). About 20% of frames leave no binding: scapy opens a fresh socket per frame and some
are lost under the burst, so the *climb* (not a round 1000) is the signal. `server4` **silently
drops inbound TCP**, so each flow leaves a **half-open `SYN_SENT`**
binding (the realistic RFC 6888 state-exhaustion vector); if the SYNs were RST'd instead, each
binding would be torn down at once and state would never accumulate. To also show subscriber-
facing **denial** at small scale we install an **artificial** `iptables -m connlimit
--connlimit-above 50 -j DROP` cap on the translator's FORWARD chain and show a fresh legit
client6 flow is then refused (0/2). This stands in for the real `net.netfilter.nf_conntrack_max`
/ RFC 6888 per-translator budget because **that sysctl is read-only in the clab netns** (`sysctl
-w` → `Invalid argument`); the cap is clearly labelled as a stand-in in the harness output.

**hairpin (§3.2): source-in-Pref64 ingress, honest translator-dependent signal.** Despite the
module name, what this asserts is *source-in-Pref64 ingress acceptance*, not true hairpinning (a
real hairpin needs the **destination** to be another same-NAT64 subscriber's pool address; RFC
6146 §5.4 places its MUST on that loop case, not on this one). The module builds a packet whose
IPv6 **source is inside Pref64** (an already-translated address). Against an ingress-filtering
NAT64 this is dropped and the attack has *no* visible effect (a weak signal). The
live tayga translator, however, does **not** apply a general source-in-prefix drop: with a source
that embeds a *translatable* (CGN/global) IPv4 (`64:ff9b::6440:9` ⇒ `100.64.0.9`) tayga happily
translates it and forwards the result to server4, visible both on the translator's TUN (pre-NAT)
and at server4 (post-MASQUERADE). So the asserted signal is the **forwarding itself**: tayga
applies no source-in-Pref64 ingress filter (RFC 6052 §5 ingress validation / loop-prevention is
SHOULD-level, not an RFC 6146 §5.4 MUST on this case), a real observed weakness (attacker can
inject a packet carrying an arbitrary embedded IPv4 source past the translator). Note: downstream
MASQUERADE rewrites that spoofed source to `100.64.0.254` before server4, so the arbitrary source
is observable on the translator's TUN (pre-NAT); on a real NAT64 without a downstream NAT44 it
would reach the server unmasked. tayga's *only* incidental guard is its RFC 6052
non-global check: a Pref64 source embedding a non-global IPv4 (e.g. `203.0.113.10`) **is** dropped,
with ICMPv6 *source failed ingress/egress policy* (code 5), shown as an info line, but that is
not a source-in-prefix filter.

**pref64-rogue (§3.5): on-wire assertion (no clat on a plain host).** The attacker multicasts a
rogue RA carrying the **RFC 8781 PREF64** option advertising its own NAT64 prefix. A plain Linux
host surfaces no *learned* NAT64 prefix anywhere (a clat daemon would consume it), so, exactly as
the task allows, the harness asserts the **honest** client-side signals: the PREF64 option is
captured at client6 and parsed with scapy (`prefix=2001:db8:66::`, `plc=0` ⇒ /96,
`scaledlifetime=225` ⇒ 1800 s), and client6's kernel **accepts** the RA (installs a default route
via the attacker). The capture uses `tcpdump -U` so each RA is flushed to the pcap before it is
parsed. We do **not** overclaim a prefix-synthesis effect that a bare host cannot show.

### NAT64 management plane: SNMP / NAT-MIB + NATV2-MIB (`impact_snmp.sh`)
An independent scripted SNMPv2c agent (`labs/nat64/snmp/nat64_snmp_agent.py`, does **not** import
`ptjanus6`) serves live `conntrack -L -f ipv4` + tayga pool state across legacy NAT-MIB
(`1.3.6.1.2.1.123.1.9.*`) and RFC 7659 **NATV2-MIB** (`1.3.6.1.2.1.234.1.*`), plus a writable
`ifAdminStatus.2` wired to the real `nat64` TUN device. Run: `cd labs/nat64 && sudo clab deploy
-t nat64.clab.yml && sudo bash impact_snmp.sh ; sudo clab destroy -t nat64.clab.yml --cleanup`.

| Module | Success signal asserted | Vantage | Result |
|---|---|---|---|
| `snmp-recon` | `public` and `private` both answer with sysDescr; bogus communities silent | attacker-observable | PASS |
| `snmp-transition-enum` | `--mib all` leaks live subscriber flow (`sport=47164`, MASQ `100.64.0.254`, dst `100.64.0.1`) in both NAT-MIB and NATV2-MIB | attacker-observable | PASS |
| `snmp-set-abuse` | `private` SET `ifAdminStatus.2=2` accepted (error-status 0) + follow-up GETBULK confirms `1→2`; `public` SET refused (`notWritable`) + unchanged | attacker-observable | PASS |
| `snmp-set-abuse` | `nat64` TUN admin-DOWN drops `client6 → server4` ping `2/2 → 0/2` *(also flushes TUN routes, restored by helper)* | **lab-instrumented** | PASS |

Latest run: **14 passed, 0 failed** (regression `impact.sh` **6/0**).

> **Note:** `server4` drops inbound TCP (`iptables -A INPUT -p tcp -j DROP`), leaving a persistent
> `SYN_SENT` conntrack binding for the `47164` flow so the walk always sees live state.

## Tunnels lab (tunnels/)
**Kernel-native IPv6-in-IPv4 (IP protocol 41) tunnels on plain Linux** (survey §7), no Jool,
no tayga, no kernel module beyond the stock `sit` driver (`modprobe sit`). The `endpoint` is a
6in4 + 6rd tunnel router built with iproute2 (`ip tunnel ... mode sit`, `ip tunnel 6rd`); the
`relay` is a second tunnel router used only for the (bounded, safe) RFC 6324 loop. The shared L2
**IPv4** segment is the usual self-contained `switch` node (no host bridge), exactly where an
attacker injects protocol 41 at an endpoint's IPv4. `victim6` is an IPv6-only host reachable
**only** via the endpoint's inner side.

```
  attacker (ptjanus6) ─┐
  relay (loop R2) ─────┼─ switch ── endpoint:eth1   endpoint:eth2 ── victim6 (2001:db8:7e::100)
  endpoint:eth1 ───────┘   (6in4 + 6rd tunnel router; also loop R1)

  shared L2 (IPv4)  198.51.100.0/24   endpoint=.1 (6in4) / .2 (6rd) / .3 (loop R1)  relay=.4  attacker=.66
  native IPv6 (eth1) 2001:db8:66::/64  endpoint=::1 (gw)  attacker=::66   (the control path the firewall drops)
  inner victim (eth2) 2001:db8:7e::/64  endpoint=::1  victim6=::100
  6in4 sit6in4  local .1 remote .66 (point-to-point to the attacker)
  6rd  sit6rd   local .2, 6rd-prefix 2001:6d::/32, relay_prefix 0.0.0.0/0 (full-32-bit embed)
  loop          endpoint .3 <-> relay .4 (sit), both route 2002::/16 at each other
```

```bash
docker build -t ptjanus6-lab:latest image   # (image already carries iproute2 + tcpdump + ip6tables)
sudo modprobe sit                            # host sit driver (impact.sh checks the tunnels exist)
cd tunnels
sudo clab deploy -t tunnels.clab.yml
sudo bash impact.sh          # baseline/path-live -> attack -> assert (~30-40 s)
sudo clab destroy -t tunnels.clab.yml --cleanup
```

`impact.sh` first proves each datapath is live (native IPv6 forwarding; a matching-source 6rd
packet), then fires each attack and asserts its effect on the live `sit` endpoint:

| Module | Success signal asserted | Result |
|---|---|---|
| `tunnels-proto41-inject` | with an **IPv4-only-inspection** firewall (ip6tables `FORWARD -i eth1 DROP`) the **native** IPv6 control path is blocked, but the **same** inner packet wrapped in **protocol 41** is decapsulated and **arrives at `victim6`**, the `eth1`-scoped DROP never fires (`0`), the decap reclassifies ingress to the tunnel device | PASS |
| `tunnels-6rd-spoof` | a **matching-source** 6rd packet (embed == outer) is decapsulated + forwarded to `victim6` (the 6rd path is live) | PASS |
| `tunnels-6rd-spoof` | an **embedded-source mismatch** (embed `198.51.100.7` ≠ outer `198.51.100.66`) is **DROPPED and counted** on the 6rd device (`sit6rd` `rx_errors` ++, `victim6` sees nothing), Linux **enforces RFC 5969 §9.2** | PASS |
| `tunnels-tunnel-loop` | one seed with `--hoplimit 4` **bounces** between R1↔R2, the inner Hop Limit decrementing `3→2→1` and then stopping | PASS *(demonstrates the RFC 6324 bounce **mechanism** + the hop-limit bound; the boundedness itself is guaranteed by IPv6 hop-limit semantics, so this is a mechanism demo, not an amplification-impact proof, auto-derivation is covered at Layer 1)* |

Latest run: **6 passed, 0 failed** (two path-live baselines + a blocked-control check + three
asserted attack signals). **No `tunnels` module bug found**. All three modules built exactly the
RFC-correct packets (verified at Layer 1: `tests/test_tunnels_plugins.py`, 38 passed) and behaved
as documented against the live `sit` endpoints. The attacker always passes `--dst-mac` (the
endpoint's eth1 MAC) so there is no ARP race, mirroring dslite's `--aftr-mac`.

**proto41-inject (§7.1, RFC 6169 §2.1 / RFC 7123): the headline.** The threat is a middlebox
doing *IPv4-only inspection*: it controls what it can see natively but treats IP protocol 41 as
opaque IPv4. We model that control as `ip6tables -A FORWARD -i eth1 -j DROP` on the endpoint, it
drops native IPv6 crossing the **inspected** (eth1) interface. The harness shows the contrast on
the **same** inner `ICMPv6 Echo Request → 2001:db8:7e::100`: (1) native, attacker→victim, the
DROP fires (counter `2`) and the victim sees nothing; (2) smuggled in protocol 41 to the endpoint's
IPv4, the `sit6in4` tunnel decapsulates it and it is forwarded to the victim (`IP6
2001:db8:dead::1 > 2001:db8:7e::100`), with the `eth1` DROP counter still **`0`**. The decapsulated
packet's kernel ingress is the **tunnel device**, not `eth1`, so the IPv4-scoped control is blind
to it, a clean, kernel-accurate demonstration of the RFC 7123 bypass. *What it proves:* a filter
expressed where only IPv4 is visible does not see the inner IPv6 the tunnel delivers. (A filter that
instead did a blanket `ip6tables FORWARD DROP` would also catch the decapsulated packet, the point
is precisely that an IPv4-only inspection device cannot express that.)

**6rd-spoof (§7.3, RFC 5969 §9.2): measured, not assumed.** The endpoint is a real 6rd BR
(`6rd-prefix 2001:6d::/32`, full-32-bit embed). The matching control (inner 6rd source embeds the
**outer** IPv4) is decapsulated and reaches the victim, proving the 6rd path works. The attack
sends the same shape but with the inner 6rd source embedding a **different** IPv4
(`198.51.100.7` ≠ outer `198.51.100.66`): the stock Linux `sit` 6rd receive path **drops it as
spoofed and increments `sit6rd` `rx_errors`**, and the victim sees nothing. So on this kernel the
§9.2 embedded-source check **is** enforced out of the box (the *ideal* outcome). The signal is the
`rx_errors` delta plus the victim-side absence, with the matching baseline ruling out a merely
broken tunnel. *Honest scope:* this validates one kernel's behaviour for a 6rd tunnel that has a
configured 6rd prefix; a point-to-point `sit` tunnel (`IFF_POINTOPOINT`) does **no** such check,
and a device without the embedded-source filter would forward the spoof.

**tunnel-loop (§7.2, RFC 6324): bounded bounce, NOT a live amplification loop (safety).** A
self-sustaining RFC 6324 loop is destructive, so it is **intentionally out of scope**. Instead the
harness injects **one** seed with a low inner Hop Limit (`--hoplimit 4`) and captures a **bounded**
bounce between two real `sit` routers (endpoint R1 ↔ relay R2): the proto-41 echo-request crosses
the link `.3→.4 (hlim 3)`, `.4→.3 (hlim 2)`, `.3→.4 (hlim 1)`, then **stops**, the inner Hop Limit
is the loop budget, and one seed with no multiplication is guaranteed to terminate in ≤ `hoplimit`
passes. **Fidelity caveat:** this is a *hand-built* mutual `2002::/16` routing loop between two
tunnel routers, which demonstrates the loop **mechanism and its Hop-Limit bound** safely; it does
**not** exercise the embedded-IPv4 **auto-derivation** by which an automatic tunnel router (ISATAP
↔ 6to4/6rd) selects the next tunnel hop, that construction is validated at **Layer 1**
(`tests/test_tunnels_plugins.py`: the 6to4 mirror-address math, Hop-Limit clamp, overrides).
A faithful live auto-derivation loop also cannot be staged with two stock `sit` 6to4 relays: the
module's own docstring notes 6to4↔6to4 is **not** vulnerable, and the kernel's 6to4/6rd
embedded-source checks (see 6rd-spoof above) reject the crafted cross-type seed, so the vulnerable
pairing needs careful ISATAP/6rd crafting that cannot be wired up safely. Lab hygiene: because the
loop forwards back out the **same** tunnel device, the kernel emits ICMPv6 Redirects (and a
Time-Exceeded at the floor) whose destination is itself in `2002::/16`; the harness drops those at
the source (`ip6tables OUTPUT`) so the capture shows only the seed, without that, a single seed
spawns a few hundred self-looping redirect frames (still Hop-Limit-bounded, but noise).

### 6rd provisioning-plane: DHCPv4 OPTION_6RD hijack (`impact_provision.sh`)
Two additional nodes (`provisioner` `198.51.100.53` and `ce6rd`) and two independent scapy
scripts (`legit_prov_6rd.py`, `ce6rd_provision.py`) model RFC 5969 DHCPv4 provisioning. Because
DHCPv4 has no Preference field (first-OFFER-wins per RFC 2131), the attack phase runs the legit
server with `--delay 0.5` to model a remote/relayed ISP server alongside the local rogue server.
`impact_provision.sh` also adds a specific `2001:6d::/32` return route on `victim6` (clab's
management default on `eth0` collides with `ip -6 route add default`). Run: `cd labs/tunnels &&
sudo clab deploy -t tunnels.clab.yml && sudo bash impact_provision.sh ; sudo clab destroy -t
tunnels.clab.yml --cleanup`.

| Module | Success signal asserted | Vantage | Result |
|---|---|---|---|
| *(baseline)* | `ce6rd` learns `OPTION_6RD` (BR `198.51.100.2`), sets `sitce0` default route via `::198.51.100.2`, pings `victim6` `2/2` | **lab-instrumented** | PASS |
| `tunnels-6rd-provision-spoof` | forged opt 212 wins; `ce6rd` re-homes `sitce0` default gateway to `198.51.100.66` (attacker) | **lab-instrumented** | PASS |
| `tunnels-6rd-provision-spoof` | **2 encapsulated protocol-41 packets** (`198.51.100.50 → 198.51.100.66`) captured **at the attacker** | attacker-observable | PASS |

Latest run: **4 passed, 0 failed** (regression `impact.sh` **6/0**).

## 464XLAT lab (xlat464/)
**A live 464XLAT chain from two userspace `tayga` instances** (survey §4), no Jool, no `clatd`,
no kernel module. A `clat` node runs tayga in **stateless SIIT** mode (the customer CLAT); a `plat`
node runs tayga **NAT64 + iptables MASQUERADE** (the provider PLAT, a clone of the nat64 lab). An
IPv4-only `host4` behind the CLAT reaches an IPv4 `server4` behind the PLAT, proving the end-to-end
IPv4aaS path. The `attacker` sits on the IPv6 access segment between CLAT and PLAT.

```
  host4 (IPv4-only) ──(192.0.0.0/29)── clat ─┐
  attacker (ptjanus6) ───────────────────────┼─ switch ── plat:eth1   plat:eth2 ──(100.64.0.0/24)── server4
  plat:eth1 ──────────────────────────────────┘   access 2001:db8:64::/64

  access (IPv6)      2001:db8:64::/64    plat=::1  clat=::c1  attacker=::666
  NAT64 Pref64       64:ff9b::/96        server4 -> 64:ff9b::6440:1
  delegated / CLAT   2001:db8:c1a7::/64  CLAT translation source = 2001:db8:c1a7::1
  customer IPv4 link 192.0.0.0/29 (RFC 7335)  host4=.1  clat-gw=.2  CLAT-TUN=.3
  PLAT v4 uplink     100.64.0.0/24 (CGN) plat=.254 (MASQUERADE)  server4=.1
  PLAT tayga TUN     ipv4 192.168.255.1  dynamic-pool 192.168.0.0/16  prefix 64:ff9b::/96
  CLAT tayga TUN     SIIT: map 192.0.0.1 2001:db8:c1a7::1  +  prefix 64:ff9b::/96
```

```bash
docker build -t ptjanus6-lab:latest image   # (image already carries tayga + iptables + conntrack)
cd xlat464
sudo clab deploy -t xlat464.clab.yml
sudo bash impact.sh          # start both tayga daemons -> baseline -> attack -> assert
sudo clab destroy -t xlat464.clab.yml --cleanup
```

`impact.sh` first proves the doubly-translated path is live (`host4` → `server4`, **3/3** echoes,
`server4` sees them from `100.64.0.254`), then fires each attack:

| Module | Success signal asserted | Result |
|---|---|---|
| `xlat464-plat-exhaust` | 1000 translated flows **sourced in the delegated prefix** `2001:db8:c1a7::/64` drive PLAT NAT44 `conntrack` **0 → 1000** half-open bindings (one shared-public port each) | PASS |
| `xlat464-plat-exhaust` | under a labelled `connlimit` cap (=50) stand-in for the RFC 6888 budget, a **fresh legit `host4` flow is REFUSED** (0/2; `server4` sees 0), provider-wide IPv4aaS DoS via one subscriber's CLAT path | PASS |
| `xlat464-clat-source-outside` | a source **outside** the delegated prefix (`2001:db8:bad::1`) is **ACCEPTED + SIIT-translated** and reaches `server4` | PASS *(default-permit: the lab installs no SAVI/BCP 38, so this confirms the absence of a filter that was never configured, not a bypass of a real one)* |
| `xlat464-clat-dad-dos` | the CLAT translation address `2001:db8:c1a7::1`, **manually placed on the DAD-doing access link** for this test, goes **`dadfailed`** when the reactive spoofed override NA wins DAD | PASS *(the DAD mechanism is real and attack-caused; but tayga's real CLAT uses a no-DAD p2p TUN, so this shows the generic DAD-denial **would** deny a hypothetical on-link CLAT address, "IPv4aaS lost" is inferred, not measured end-to-end)* |

Latest run: **5 passed, 0 failed**. **No `xlat464` module bug found** (Layer 1:
`tests/test_xlat464_plugins.py`, 21 passed). Honest scope: **plat-exhaust is mechanically the same
tayga-pool→MASQUERADE/conntrack vector as `nat64-pool-exhaust`**, but with the source churn confined
to the **delegated prefix**, it models a malicious or compromised *subscriber* draining the shared
provider PLAT through the customer (CLAT) path, which is the 464XLAT-specific framing. The
`connlimit` cap is an artificial stand-in (`nf_conntrack_max` is read-only in the clab netns, as in
the nat64/dslite labs). **DAD/TUN caveat:** tayga assigns the CLAT translation address on a
point-to-point TUN (no DAD there), so the lab proves the **generic reactive DAD-denial mechanism
against that same CLAT address on the multi-access link**, exactly the RFC 6877 §6.3 case where a
CLAT with no dedicated /64 claims its single address on-link via ND. The PLAT uplink is CGN space
`100.64.0.0/24` (not TEST-NET) because tayga enforces RFC 6052 §3.1, the Well-Known Prefix
`64:ff9b::/96` must not translate a non-global IPv4, and CGN space is non-globally-routable (the lab
stays isolated) yet is the real provider-side range.

## MAP-E lab (mape/)
**A MAP-E/MAP-T softwire datapath assembled from stock Linux primitives** (survey §6), no vendor or
kernel MAP code. The `br` node stands in for the Border Relay (IPv6 reassembly + an `ip6tnl` decap +
a **real source↔PSID binding validator**, `br_binding_check.py`, that reads the EA-encoded IPv6
source *and* the inner port and enforces RFC 7597 §8.1, not a constant port ACL); the `ce` node is
a MAP customer edge doing NAPT44 on a **restricted contiguous port range** that emulates the PSID
port set; the `attacker` forges a CE source and injects. Everything is on the self-contained
`switch`.

```
  br (BR: reassembly + binding check) ─┐          ┌─ br:eth2 ── internet:eth1 (203.0.113.1)
  ce (CE: restricted-range NAPT44) ────┼─ switch ─┤
  attacker (ptjanus6) ─────────────────┘          └─ ce:eth2 ── internet:eth2 (198.18.0.1)

  access (IPv6)   2001:db8:a::/64   br=::1  ce=::2  attacker=::666
  forged CE MAP source (outer src)  2001:db8:ce00::c633:6405:5  (EA-encodes IPv4 198.51.100.5 + PSID 5, RFC 7597 Sec 5.2)
  CE shared public IPv4 (inner src) 198.51.100.5
  BR v4 uplink / server  203.0.113.0/24  br=.254  internet=.1   (port-inject emergence point)
  CE v4 uplink / resolver 198.18.0.0/24  ce-public=.254  resolver=.1  (ce-exhaust emergence point)

  Emulated BMR (RFC 7597 App. B): rule-IPv6 2001:db8:ce00::/40, rule-IPv4 198.51.100.0/24,
  PSID offset a=6, PSID len k=8 => M=2 (4 ports/range), sharing ratio 256, 252 usable ports/CE,
  demo PSID=5  =>  in-rule sport 1044, out-of-rule sport 1048 (PSID 6).
```

```bash
docker build -t ptjanus6-lab:latest image   # (image already carries ip6tnl, iptables u32, conntrack, tcpdump)
cd mape
sudo clab deploy -t mape.clab.yml
sudo bash impact.sh          # baseline -> attack -> assert
sudo clab destroy -t mape.clab.yml --cleanup
```

| Module | Success signal asserted | Result |
|---|---|---|
| `mape-br-frag` | 600 incomplete first fragments (offset 0, M=1, nh=4) drive the BR's `/proc/net/snmp6` `Ip6ReasmReqds` **+600**, then **`Ip6ReasmTimeout` +600 / `Ip6ReasmFails` +600** as the half-open datagrams age out, the reassembly-buffer DoS the BR suffers before it can read the port that selects a CE | PASS |
| `mape-br-frag` | `--collide` (one reused ID, 100 frames) → `Ip6ReasmReqds` +100, `Ip6ReasmFails` +1 (on an overlap-strict RFC 8200 kernel each reused first fragment overlaps the queued one → per-packet teardown/rebuild: the cross-CE mis-association vector, not single-sender occupancy) | PASS |
| `mape-ce-exhaust` | `--num 2048` capped to the 252-port set → CE NAPT `conntrack` **0 → ~250** (the `30000–30251` MASQUERADE range saturated); an already-bound in-rule flow still emerges | PASS |
| `mape-ce-exhaust` | a burst of 20 fresh customer flows → **0 get a binding, 20/20 REFUSED** (state pinned at 252 = range full), the customer can open no new connections | PASS |
| `mape-port-inject` | the BR **source↔PSID binding validator** (`br_binding_check.py`, RFC 7597 §8.1) decodes PSID 5 from the EA-encoded source *and* PSID 5 from the inner port (sport 1044): **in-rule → ACCEPT 10/10** | PASS |
| `mape-port-inject` | **`--out-of-rule`** keeps the same EA source (PSID 5) but a port in PSID 6 (sport 1048) → source-PSID ≠ port-PSID → **DROP 10/10** (drop count == packets sent, asserted directly, not "by absence") | PASS |

Latest run: **8 passed, 0 failed**. **No `mape` module bug found** (Layer 1:
`tests/test_mape_plugins.py`, 56 passed). Honest scope: there is **no real MAP BR/CE**. Each
softwire datapath is stock Linux (`ip6tnl mode ipip6` decap, the IPv6 reassembly engine,
`iptables MASQUERADE`) plus a small **Python BR binding validator**. **br-frag is mechanically the
same IPv6 reassembly-buffer DoS as dslite's softwire-frag, but at the BR** (fragments to the BR's own
address enter its reassembly path; RFC 7597 §8.3.2: the BR must reassemble before it can read the
selecting port). `ip6frag_time` is set to 4 s before the flood, so *peak simultaneous* occupancy is
bounded by send-rate × timeout; the rigorous **cumulative** signals (Reqds/Timeout/Fails ≈ `num`)
are what is asserted, a real BR's default 60 s window holds far more at once. **ce-exhaust** emulates
the CE's bounded PSID port set with a 252-port contiguous `MASQUERADE --to-ports` range. *Honest
caveat:* the cap is the range **width** (252 = the PSID set size), not PSID **membership**, the
same count of out-of-set ports would fill it too; the exhaustion *mechanism* and the kernel state are
real, but the lab bounds the set size rather than enforcing which ports belong to the set.
**port-inject** now runs a **real** BR source↔PSID binding check: the forged source is EA-encoded
(RFC 7597 §5.2) so it actually carries PSID 5, and the validator, computing both PSIDs from first
principles, independent of the attack code, accepts the in-rule forgery and drops the out-of-rule
one *because the source and port PSIDs agree or disagree*, not because of a port the lab pre-matched.

### MAP-E provisioning-plane: S46 Border-Relay hijack (`impact_provision.sh`)
A `provisioner` node (`2001:db8:a::53`) and two independent lab scripts (`legit_prov.py`,
`ce_provision.py`) add the MAP provisioning plane: the CE learns its whole mapping by
**DHCPv6 S46 options** (RFC 7598). The legit server (scripted scapy, Preference 100) serves an
`OPTION_S46_CONT_MAPE` = rule `2001:db8:ce00::/40` + portparams + `OPTION_S46_BR` (real BR
`2001:db8:a::1`). The CE script **reimplements** the RFC 7597 §5.2 CE-address derivation (it
does *not* import `wire.py`), and independently derives `2001:db8:ce00::c633:6405:5`, the
same address the attack helper produces (a cross-check of both implementations). Run:
`cd labs/mape && sudo clab deploy -t mape.clab.yml && sudo bash impact_provision.sh ;
sudo clab destroy -t mape.clab.yml --cleanup`.

| Module | Success signal asserted | Result |
|---|---|---|
| *(baseline)* | CE parses the S46 container, derives MAP addr `2001:db8:ce00::c633:6405:5` (v4 198.51.100.5, PSID 5), builds `mapce0` **remote = real BR**; CE→internet **2/2** decap+NAT44 round-trips | PASS |
| `mape-s46-spoof` | the Pref-255 rogue S46 container (forged `OPTION_S46_BR`) **wins selection**; the CE rebuilds `mapce0` with **remote = 2001:db8:a::666 (attacker)** | PASS |
| `mape-s46-spoof` | **2 encapsulated packets** (`2001:db8:ce00::c633:6405:5 → 2001:db8:a::666`, inner `198.51.100.5→203.0.113.1`) captured **at the attacker**, the CE's IPv4 now egresses to the attacker BR (MAP-E MITM) | PASS |

Latest run: **4 passed, 0 failed.** Fidelity note (in-header, consistent with the lab's existing
model): the softwire itself is kernel `ip6tnl`, but the S46-spoof *prize*, the BR the CE adopts, is modelled and measured end to end. **Attacker vantage (honest):** the *field-observable* proof is
the CE's encapsulated IPv4 **arriving at the attacker BR** (captured here); the CE's tunnel-config
change is read from the lab's instrumentation (both sides visible), which a field attacker would
instead infer from the redirected traffic they receive.

**Both provisioning attacks are novel**, no public IPv6 tool (THC-IPv6, Chiron, SI6) forges
the DS-Lite AFTR-Name or the MAP-E S46 container. They, and the regression suites
(`impact.sh` dslite 7/7, mape 8/8), run on the same amended topologies with no interference.

### MAP-E Border Relay management plane: SNMP / NAT-MIB + NATV2-MIB (`impact_snmp.sh`)
An independent scripted SNMPv2c agent (`labs/mape/snmp/br_snmp_agent.py`, does **not** import
`ptjanus6`) serves live `ip -6 tunnel show` + `conntrack -L -f ipv4` state across NAT-MIB
(`1.3.6.1.2.1.123.1.9.*`) and RFC 7659 **NATV2-MIB** (`1.3.6.1.2.1.234.1.*`, including the CE's
outer IPv6 softwire endpoint), plus a writable `ifAdminStatus.2` wired to `br0`. Run: `cd labs/mape
&& sudo clab deploy -t mape.clab.yml && sudo bash impact_snmp.sh ; sudo clab destroy -t
mape.clab.yml --cleanup`.

| Module | Success signal asserted | Vantage | Result |
|---|---|---|---|
| `snmp-recon` | `public` and `private` both answer with sysDescr; bogus communities silent | attacker-observable | PASS |
| `snmp-transition-enum` | `--mib all` leaks live CE flow (`198.51.100.5:47197`, CGN `203.0.113.254`, dst `203.0.113.1`, CE IPv6 `2001:db8:ce00::1`) in NAT-MIB + NATV2-MIB | attacker-observable | PASS |
| `snmp-set-abuse` | `private` SET `ifAdminStatus.2=2` accepted (error-status 0) + follow-up GETBULK confirms `1→2`; `public` SET refused (`notWritable`) + unchanged | attacker-observable | PASS |
| `snmp-set-abuse` | `br0` admin-DOWN drops `ce → internet` ping `2/2 → 0/2` *(also flushes `198.51.100.0/24 dev br0`, restored by script)* | **lab-instrumented** | PASS |

Latest run: **16 passed, 0 failed** (regressions: `impact.sh` **8/0**, `impact_provision.sh` **4/0**).
