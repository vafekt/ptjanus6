# Changelog

All notable changes to ptjanus6 are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- Core engine: the `AttackPlugin` contract (`build()` + optional options/undo/
  remediation), run context, registry with auto-discovery and coverage matrix.
- Safety model: sending is the default; `-dry-run` previews (builds packets and writes a
  pcap, no packets on the wire), `-target` records the engagement scope (not enforced), a
  loud lab banner precedes a sending run, and an auto-revert kill-switch undoes injected
  state on exit (and per run in the campaign engine / MCP service) unless `-no-undo` is set.
- Output: pcap writer (inspect packets before/while firing), Penterep `PtJsonLib`
  JSON, terminal reports.
- Reactive plugin shape (sniff-and-respond) with dry-run preview via a synthetic
  trigger; rate-limited / continuous / cleanly-interruptible proactive send loop.
- **Neighbor Discovery (`nd`) category, full depth** (survey 2.2):
  - `nd-ra-rogue` - rogue Router Advertisement (prefix / RDNSS / preference; undo
    withdraws with lifetime 0).
  - `nd-ra-flood` - RA flood with random prefixes and randomized sources.
  - `nd-na-spoof` - neighbor cache poisoning via spoofed Neighbor Advertisements.
  - `nd-dad-dos` - Duplicate Address Detection denial (reactive).
  - `nd-redirect` - spoofed ICMPv6 Redirect.
  - `nd-cache-exhaust` - router neighbor-cache exhaustion (RFC 6583).
- **DHCPv6 (`dhcpv6`) category** (survey 2.4):
  - `dhcpv6-rogue-server` - reactive rogue server; Preference-255 Advertise + Reply
    handing out a rogue DNS (MITM).
  - `dhcpv6-starvation` - Solicit flood with random DUIDs/IAIDs; includes Rapid Commit
    (RFC 8415 Sec 18.3.1) by default so each forged identity commits a lease and the pool
    actually drains (verified live). `--no-rapid-commit` for a plain Advertise flood.
- **NAT64 / DNS64 (`nat64`) category** (survey 3):
  - `nat64-pref64-rogue` - rogue NAT64 prefix via the RA PREF64 option (RFC 8781 MITM).
  - `nat64-pool-exhaust` - many IPv6 source/port flows to drain the translator pool.
  - `nat64-hairpin` - source-in-Pref64 packet to test the RFC 6146 Sec 5.4 drop rule.
- **DS-Lite (`dslite`) category** (survey 5):
  - `dslite-b4-spoof` - IPv4-in-IPv6 with a spoofed B4 outer source (RFC 6333 Sec 6.6).
  - `dslite-aftr-exhaust` - many softwire flows (+ B4 churn) to drain the AFTR pool.
  - `dslite-softwire-frag-dos` - incomplete outer-IPv6 fragments (NH 4) at the AFTR.
- **MAP-E/MAP-T/lw4o6 (`mape`) category** (survey 6):
  - `mape-port-inject` - forge a CE source with an in-rule PSID port to pass the BR
    (`--out-of-rule` tests enforcement); RFC 7597 App. B port-set math in `wire`.
  - `mape-ce-exhaust` - fill a CE's restricted PSID port set.
  - `mape-br-frag` - incomplete fragments (+ ID-collision mode) at the BR.
- **464XLAT (`xlat464`) category** (survey 4):
  - `xlat464-clat-dad-dos` - reactive DAD denial on the CLAT translation address.
  - `xlat464-plat-exhaust` - PLAT (NAT64) state exhaustion via the CLAT path.
  - `xlat464-clat-source-outside` - source-outside-delegated-prefix filter test.
- **IPv6-in-IPv4 tunnels (`tunnels`) category** (survey 7):
  - `tunnels-proto41-inject` - protocol-41 IPv6-in-IPv4 injection (IPv4-control bypass).
  - `tunnels-6rd-spoof` - 6rd embedded-vs-outer IPv4 mismatch (RFC 5969 Sec 9.2).
  - `tunnels-loop` - RFC 6324 automatic-tunnel routing-loop amplification seed.
- **Extension headers (`exthdr`) category** (survey 2.3, 2.6):
  - `exthdr-raguard-evasion` - smuggle a rogue RA past stateless RA-Guard behind a
    Destination Options header or across fragments (RFC 7113).
  - `exthdr-rh0` - deprecated Type 0 Routing Header with Segments Left > 0 (RFC 5095).
  - `exthdr-hbh-abuse` - Hop-by-Hop + Router Alert flood to force router slow-path.
  - `exthdr-padn-covert` - covert channel inside a PadN option.
  - `exthdr-unknown-option` - unknown '10' option to a multicast group for Parameter
    Problem reflection/amplification.
- **Fragmentation (`frag`) category** (survey 2.6):
  - `frag-overlap` - overlapping fragments with conflicting data (RFC 5722).
  - `frag-tiny` - tiny first fragment that hides the upper-layer header (RFC 7112).
  - `frag-atomic` - atomic fragment abuse (RFC 6946 / RFC 8021).
  - `frag-flood` - reassembly-buffer exhaustion via incomplete first fragments.
- **Native ICMPv6 (`icmpv6`) category** (survey 2.5):
  - `icmpv6-ptb-blackhole` - forged Packet Too Big for PMTU blackhole / atomic frags.
  - `icmpv6-echo-flood` - echo flood and multicast smurf reflection.
  - `icmpv6-node-info` - Node Information Query recon (RFC 4620).
- **MLD (`mld`) category** (survey 2.5):
  - `mld-query-rogue` - rogue querier / query flood (report storm, querier takeover).
  - `mld-done-leave` - forged MLD Done for multicast listener DoS.
  - `mld-report-inject` - forged MLD Report for snooping-table injection / eavesdrop.
- Dynamic CLI built from the registry; `ptjanus6 list` / `list -j` coverage matrix.
- Contract guards: `validate()` rejects malformed plugins and option names that
  collide with the common CLI flags, at discovery time (never crashes the CLI).
- Test suite: 394 tests across core, safety, registry resilience, wire, CLI, output,
  and per-category plugin tests (every category). 38 attack modules in 11 categories,
  all correctness-reviewed.
- `README.md` - pain-first overview, the transition-layer coverage gap vs THC-IPv6 /
  SI6 Toolkit / Chiron, quickstart, safety model, and the two-layer verification story.
- `Makefile` - one-command runners: `make test` (Layer 1), `make labs` (Layer 2),
  plus `lint`, `typecheck`, `check`, `lab-image`, `list`, `clean`.
- **Impact testbed (`labs/`)**: reproducible containerlab topologies + one Docker image
  for all roles. Each snapshots live state, fires the attack, and asserts the real effect:
  - `labs/nd/` - radvd router / SLAAC victim / attacker; **5/5** nd impact checks pass.
  - `labs/dhcpv6/` - live kea-dhcp6 server / ISC `dhclient -6` victim / attacker; **4/4**
    pass (rogue-server DNS MITM; starvation drains a 32-address pool and denies a fresh
    client). The starvation impact test is what caught the missing Rapid Commit.
  - `labs/dslite/` - live RFC 6333 softwire (kernel `ipip6` + CGN NAT44 AFTR / B4 /
    attacker); **7/7** pass (b4-spoof: forged inner SYN emerges from the CGN and the reply
    is delivered to the real victim B4; aftr-exhaust drives shared CGN state 0->831;
    softwire-frag drives `Ip6ReasmReqds` +num and the datagrams age out as ReasmFails).
  - `labs/nat64/` - live NAT64 (userspace `tayga` SIIT + iptables MASQUERADE, no kernel
    module) / IPv6-only client / IPv4 server / attacker; **6/6** pass (pool-exhaust drives
    shared NAT44 state 0->1000 and starves a fresh client; pref64-rogue's RFC 8781 PREF64
    is captured on-wire and the victim installs the rogue default route). Notable finding:
    tayga does **not** drop a source-in-Pref64 packet (RFC 6146 Sec 5.4) - it forwards it,
    which is exactly the weakness `nat64-hairpin` probes for.
  - `labs/tunnels/` - live kernel `sit` endpoints / 6rd BR / IPv6 victim / attacker;
    **6/6** pass (proto41-inject: the inner IPv6 is decapsulated and reaches the victim
    while native IPv6 is blocked - an RFC 7123 bypass; 6rd-spoof: Linux enforces RFC 5969
    Sec 9.2 and drops+counts the source mismatch; loop: a bounded `--hoplimit 4` seed
    bounces 3->2->1->stop, the mechanism without a live amplification DoS).
  - `labs/xlat464/` - live two-tayga 464XLAT chain (CLAT stateless SIIT + PLAT NAT64) /
    IPv4-only host / IPv4 server / attacker; **5/5** pass (plat-exhaust via the customer
    CLAT path drives PLAT NAT44 state 0->1000 and refuses a fresh subscriber flow;
    source-outside-delegated-prefix is accepted and translated - a no-SAVI finding;
    clat-dad-dos drives the CLAT translation address to `dadfailed`, losing IPv4aaS).
  - `labs/mape/` - MAP-E/MAP-T softwire from stock Linux (`ip6tnl` decap + IPv6 reassembly
    BR / restricted-range NAPT44 CE / attacker); **7/7** pass (br-frag drives the BR's
    `Ip6ReasmReqds`/`Timeout`/`Fails` +600; ce-exhaust saturates the 252-port PSID set and
    refuses 17-18 of 20 fresh flows; port-inject's in-rule PSID-5 port is accepted 3/3
    while the `--out-of-rule` port is dropped 3/3 by a faithful BR source<->PSID check).

### Fixed / hardened (pre-release QA campaign)
Four senior reviewers plus an independent end-to-end re-run of all seven impact labs
(**40/40** live-impact assertions still passing) found no wire-construction or
safety-invariant bugs. The findings were robustness, metadata and documentation issues,
all now fixed. *(The **40/40** headline here was later found overstated - it counted
baseline/construction checks as impact and carried stale counts; see the second-pass
fidelity audit below for the corrections.)*
- **`wire.ether_for` fails closed.** An unresolved *unicast* destination now raises
  `ValueError` instead of being handed back with no MAC - which scapy would serialize
  (to pcap) and send as broadcast `ff:ff:ff:ff:ff:ff`, silently turning a targeted
  unicast attack into a segment-wide broadcast on replay. Multicast is unaffected.
- **`wire.embed_ipv4` rejects non-`/96` prefixes** (RFC 6052) instead of silently
  producing a wrong IPv4-embedded address.
- **`wire.map_psid_port` has one 16-bit guard** on every path and no longer emits
  out-of-range "ports" (>65535) for a too-large port index or a degenerate offset.
- **MAP-E `ce-exhaust` port-set overflow fixed:** `--num` is clamped to the CE's
  actual PSID port-set size `(2^a-1)*2^M`, so every forged flow stays in-rule and
  serializable (at defaults this is 252 flows, not 2048 with 1796 overflowing).
- **CLI robustness:** plugin discovery survives a plugin whose `options()`/`__init__`
  raises (recorded, not fatal to the whole CLI); `-j` error paths emit a single valid
  JSON document (no stray human `[ERROR]` line); negative `--count/--rate/--timeout`
  are rejected (exit 2); a failed pcap write warns instead of crashing; `KillSwitch`
  restores prior signal handlers and offers `disarm()` for library/batch callers.
- **`nat64 pref64-rogue`** clamps the RA Router Lifetime to its 16-bit field.
- **`nd ra-rogue` undo** now also deprecates the injected prefix (preferred/valid
  lifetime 0) and withdraws RDNSS, not just the router (honest about the RFC 4862
  limit that a remote attacker cannot force an already-formed SLAAC address down).
- **`tunnels loop`** default seed is now a vulnerable cross-type ISATAP<->6to4 pair
  (RFC 6324 Sec 3.2) rather than the one 6to4<->6to4 pairing the RFC says does *not*
  loop; both inner addresses remain operator-overridable, and the help/docstring say
  the defaults are illustrative.
- **Metadata/docs:** survey cross-references corrected (`frag` -> Sec 2.7; ICMPv6
  PMTU/echo -> Sec 2.8, node-info recon -> Sec 2.1); the `echo-flood` docstring's
  inverted RFC 4443 Sec 4.2 claim fixed (a node SHOULD answer a multicast echo, which
  is *why* smurf works); `--target` help now states it is a consent/scope assertion
  recorded with the run, not a packet filter; MAP-E `--psid`/`--ce` and `--num` help
  clarified; seven plugin alias self-collisions removed (`ptjanus6 list` is clean).

### Fixed - second-pass fidelity audit (impact-lab integrity)
A deeper four-expert fidelity audit of the impact labs - re-running each live rather than
trusting the recorded tallies - found the earlier "40/40 assertions passing" headline was
**overstated**: it counted baseline/construction/defense checks as impact signals, carried
several **stale or wrong** pass counts, and masked two assertions that did not hold up. These
are now fixed (offensive-code fixes and lab/doc fixes, each
affected lab re-run live to confirm):

- **Offensive - MAP-E CE-address binding (RFC 7597 Sec 5.2).** Added `wire.map_ce_address()` /
  `wire.map_decode_ce()`, the EA-bit CE-address codec (interface id
  `| 0 (16) | IPv4 (32) | PSID (16) |`). `mape-port-inject`, `mape-ce-exhaust` and
  `mape-br-frag` now forge a CE **source that actually encodes the victim's IPv4 + PSID** (new
  `--ce-prefix` / `--psid`; explicit `--ce` still overrides). Previously the forged source was a
  constant (PSID 0), so the "source<->PSID binding" story had nothing real to test and
  `--out-of-rule` differed only in a port the lab itself chose; it is now a genuine
  source-PSID vs inner-port-PSID mismatch. +4 Layer-1 tests (`test_mape_plugins.py` 52 -> 56;
  full suite 573 -> 577 passing).
- **Lab (mape) - real BR binding check.** The BR "binding check" was an `iptables u32` match on
  the *decapsulated inner port only* and never inspected the IPv6 source - not a source<->PSID
  check at all. Replaced with a standalone validator (`labs/mape/br_binding_check.py`) that
  reads the BR's pre-decap ingress, computes `src_psid = low16(IPv6 src)` and the inner port's
  PSID from first principles (independent of the plugin), and accepts iff they agree. Live:
  in-rule ACCEPT 10/10, out-of-rule DROP 10/10. Lab **8/0**.
- **Lab (dslite) - deterministic cap-denial.** `aftr-exhaust`'s cap-denial reported PASS while
  the cap never fired: the flooded UDP/53 drew ICMP port-unreachables that tore bindings down,
  so committed state pinned *below* the cap (43-46 < 50). Fixed: silent-drop the flooded UDP at
  the server so bindings persist, **gate the conclusion on `CAPPED >= CAP`**, and probe the
  fresh flow with the same protocol. Deterministic: CAPPED=50, fresh UDP/53 refused. Lab **7/0**.
- **Docs (`labs/README.md`) - honesty pass.** Corrected stale/wrong metrics (nat64 pool-exhaust
  "0->1000 clean" -> measured **0->~791**; dhcpv6 "3/1, starvation fails" -> **4/0** with the
  starvation PASS disclosed as conditional on a Rapid-Commit-honouring server - this lab's kea
  runs the non-default `rapid-commit: true`). Relabelled overstated claims: nat64 `hairpin` is
  **source-in-Pref64 ingress** (RFC 6052 Sec 5), not an RFC 6146 Sec 5.4 hairpin MUST; nat64
  pref64 "delivered on-wire" is a construction check (RA-acceptance is the device impact); tayga
  is an **SIIT+NAT44 composite**, not an RFC 6146 stateful NAT64; tunnels-loop is a
  mechanism/hop-limit-bound demo, not an amplification proof; xlat464 source-outside is
  default-permit and dad-dos a manually-staged scenario; mape ce-exhaust cap is range-width (set
  size), not PSID membership.

### Added - full-stack extension: provisioning plane + reconnaissance
The toolkit now reaches the **provisioning/management plane** of the transition architectures
and gains the **recon** a pentester runs first on a real network - closing the gap to
THC-IPv6 / SI6 (point it at a live interface, discover the segment, attack with what you found).

- **New `recon` category - `recon-discover`** (aliases `discover`/`alive`/`scan`). A third plugin
  shape, `active` (send probes + sniff replies + report findings), joins proactive and reactive.
  Active mode sends ICMPv6 Echo->ff02::1 and a Router Solicitation->ff02::2 and reports the live
  **routers** (address, MAC, on-link prefixes, RDNSS, lifetime) and **hosts** (echo-reply/NA);
  `--mode passive` only listens. Findings render as a table and in `-j` JSON, ready to paste into
  an attack's `--prefix`/`--dns`/address options. THC `alive6`/`dump_router6` + SI6 `scan6` role.
  **Verified on a real kernel interface** (a veth with a live neighbour, not containerlab):
  discovered the peer's advertised prefix + RDNSS + the echo-replying host with its MAC.
- **New provisioning-spoof attacks** (both reactive rogue-DHCPv6, Preference 255):
  - **`dslite-aftr-name-spoof`** - forges RFC 6334 OPTION_AFTR_NAME (opt 64) so a DS-Lite B4
    builds its softwire to the attacker's AFTR (full IPv4-service MITM).
  - **`mape-s46-spoof`** - forges an RFC 7598 S46 container (rogue Border Relay + mapping
    rule/PSID; MAP-E and MAP-T) so a MAP CE tunnels to the attacker or derives an unusable
    port set. No public IPv6 tool does either - the transition-layer gap ptjanus6 targets.
- **New `wire.py` encoders** for the above: `aftr_name_option` (RFC 6334), `dhcp6_fqdn`
  (RFC 1035 labels, passing arbitrary attacker octets incl. `_`), and the RFC 7598 S46 set
  (`s46_rule`, `s46_br`, `s46_dmr`, `s46_portparams` with left-justified PSID, `s46_cont_mape`,
  `s46_cont_mapt`) - built from raw TLVs so an attacker can emit values no conformant DHCPv6
  library would. Byte-layouts reviewed against the RFCs and round-trip-verified.
- **New impact labs** (`labs/{dslite,mape}/impact_provision.sh` + a
  `provisioner` node, legit scapy DHCPv6 server, and an independent B4/CE client). Both prove
  **real device impact, measured end to end**: the B4's / CE's kernel softwire endpoint actually
  moves to the attacker and its IPv4 follows. DS-Lite provisioning **4/0**, MAP-E provisioning
  **4/0**; existing `impact.sh` suites unaffected (dslite 7/0, mape 8/0). Cross-check: the lab's
  independent CE derived the same `2001:db8:ce00::c633:6405:5` the attack helper does.
- Layer-1 tests: +27 for the provisioning encoders/plugins, +9 for recon/active. Suite **625**.
- **New `snmp` category - management-plane / transition-MIB attacks** (all `active`, SNMPv2c
  over IPv6/UDP 161 via scapy's SNMP layer):
  - `snmp-recon` - probe an agent with a community list, report which answer + sysDescr.
  - `snmp-transition-enum` - GETBULK the DS-Lite MIB (RFC 7870, dsliteMIBObjects
    1.3.6.1.2.1.240.1) and the NAT session table (1.3.6.1.2.1.123.1.9) so one read community
    dumps every subscriber softwire + NAT binding; OID subtree matching is arc-boundary-aware
    (X.660 / RFC 2578), not raw string prefix.
  - `snmp-set-abuse` - SET a writable object (default IF-MIB ifAdminStatus) and report whether
    the agent ACCEPTED it (error-status noError); wording is calibrated to the attacker's
    vantage (acceptance is observable; the operational effect needs a follow-up read).
- **Attacker-vantage honesty pass.** Results are now reported only at the confidence the
  attacker's own side supports: the toolkit states what it SENT and what it OBSERVED back,
  never victim-internal state it cannot see. `labs/README.md` gained a top-level "Attacker
  vantage" note and every provisioning/SNMP result is tagged **attacker-observable** vs
  **lab-instrumented** (the containerlab sees both sides and verifies more than a field attacker
  could). No "100%"/"device impacted" claims where the vantage does not support them.
- **New SNMP impact lab** (`labs/dslite/impact_snmp.sh` + `snmp/aftr_snmp_agent.py`):
  a scripted AFTR SNMP agent serving the DS-Lite / NAT MIB tables **from live conntrack+tunnel
  state** and a writable ifAdminStatus. Proven **17/0**: recon finds both communities; enum
  (read community) leaks the real subscriber flow (inner 192.168.1.100:47123, CGN 203.0.113.254,
  B4 2001:db8:a::2); SET-abuse accepted on `private` (attacker's follow-up GET confirms 1->2),
  refused notWritable on `public`; lab-instrumented: the SET drove aftr0 down, ping 2/2->0/2
  (honest: it also flushed the subscriber route, so link-up alone doesn't heal). Regressions
  intact (impact.sh 7/0, provisioning 4/0).
- Layer-1 tests: +20 for the snmp modules. Suite **657**. Totals: **45 attack modules + 1 recon
  module across 13 categories.**

### Added / hardened - 6rd provisioning, active/passive recon, NATV2-MIB & CI
- **New `tunnels-6rd-provision-spoof`** (reactive rogue DHCPv4 server forging RFC 5969
  `OPTION_6RD` opt 212) + `wire.sixrd_option()` encoder with RFC 5969 Sec 7.1.1 bounds
  validation (`ipv4_masklen` 0..32, `sixrd_prefixlen` 0..128, `sixrd_prefixlen + (32 - ipv4_masklen) <= 128`).
- **Two new `recon` modules:**
  - `recon-host-sweep` - scan6-style solicited-node NS (or echo) sweep across a prefix with
    `--iids` parsing (`0x`/hex/colon-prefixed), prefix-bounds clamping, and `NA.tgt` extraction.
  - `recon-monitor` - passive RA/ND/DHCPv6 segment monitor (sends nothing; filters `::` DAD
    probes, deduplicates routers from hosts, and tracks dual-role DHCPv6 nodes).
- **NATV2-MIB (RFC 7659, `1.3.6.1.2.1.234.1`)** added to `snmp-transition-enum` (`--mib natv2|all`,
  default `all` walking DS-Lite MIB, legacy NAT-MIB, and NATV2-MIB with arc-boundary matching).
- **New Layer-2 impact labs:**
  - `labs/tunnels/impact_provision.sh` (**4/0**) - proves `tunnels-6rd-provision-spoof` re-homes
    a kernel `sit` 6rd CE's default route (`lab-instrumented`) and delivers encapsulated
    protocol-41 packets to the attacker (`attacker-observable`).
  - `labs/nat64/impact_snmp.sh` (**14/0**) + `labs/nat64/snmp/nat64_snmp_agent.py` - live
    conntrack-backed NAT-MIB + NATV2-MIB leak and writable `ifAdminStatus.2` (`nat64` TUN).
  - `labs/mape/impact_snmp.sh` (**16/0**) + `labs/mape/snmp/br_snmp_agent.py` - live
    conntrack + `ipip6` tunnel leak across NAT-MIB + NATV2-MIB and writable `ifAdminStatus.2` (`br0`).
- **Repo & tooling polish:** `Makefile` `lab-%` runs `impact_provision.sh` and `impact_snmp.sh`
  alongside `impact.sh`; added `.github/workflows/ci.yml` (Python 3.10-3.13); refreshed
  `docs/screenshots/01_capability_matrix.png`; removed duplicate root survey copy.
- Layer-1 tests: +33 dedicated tests for `sixrd_option`, `tunnels-6rd-provision-spoof`,
  `recon-host-sweep`, `recon-monitor`, and NATV2-MIB. Suite **690 passing**. Totals: **47 modules
  across 13 categories**.
- **`ptnetinspector` v0.2.3 formal CLI, storage & output alignment:**
  - Flat `ptnetinspector`-style `-t <module> [module ...] ...` and `-ts <filter>` dispatch alongside
    the original `<category> <attack>` subcommands; single-dash Penterep flags (`-prefix`, `-dns`,
    `-rpref`, `-chl`, `-smac`, `-sip`, `-d`, `-period`, `-vv`/`-vvv`, `-less`, `-4`, `-6`,
    `-target`) normalized cleanly.
  - Added interface existence/up-state validation (`wire.validate_interface` / `interface_is_up`),
    MAC/IP validation (`is_valid_mac` / `is_valid_ip`), `difflib` nearest-match suggestions, and
    AppDirs interface-scoped artifact storage (`ptjanus6/utils/path.py`).
  - Terminal output aligned to `ptnetinspector` v0.2.3 (width-aware banner < 64 cols,
    `ptprinthelper.help_print`, orange `[*] ...` section boxes, `Information about inserted
    parameters` with IPv6-first default, `Execution Summary` & `Time running` sections, `-vv`/`-vvv`
    packet preview & debug handler, `-less` minimal mode, bordered `grid` tables with
    `disable_numparse=True`, and `-j -vv` / `-j -less` combined output); JSON output (`PtJsonLib`)
    records run `properties`, `attackModule` (`parentType="Site"`), and child finding nodes.
  - Suite **706 passing**.
