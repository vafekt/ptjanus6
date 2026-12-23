# ptjanus6

An offensive IPv6 toolkit that covers the transition layer most tools skip.

[![version](https://img.shields.io/badge/version-0.1.0-blue)](CHANGELOG.md)
[![CI](https://github.com/vafekt/ptjanus6/actions/workflows/ci.yml/badge.svg)](https://github.com/vafekt/ptjanus6/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)
[![license](https://img.shields.io/badge/license-GPLv3-green)](LICENSE)
[![tests](https://img.shields.io/badge/tests-1074%20passing-brightgreen)](tests/)
[![impact labs](https://img.shields.io/badge/impact%20labs-7%20topologies%20%7C%2013%20suites%20passing-brightgreen)](labs/)

`ptjanus6` is a penetration-testing and red-team toolkit for IPv6 and for the transition
technologies that carriers actually run: NAT64/DNS64, DS-Lite, 464XLAT, MAP-E/MAP-T/lw4o6,
and 6in4/6to4/6rd tunnels. Every attack traces back to a cited RFC root cause and ships
with remediation text. Sending is the default - point it only at networks you are
authorized to test - and `-dry-run` previews any attack (builds the packets, writes a pcap,
sends nothing) before you fire. It is checked two ways, by unit tests and by live
containerlab labs that measure real impact.

> ⚠️ **Authorized use only.** This tool is for penetration testing, red-team engagements
> and security research on networks you own or are explicitly authorized to test. Sending is
> the default: with a real interface the packets go on the wire immediately, so preview with
> `-dry-run` first. You are responsible for staying within your authorization and the law.

> **Why "janus6"?** Janus is the Roman god of gates and transitions, and he has two faces
> that look both ways at once. That fits a tool whose two faces are native IPv6 and the
> IPv4-to-IPv6 transition layer.

---

## The gap it fills

The classic IPv6 offensive tools (THC-IPv6, SI6 Networks' IPv6 Toolkit, Chiron, raw scapy)
are very good at native IPv6: Neighbor Discovery, SLAAC, extension headers, fragmentation.
But the networks you get asked to test today are transition networks. A mobile core doing
464XLAT. A broadband access network running MAP-E or DS-Lite. A data centre fronted by
NAT64/DNS64. As far as we know (as of 2026) that attack surface has no dedicated offensive
tooling, so you were left with scapy and a stack of RFCs. `ptjanus6` is built to close
that gap.

| Capability | THC-IPv6 | SI6 IPv6 Toolkit | Chiron | **ptjanus6** |
|---|:--:|:--:|:--:|:--:|
| Native ND / SLAAC / RA | ✅ | ✅ | ✅ | ✅ |
| Extension headers / fragmentation | ✅ | ✅ | ✅ | ✅ |
| ICMPv6 / MLD | ✅ | ✅ | ◑ | ✅ |
| DHCPv6 attacks | ◑ | ✗ | ◑ | ✅ |
| **NAT64 / DNS64** | ✗ | ✗ | ✗ | ✅ |
| **DS-Lite (B4/AFTR softwire)** | ✗ | ✗ | ✗ | ✅ |
| **464XLAT (CLAT/PLAT)** | ✗ | ✗ | ✗ | ✅ |
| **MAP-E / MAP-T / lw4o6** | ✗ | ✗ | ✗ | ✅ |
| **6in4 / 6to4 / 6rd tunnels** | ✗ | ✗ | ✗ | ✅ |
| **Provisioning-plane spoofing** (AFTR-Name, MAP S46, 6rd opt 212) | ✗ | ✗ | ✗ | ✅ |
| **IPv6-mostly IPv4 suppression** (DHCPv4 opt 108, RFC 8925) | ✗ | ✗ | ✗ | ✅ |
| **PCP THIRD_PARTY mapping abuse** (RFC 6887, carrier-NAT) | ✗ | ✗ | ✗ | ✅ |
| **Management-plane SNMP** (transition-MIB enum + SET abuse) | ✗ | ✗ | ✗ | ✅ |
| Segment recon (`discover`, `host-sweep`, passive `monitor`) | ✅ | ✅ | ◑ | ✅ |
| RFC-cited root cause + remediation per attack | ✗ | ✗ | ✗ | ✅ |
| Dry-run preview (`-dry-run`: build + pcap, sends nothing) | ✗ | ✗ | ✗ | ✅ |
| Auto-revert kill-switch (undoes injected state on exit) | ✗ | ✗ | ✗ | ✅ |
| **Campaign orchestration** (recon, detect mechanism, auto-select, report) | ✗ | ✗ | ✗ | ✅ |
| **Evidence dashboard** (self-contained HTML, severity rollup) | ✗ | ✗ | ✗ | ✅ |
| Live, reproducible impact labs | ✗ | ✗ | ✗ | ✅ |

---

## Install

```bash
git clone https://github.com/vafekt/ptjanus6
cd ptjanus6

# Recommended on Kali / Debian (PEP 668):
pipx install -e .
# ...or in a local virtualenv:
python3 -m venv --system-site-packages .venv && source .venv/bin/activate
pip install --no-build-isolation --no-deps -e .
# sending real packets needs root (raw sockets); a -dry-run preview does not
```

Requires Python 3.10+. Depends on `scapy`, `ptlibs`, `netifaces`, `netaddr`, `tabulate`.

---

## Quickstart

**1. See the whole attack surface (filterable with `-ts`):**

```bash
ptjanus6 list
ptjanus6 list -ts dslite snmp
```

**2. Dry-run any attack** (`-dry-run` builds and previews, sends nothing). Both the
`ptnetinspector`-style `-t` and the subcommand style work:

```bash
ptjanus6 -t nd-ra-rogue -prefix 2001:db8::/64 -dns 2001:db8::53 -dry-run -vv
ptjanus6 nat64 pref64-rogue --prefix 64:ff9b::/96 -dry-run
```
```
[*] Rogue PREF64 (NAT64 prefix manipulation)  [nat64-pref64-rogue]
    survey 3.5   severity high
    RFCs: RFC 8781, RFC 7050, RFC 6105
[✓] dry-run: built 1 packet(s), 0 sent (no packets on the wire)

[*] Remediation
    [✓] Filter RAs with RA-Guard (RFC 6105) so only authorised routers advertise
        PREF64; validate the NAT64 prefix via RFC 7050 against trusted DNS64 ...
```

**3. Inspect the exact bytes without touching the network** (save to pcap, open in Wireshark):

```bash
ptjanus6 -t frag-overlap -dry-run -pcap overlap.pcap
```

**4. Run the real attack.** Sending is the default: once you drop `-dry-run` and give a
real interface, the packets go on the wire, so run this only on a network you are
authorized to test. Name the engagement scope with `-target` (recorded in the pcap/JSON and
the report). Other flags (`-smac`, `-sip`, `-d`, `-period`, `-chl`, `-vv`/`-vvv`, `-less`,
`-4`, `-6`, `-j -less`) match `ptnetinspector` v0.2.3; IPv6-only by default unless `-4`:

```bash
sudo ptjanus6 -t nd-ra-rogue -i eth0 \
     -prefix dead:beef::/64 -dns 2001:db8::53 \
     -target 2001:db8::/64 -vv
```

Per-attack flags are always discoverable and accurate. They are generated from the plugin,
never hand-maintained:

```bash
ptjanus6 -t nd-ra-rogue -h
ptjanus6 mape port-inject --help
```

**5. Script it.** Every command speaks JSON (`-j`) for pipelines and reporting: the coverage
matrix as structured data, and each run as a PtJsonLib result tree.

```bash
ptjanus6 list -j | jq '.modules[] | select(.category=="nat64") | .id'
ptjanus6 dslite b4-spoof -dry-run -j | jq '.results.nodes[0].properties.packetsBuilt'
```

**6. Run a whole campaign.** One goal, start to finish. It runs recon, works out which
transition mechanisms are present, auto-selects the modules that target them, previews them
in dry-run or runs the real attack, then writes a severity-ranked report and a
self-contained HTML dashboard. It reuses the same engine, so `-dry-run` previews and the
auto-revert kill-switch apply exactly as they do for a single module.

```bash
# Safe preview: detect the mechanisms and show what would run (zero packets)
ptjanus6 campaign -i eth0 -dry-run --report html -o out/

# Offline: detect from an existing capture (still sends nothing)
ptjanus6 campaign --read-pcap segment.pcap -dry-run --report html -o out/

# Real engagement: sending is the default once -dry-run is dropped
sudo ptjanus6 campaign -i eth0 --target 2001:db8::/64
```

<details>
<summary>Preview: capability matrix and a -dry-run</summary>

![ptjanus6 capability matrix](docs/screenshots/01_capability_matrix.png)
![ptjanus6 dry-run safe mode](docs/screenshots/02_dryrun_safe.png)

</details>

---

## Coverage: 56 modules, 15 categories

Every module cites the survey section and the governing RFC(s). Native IPv6 and
reconnaissance come first, then the transition data, provisioning and management planes.

### Native IPv6 and reconnaissance

| Category | Modules |
|---|---|
| **`nd`** (Neighbor Discovery, §2.2) | `ra-rogue`, `ra-dnr-spoof` (RFC 9463 RA DNR), `ra-flood`, `na-spoof`, `dad-dos`, `redirect`, `cache-exhaust` |
| **`dhcpv6`** (§2.4) | `rogue-server`, `dnr-spoof` (RFC 9463 encrypted-DNS), `starvation` |
| **`exthdr`** (extension headers, §2.3, §2.6) | `raguard-evasion`, `rh0`, `srh-inject` (SRv6, RFC 8754), `hbh-abuse`, `padn-covert`, `flowlabel-covert` (RFC 6437), `unknown-option` |
| **`frag`** (fragmentation, §2.6-2.7) | `overlap`, `tiny`, `atomic`, `flood` |
| **`icmpv6`** (§2.1, §2.8) | `ptb-blackhole`, `echo-flood`, `node-info` |
| **`mld`** (multicast listener discovery, §2.5) | `query-rogue`, `done-leave`, `report-inject` |
| **`recon`** (segment recon, §2.1) | `discover`, `host-sweep`, `monitor` (passive; `--read-pcap`, `--yang-config`, `--blocked-icmp6`), `policy-parity` (IPv4/IPv6 filtering-parity audit, Czyz NDSS'16) |

### IPv6 transition technologies: data, provisioning and management planes

| Category | Modules |
|---|---|
| **`nat64`** (NAT64/DNS64, §3) | `pref64-rogue`, `pool-exhaust`, `hairpin`, `dns64-dnssec` (DNS64 detect + DNSSEC downgrade, RFC 6147/7050) |
| **`dslite`** (DS-Lite B4/AFTR, §5) | `b4-spoof`, `aftr-exhaust`, `softwire-frag-dos`, `aftr-name-spoof` |
| **`mape`** (MAP-E/MAP-T/lw4o6, §6) | `port-inject`, `ce-exhaust`, `br-frag`, `s46-spoof` |
| **`xlat464`** (464XLAT CLAT/PLAT, §4) | `clat-dad-dos`, `plat-exhaust`, `clat-source-outside` |
| **`tunnels`** (6in4/6to4/6rd/ISATAP, §7) | `proto41-inject`, `6rd-spoof`, `isatap-spoof` (RFC 5214 PRL), `loop` (RFC 6324), `6rd-provision-spoof` |
| **`snmp`** (management plane, §8) | `recon`, `transition-enum` (DS-Lite/NAT/NATV2 MIBs), `set-abuse` |
| **`dhcpv4`** (IPv6-mostly IPv4 suppression, §2.5) | `opt108-suppress` (DHCPv4 opt 108, RFC 8925) |
| **`pcp`** (Port Control Protocol, RFC 6887) | `third-party-probe` (THIRD_PARTY carrier-NAT hijack) |

---

## Safety model

`ptjanus6` sends real, disruptive traffic: **sending is the default**, so only point it at a
network you are authorized to test. The guardrails are about previewing and reversing, not
about blocking a send.

- **Preview before you fire.** `-dry-run` builds the packets, prints what it would do and its
  remediation, optionally writes a pcap, and sends zero packets - the way to inspect a module
  without touching the wire. (Attack mode is the default; `-dry-run` is the opt-out.)
- **Reversible by default.** State-injecting attacks (rogue RA, rogue PREF64) register an undo
  that withdraws the injected state (lifetime-0) and auto-reverts when the run ends, on normal
  exit or on Ctrl-C, unless you pass `-no-undo`. This is the one retained safety mechanism -
  the kill-switch - and it fires per run even from the campaign engine and the MCP service.
- **Scope is recorded, not enforced.** `-target` names the engagement scope and is written into
  the JSON and the report; it does not block out-of-scope sends. You are responsible for
  pointing the tool only where you are authorized.
- **Rate-limited and bounded.** `--rate` caps packets-per-second, and `--count`/`--timeout`
  bound how long a run lasts.
- **Every attack explains itself.** Each module carries a cited RFC root cause and concrete
  remediation, so a finding arrives with its fix.

---

## How every function is verified, in two layers

A packet that builds is not the same as a packet that works. `ptjanus6` checks both.

**Layer 1: construction and safety** (unit tests, no root, zero packets). Hundreds of
`pytest` tests assert that every module builds RFC-conformant packets (right next headers,
offsets, option types, address math), that dry-run truly sends nothing, and that the
undo kill-switch holds.

```bash
pip install -e ".[dev]"
pytest -q
```

**Layer 2: real impact** (live [containerlab](labs/) labs). Each lab stands up a real
target (a `radvd` router, a live `kea` DHCPv6 server, an RFC 6333 softwire, and so on),
snapshots its state, fires the attack, and asserts the actual effect.

| Lab | Target | Result |
|---|---|---|
| `labs/nd/` | `radvd` router + SLAAC victim | **5/0** checks pass |
| `labs/dhcpv6/` | live `kea-dhcp6` + ISC `dhclient -6` | **4/0** rogue DNS MITM; Rapid-Commit starvation |
| `labs/dslite/` | kernel `ipip6` + CGN NAT44 AFTR / B4 / DHCPv6 / SNMP | **7/0** data plane · **4/0** AFTR-Name hijack · **17/0** SNMP MIB/SET |
| `labs/nat64/` | `tayga` SIIT + CGN NAT44 / SNMP | **6/0** data plane · **14/0** SNMP MIB/SET |
| `labs/tunnels/` | kernel `sit` (6in4 / 6rd / loop) + DHCPv4 opt 212 | **6/0** data plane · **4/0** 6rd provisioning hijack |
| `labs/xlat464/` | two-`tayga` CLAT + PLAT chain | **5/0** data plane checks pass |
| `labs/mape/` | `ip6tnl` + `br_binding_check.py` + S46 DHCPv6 + SNMP | **8/0** data plane · **4/0** S46 hijack · **16/0** SNMP MIB/SET |

> **Attacker-vantage honesty.** `ptjanus6` reports only what it sent and what came back to
> its own interface (replies, SNMP responses, redirected encapsulated packets).
> Victim-internal kernel state that is verified inside containerlab is labelled
> `lab-instrumented` in [`labs/README.md`](labs/README.md).

This layer earns its keep. The DHCPv6 impact lab caught a real bug: bare Solicits draw only
Advertises, so against an RFC 8415-compliant server the starvation never committed a lease.
The fix (Rapid Commit) was verified live by watching it drain a 32-address pool and deny a
fresh client. See [`labs/README.md`](labs/README.md).

---

## Architecture

One flagship package, one plugin per attack:

```
ptjanus6/
  core/        plugin ABC, attack context, registry, scapy wire helpers, safety kill-switch
  plugins/     one subpackage per category; one module per attack
  output/      Penterep-style (ptlibs / PtJsonLib) human + JSON output
  main.py      dynamic CLI; subcommands and --flags are generated from the plugins
labs/          containerlab impact labs + the shared lab Docker image
tests/         Layer-1 unit/safety tests
docs/          the IPv6-transition security survey the coverage is derived from
```

Adding an attack is small and uniform. Subclass `AttackPlugin`, declare your options, and
implement `build(ctx)` (proactive) or the reactive `sniff_filter`/`respond` pair. The CLI,
help, dry-run, pcap and JSON output all come for free.

---

## Contributing

Issues and PRs welcome. A new attack needs a cited RFC root cause, remediation text,
Layer-1 tests, and a Layer-2 impact lab when it targets live infrastructure. State-injecting
attacks must register an undo so the kill-switch can revert them.

## License

GPLv3. See [LICENSE](LICENSE).

## Disclaimer

For authorized security testing and research only. The authors accept no liability for
misuse. By using `ptjanus6` you agree to use it only against systems you own or are
explicitly permitted to test.
