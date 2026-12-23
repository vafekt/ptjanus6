> _In-repo location: this testbed now lives in `ptjanus6/labs/`; the containerlab realization of the mechanisms below is in this directory. The "separate product/repository" framing is retained from the original design + paper narrative._

# ptjanus6-testbed — specification (separate companion product)
_As of 2026-12-23. A design spec for a standards-conformant IPv4aaS measurement environment, to live in its own repository, separate from ptjanus6._

## 1. Purpose
Deploy and **validate** standards-conformant IPv4aaS / IPv6-transition environments as controlled settings for measurement — serving both **performance** (RFC 8219) and **security/exploitability** (ptjanus6). It is deliberately a separate product from the attack engine: the testbed supplies the environment; ptjanus6 measures against it. This separation is the difference from the state-of-the-art single-mechanism, ad-hoc security testbeds, which are not RFC 8219-validated.

## 2. Why a separate product (rationale)
- **Single responsibility.** ptjanus6 = attack + evidence. testbed = environment deploy + conformance-validate.
- **Reuse.** The same validated environment serves RFC 8219 performance benchmarking (siitperf) and ptjanus6 security measurement.
- **Independent validation & versioning.** Each artifact is conformance-checked and released on its own.
- **Clean paper story.** Two products, one measurement methodology (paper §3–§4).

## 3. Scope — mechanisms and implementations (verified)
RFC 8585's five IPv4aaS mechanisms plus NAT64/DNS64. Implementation choices follow the Lencse testbed line so results are comparable:

| Mechanism | Family | Open implementation | Spec |
| --- | --- | --- | --- |
| NAT64 / DNS64 | single translation | Jool (NAT64) + a DNS64 resolver (e.g. BIND/unbound/Jool) | RFC 6146 / 6147 / 7050 / 6052 |
| 464XLAT | double translation | Jool (CLAT = SIIT, PLAT = NAT64) | RFC 6877 (SIIT RFC 7915) |
| MAP-T | double translation | Jool (MAP-T supported) | RFC 7599 |
| MAP-E | encapsulation | separate impl (OpenWrt/VPP/kernel) | RFC 7597 |
| DS-Lite | encapsulation | separate impl (Linux kernel / AFTR daemon) | RFC 6333 |
| lw4o6 | encapsulation | separate impl (e.g. snabb lwAFTR) | RFC 7596 |

> Verified: Lencse's group benchmarks the **Jool** implementation of 464XLAT and MAP-T; they maintain separate testbeds for DS-Lite and lw4o6. So "Jool-based" is accurate for the translation family (NAT64, 464XLAT, MAP-T); the encapsulation family (MAP-E, DS-Lite, lw4o6) uses dedicated implementations.

## 4. Reference grounding
- **RFC 8219** — benchmarking methodology: topology (single-/dual-translation, encapsulation, DNS64) + repeated-trial metrics. The measurement template.
- **RFC 8585** — IPv4aaS CE-router requirements: defines the five mechanisms.
- **RFC 9313** — pros/cons of IPv4aaS transition technologies (Lencse et al.): comparative grounding.
- Lencse testbed line: 464XLAT security testbed (TSP ~2021), DS-Lite/lw4o6 comparative testbed, lw4o6 security testbed, Jool 464XLAT/MAP-T scalability.

## 5. Architecture
- **Roles** (per RFC 8219 setups): Client (IPv4-only app host) → CE (B4 / lwB4 / CLAT / MAP CE) → PE (AFTR / lwAFTR / PLAT / BR / NAT64) → IPv4 Server. Single-translation = one DUT; double-translation / encapsulation = CE+PE DUTs; DNS64 = dedicated setup.
- **Realization:** reproducible via Linux network namespaces + containers (Docker/Podman Compose) or VMs; one **declarative topology per mechanism**. Jool for the translation family; kernel/daemon implementations for the encapsulation family.
- **Addressing:** fixed, documented prefixes (Pref64 /96, MAP rules, DS-Lite B4/AFTR addressing), so runs are comparable.
- **Capture:** taps at Client / CE / PE feed ptjanus6's evidence model (pcap).

## 6. Conformance validation ("chuẩn chỉ" — standards-correct before measuring)
Before any measurement the testbed validates that the built environment behaves to specification, and gates measurement on a pass:
- Translation correctness: NAT64 IPv6↔IPv4 round-trip; 464XLAT IPv4-only app reaches an IPv4 server; MAP-T address+port mapping matches the rule.
- DNS64 synthesis: AAAA synthesized from A under the configured Pref64.
- Encapsulation round-trip: DS-Lite B4–AFTR tunnel; lw4o6 port-range binding; MAP-E BR path.
- Output: a conformance report (pass/fail per check). Measurement is refused on a non-conformant environment. This is precisely the guarantee ad-hoc single-mechanism testbeds omit.

## 7. Reproducibility
Declarative build (compose / namespace scripts), version-pinned images and a pinned Jool version, captured configurations, public repository, one command to stand up and validate a mechanism. Matches the reproducibility bar RFC 8219 set for performance.

## 8. Interface with ptjanus6
- Attacker vantage per topology: link-local on the CE segment; on-path on the provisioning/signalling path (DHCPv6 / RA / DNS / PCP).
- ptjanus6 runs its modules against the live, validated mechanism; the testbed exposes the capture taps and a "validated/ready" signal; a measurement run follows paper §3.4 (environment → execute N trials → verify → aggregate to the §3.3 metrics).

## 9. Proposed repository layout
```
ptjanus6-testbed/
  topologies/<mechanism>/   # declarative topology + configs per mechanism
  jool/                     # translation-family (NAT64, 464XLAT, MAP-T) configs
  encap/                    # DS-Lite, lw4o6, MAP-E implementations + configs
  validate/                 # conformance checks per mechanism (gate measurement)
  docs/                     # RFC mapping, addressing plan, topology diagrams
  ci/                       # bring-up + validate in CI where feasible
  README.md
```

## 10. Roadmap
1. Translation family on Jool (NAT64/DNS64, 464XLAT, MAP-T) + conformance checks.
2. Encapsulation family (DS-Lite, lw4o6, MAP-E) + conformance checks.
3. RFC 8219 performance hook (siitperf) over the same validated environment (optional).
4. ptjanus6 measurement integration (vantage + capture + run) → exploitability profiles.

## 11. Repository
New repo, e.g. `github.com/vafekt/ptjanus6-testbed`, independently versioned, referencing ptjanus6 as the measurement client. (Creation + initial scaffold is the next concrete step; building and actually validating all five mechanisms is a substantial effort beyond a single environment and is staged per the roadmap.)
