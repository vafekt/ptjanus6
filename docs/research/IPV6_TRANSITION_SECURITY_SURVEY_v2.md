# IPv6 and IPv6-Transition Security Problems: An In-Depth Defensive Survey for In-Switch IDS Evaluation

**Version:** v2.1 (v2 + verification of all remaining RFCs), 2026-12-17
**Scope:** For native IPv6 / IPv6-only networks and for each IPv6 transition technology, explain what security problems it can face, *why* they arise in the protocol design, what the effect is, where an attacker must sit, and what a network IDS (in particular an in-switch P4 IDS) can observe. Research only: no tooling, no attack procedures.
**Source policy:** Scopus-indexed papers, top security venues (NDSS, USENIX WOOT), and IETF RFCs / WG drafts.

---

## 0. How to read this document

Every problem is written in the same shape:

- **Root cause**: the design property of the protocol that makes the problem possible.
- **What happens**: the concrete chain of events, at message/field level.
- **Effect**: what breaks, for whom.
- **Attacker position**: on-link, on-path, off-path, inside the access network, or insider with management access. This matters for where an IDS has to sit.
- **Observable indicators**: what a NIDS / P4 pipeline can match on.
- **Evidence**: the source and an evidence level.

**Evidence levels**

| Tag | Meaning |
|---|---|
| **[R]** | Stated in an IETF RFC or WG draft (design-level statement). |
| **[M]** | Measured or demonstrated in a peer-reviewed testbed/measurement study. |
| **[S]** | Stated in a peer-reviewed survey/analysis without its own experiment. |
| **[I]** | Our own inference from combining sources. Must be validated before it goes in the paper. |

Where two sources disagree, or where one source's claim needs a caveat from another, this is noted in a **Cross-check** line and collected in §10.

---

## 1. Architecture determines the attack surface

Transition technologies differ in two properties that decide most of their security behaviour:

1. **How IPv4 crosses the IPv6 network**: encapsulation (IPv4-in-IPv6 or IPv6-in-IPv4) or translation (header rewriting).
2. **Where per-flow state lives**: at the provider (shared by all customers) or at the customer edge (one customer).

| Technology | Transport | Provider-side element | Customer-side element | State location |
|---|---|---|---|---|
| NAT64 + DNS64 | single translation | NAT64 (stateful) | none (IPv6-only host) | provider |
| 464XLAT | double translation | PLAT = stateful NAT64 | CLAT (stateless; may add NAT44 without a dedicated /64, RFC 6877 §6.3) | provider |
| DS-Lite | IPv4-in-IPv6 encapsulation | AFTR (stateful NAT44) | B4 | provider |
| lw4o6 | IPv4-in-IPv6 encapsulation | lwAFTR (per-subscriber state, no NAPT; RFC 7596 §4) | lwB4 (NAPT44) | customer (per-flow); provider holds per-subscriber bindings |
| MAP-E | IPv4-in-IPv6 encapsulation | BR (stateless) | CE (NAPT44, port-restricted) | customer |
| MAP-T | double translation | BR (stateless) | CE (NAPT44, port-restricted) | customer |
| 6rd / 6to4 / ISATAP / 6in4 | IPv6-in-IPv4 (protocol 41) | BR / relay | CE / host | none (stateless) |
| Teredo | IPv6-in-UDP/IPv4 | server, relay | client | NAT mapping |

**Consequence (blast radius).** When state is at the provider (NAT64, 464XLAT PLAT, DS-Lite AFTR), exhausting it denies service to *every* subscriber behind that element. When state is at the customer edge (MAP-E, MAP-T, lw4o6), exhausting it mostly hurts that one customer. Al-Azzawi and Lencse conclude from this that "stateless technologies are the optimum choice for security reasons". [S] (Computer Journal 2025, IPv4aaS methodology; based on their earlier testbed papers)

**Method used across the Lencse group papers.** STRIDE (Spoofing, Tampering, Repudiation, Information disclosure, DoS, Elevation of privilege) applied to each element of a Data-Flow Diagram. Lencse & Kadobayashi (Computers & Security 2018) define three levels (generic categories, individual technologies, individual implementations) and state the method has "no guarantee for its completeness". Al-Azzawi & Lencse (Computer Journal 2025) use a different three-layer hierarchy for IPv4aaS: shared architecture, place of statefulness, individual technologies. [S]

---

## 2. Native IPv6 and IPv6-only networks

This part applies to every transition technology, because each one has a native IPv6 segment. It is also the part most relevant to an IPv6-only access network.

### 2.1 Address structure and reconnaissance

**Root cause.** A /64 subnet has 2^64 addresses, so brute-force scanning is infeasible. But real addresses are rarely random: administrators and software create structure, and structure shrinks the search space. [R] RFC 7707

**What shrinks the space** (RFC 7707 §4.1) [R]:
- *Low-byte addresses* (e.g. `::1`, `::2`): most systems found within 2^8 to 2^16 probes.
- *Embedded IPv4* in the interface identifier: search space equals the IPv4 prefix.
- *Embedded service port* (e.g. `::80`, `::25`): about 10 x 2^11 for 20 common ports.
- *IEEE EUI-64 SLAAC*: the fixed `ff:fe` and the vendor OUI leave about 2^24; batch-purchased hosts often have sequential MACs.
- *VM MAC ranges* (e.g. VirtualBox OUI 08:00:27): around 2^24 or less.
- *Sequential DHCPv6 allocation*: 2^8 to 2^16.
- *Transition-technology addresses*: Teredo interface IDs are derived from the client's public IPv4 address and port.

**Other address sources** (RFC 7707 §5) [R]: published AAAA records; zone transfers; AAAA brute forcing of common names; walking the `ip6.arpa` reverse tree one nibble at a time (existing branches answer NOERROR, missing ones NXDOMAIN); traceroute; mail headers; mDNS/LLMNR; flow records.

**On-link discovery** [R] RFC 7707 §4.3: one ICMPv6 Echo Request to all-nodes `ff02::1` makes every listening host answer. Hosts that ignore multicast echo can be provoked into an ICMPv6 Parameter Problem by a packet carrying an unrecognised option whose type's high bits mean "discard and send ICMP".

**Measured scale.** Czyz et al. found that roughly 270 subnet-ID values cover about 55% of router subnets and 64% of server subnets in their dataset, so targeted scanning is practical. [M] NDSS 2016

**Effect.** Reconnaissance is a precursor, not damage by itself. But it removes the "you cannot scan IPv6" assumption.

**Attacker position.** Off-path for DNS and pattern-based scanning; on-link for multicast discovery.

**Observable indicators.**
- One source probing many destinations inside one /64 with low entropy in the interface ID (sequential, low-byte, OUI-fixed).
- ICMPv6 Echo Request to `ff02::1` from a non-infrastructure host.
- Packets with Destination/Hop-by-Hop options of unknown type whose two high-order bits are `10` (which forces ICMPv6 Parameter Problem from every receiver).
- Bursts of PTR queries under `ip6.arpa` with many NXDOMAIN answers (DNS-side, outside the switch).

**Mitigation** [R]: semantically opaque stable interface IDs (RFC 7217/8064), random DHCPv6 pools, restricted zone transfers, do not answer multicast echo.

---

### 2.2 Neighbor Discovery (ND): the trust problem on the link

**Root cause.** ND (RS/RA/NS/NA/Redirect, ICMPv6 types 133–137) has no authentication by default. Any node on the link can claim any IPv6-to-MAC binding, claim to be a router, or announce prefixes. The only built-in checks are Hop Limit = 255 and (for RA and Redirect) a link-local source (RFC 4861 §6.1.2, §8.1; Redirect must also come from the current first-hop router), which prove "came from this link", not "came from the legitimate node". Underneath this is the lack of source-address validation inside the link: without SAVI (RFC 6620, RFC 7513, RFC 7039), any on-link node can use any address in the /64, which is also the root of the DHCPv6 and DS-Lite B4 spoofing problems below. SEND (RFC 3971) fixes this cryptographically but has almost no deployment. [R] RFC 3756, RFC 9099 §2.3.6; [S] WOOT 2014

#### 2.2.1 Rogue Router Advertisement

- **What happens.** A host sends RA (type 134) with itself as router, possibly with a new prefix (Prefix Information option), a DNS server (RDNSS), or high router preference. Receiving hosts add it as default router and/or autoconfigure addresses in the announced prefix. [R] RFC 4942 §2.1.13; [S] WOOT 2014 (v17, v19)
- **Effect.** Traffic is redirected through the attacker (interception), or sent to a router that does not exist (black hole). On an "IPv4-only" network where hosts have IPv6 enabled by default, a rogue RA *turns IPv6 on*, creating a path that IPv4 firewalls do not see. [R] RFC 7123 §2 (WOOT 2014 v22 lists "IPv6 activation" by RA generally.) A related consequence: an IPv4-only VPN on a dual-stack host sends IPv6 "in the clear using the local IPv6 router" (RFC 7359 §4), and §6 says a local attacker "could deliberately trigger IPv6 connectivity" with forged RAs; forged RDNSS plus DNS spoofing can leak traffic even to IPv4-only destinations, and RA route options or Redirects can inject more specific routes (§7). The proper fix is in the VPN client (§8). [R] RFC 7359
- **Variant: router lifetime 0.** An RA carrying the legitimate router's link-local source and Router Lifetime = 0 makes hosts delete that default router. [S] WOOT 2014 (v18); [M] IDS eval 2019 (`kill_router6` test)
- **Variant: RA flood.** Many RAs with random prefixes make each host configure an address per prefix and run DAD for each, driving CPU and memory up until hosts freeze. [M] Najjar et al., Computers 2023 (GNS3 testbed; observed RA and NS counts rise, other types unchanged)
- **Attacker position.** On-link.
- **Indicators.** RA from a MAC/port not on the authorised-router list; new prefix or RDNSS not seen before; Router Lifetime = 0 from a source whose MAC differs from the router's known MAC; RA rate per port above baseline.
- **Mitigation.** RA-Guard on the switch port (RFC 6105, Informational). RFC 6105 §5 notes it does not protect where IPv6 is tunneled or hosts can talk without passing the switch. See 2.3 for evasion.
- **Router lifetime 0 is also named in RFC 4861 §11.1** as a router-spoofing threat. [R]

#### 2.2.2 Neighbor cache poisoning (NA spoofing)

- **What happens.** The attacker sends a Neighbor Advertisement (type 136), solicited or unsolicited, with its own MAC in the Target Link-Layer Address option for someone else's IPv6 address (typically the default router). With the Override flag set, the victim replaces its existing cache entry (RFC 4861 §7.2.5: it "MUST update the Neighbor Cache entry"). Qualifiers from the same section: a host silently discards an NA for which it has no entry, so poisoning a host needs an existing entry such as the default router's; without Override, a different link-layer address only moves a REACHABLE entry to STALE; in the INCOMPLETE state any NA with a Target Link-Layer Address fills the entry. This is the IPv6 equivalent of ARP spoofing. [R] RFC 3756 §4.1.1, RFC 4861; [M] Najjar et al. 2023 (GNS3 testbed); [S] WOOT 2014 (v14–v16)
- **Related.** RFC 9131 §6.1.1: routers SHOULD create a STALE entry from an unsolicited NA when none exists; hosts send these to ff02::2 after assigning an address, normally with Override clear. Its §10 says this adds "no new vectors" to override existing entries. [R] **IDS consequence:** unsolicited NAs to ff02::2 with Override clear are now normal; an unsolicited NA with Override set that changes an existing binding (especially the router's) remains a valid indicator.
- **Effect.** Man-in-the-middle or traffic black-holing.
- **Attacker position.** On-link.
- **Indicators.** One IPv6 address seen with two different MACs in a short window; NA with Override set that changes an existing binding; unsolicited NAs for the router's address from a non-router port.
- **Detection gap.** Stock Snort 3 and Suricata did not detect this (`parasite6`) in a controlled evaluation; Snort with an IPv6 plugin that keeps a per-subnet IP-MAC table did. [M] IDS eval 2019

#### 2.2.3 Duplicate Address Detection (DAD) denial

- **What happens.** Before using a new address, a host sends NS for it from `::` (unspecified source). If anyone answers with NA, or sends its own NS for the same address, the host treats the address as taken and does not use it. An attacker answers every DAD probe. [R] RFC 3756; [S] WOOT 2014 (v16)
- **Effect.** New hosts cannot configure addresses; no IPv6 connectivity.
- **Attacker position.** On-link.
- **Indicators.** NS with source `::` immediately followed by an NA for the same target from a different MAC; DAD conflicts across many different target addresses from one MAC.

#### 2.2.4 Neighbor cache exhaustion at the router (off-link)

- **What happens.** For every packet to an on-link destination without a cache entry, the router creates an INCOMPLETE entry, queues the packet, and sends NS. A sender that addresses packets to many *non-existent* addresses in a directly-attached /64 makes the router create entries that never complete. [R] RFC 6583
- **Effect.** The flood "exhausts available memory and replaces existing in-use mappings with incomplete entries that will never be completed". Legitimate new hosts cannot be resolved; existing flows break when their entries are evicted; the router may stop answering NS for its own address. RFC 6583 reports four simultaneous nmap sessions from a low-end computer were enough to make ND unusable on major router platforms. [R]
- **Attacker position.** **Off-link**, from anywhere that can route to the subnet. This is why it matters for provider and data-centre networks.
- **Indicators.** High rate of packets from outside to distinct, never-seen destinations inside one /64; router-originated NS rate; ratio of NS sent to NA received.
- **Mitigation** [R] RFC 6583: /127 on point-to-point links, filtering unused space, prioritising refresh of existing entries over resolution of unknown ones, per-interface limits.

#### 2.2.5 Redirect

- **What happens.** ICMPv6 Redirect (type 137) tells a host to use a different first hop for a destination. Hosts only accept it from their current first-hop router's link-local address, but on-link attackers can spoof that source. [R] RFC 3756; [M] IDS eval 2019 (`redir6`)
- **Indicators.** Redirect whose L2 source MAC is not the router's MAC.

---

### 2.3 Evading RA-Guard with extension headers and fragmentation

**Root cause.** IPv6 places extension headers between the fixed header and the upper-layer header, and the chain can be split across fragments. A filter that looks only at the fixed header's Next Header field, or only at one fragment, cannot reliably tell that a packet is an RA. [R] RFC 7113 §2

**What happens** [R] RFC 7113 §2:
1. *One extension header before ICMPv6.* With a Destination Options header in front, the fixed header's Next Header is 60, not 58, so a naive RA-Guard does not recognise the RA.
2. *Split across fragments.* First fragment: IPv6 + Fragment + Destination Options header; second fragment: the ICMPv6 RA. The device inspecting fragments individually cannot see the RA type in the first fragment.
3. *Two Destination Options headers.* The first fragment does not even reveal that ICMPv6 follows.

RFC 7113 states the fragment-based technique is "effective against all existing implementations of RA-Guard" (as of 2014). [R]

**Effect.** Every rogue-RA effect of 2.2.1 returns, even with RA-Guard deployed.

**Required behaviour** [R]: RA-Guard must parse the entire header chain, drop a first fragment that does not contain the whole header chain, and drop unknown Next Header values by default (RFC 7113 §3). Separately, all nodes (hosts and routers) "MUST silently ignore" NS, NA, RS, RA and Redirect messages that carry a Fragment header (RFC 6980 §5). RFC 6980 does **not** cover the unfragmented case of a Destination Options header in front of an RA (technique 1), which is still a valid ND message, so the IDS must parse past the extension header.

**Indicators.** ICMPv6 ND types appearing after any extension header; ND messages inside fragments; first fragment that ends before the upper-layer header. For a P4 IDS, this is directly about parser depth: the pipeline must parse at least one Destination Options header and the Fragment header before ICMPv6.

---

### 2.4 DHCPv6

**Root cause.** DHCPv6 has no end-to-end protection between client and server in practice; RFC 8415 §22 calls the threat "inherently an insider threat". Server selection: a client collects Advertise messages for the first retransmission timeout and picks the best, **except** that an Advertise with Preference 255 makes the client proceed immediately (RFC 8415 §18.2.9). A rogue server can therefore win selection by advertising Preference 255. [R]

What a malicious server can do [R] RFC 8415 §22:
- **Wrong configuration.** Hand out DNS or NTP servers of its choice (man-in-the-middle) or misconfigure the client (DoS).
- **Delay.** Set high SOL_MAX_RT / INF_MAX_RT so the client waits a long time before retrying (unless a valid server also answers).
- **Relay bypass.** Send the Server Unicast option so the client talks to it directly instead of through relays.
- **Forged Reconfigure.** Clients MUST discard unauthenticated Reconfigure; the RKAP key protecting it is sent in clear in the initial exchange, so an observer can forge later Reconfigures.

Other DHCPv6 threats [R] RFC 8415 §22: clients masquerading as other clients (theft of service, audit evasion); exhaustion of address/prefix pools, CPU or bandwidth (partly mitigated by per-client lease limits); replay on relay–server links protected only by pre-shared keys.

- **Interaction with RA.** WOOT 2014 (v21) notes a spoofed RA can make a node abandon DHCP; the mechanism is the RA M/O flags (RFC 4861). [S]+[R]
- **Privacy.** The DUID is long-lived and identifies the client across networks. [S] WOOT 2014 (c05, c06); [R] RFC 8415 §23 → RFC 7844
- **Indicators.** DHCPv6 Advertise/Reply (UDP 547 → 546) from a port not authorised as server or relay; Advertise with Preference 255 from a new server; Reconfigure messages; high Solicit/Request rate per client MAC (pool exhaustion).
- **Mitigation.** DHCPv6-Shield (RFC 7610, BCP 199: drop server messages except on trusted ports, parse the whole header chain, drop incomplete first fragments, unknown Next Header defaults to drop; must run on every switch in the L2 domain) and SAVI-DHCP (RFC 7513 §4.2.2 DHCP-Trust ports). [R] RFC 8415 §22, RFC 7610 §5–6

---

### 2.5 MLD (Multicast Listener Discovery)

- **Querier takeover.** The MLD querier is the router with the lowest address. An attacker with a lower link-local address becomes querier and can stop sending queries, so multicast state ages out (DoS). [S] WOOT 2014 (v36)
- **Spoofed Done/Report.** Temporarily removes or adds group membership until the next query. [S] WOOT 2014 (described in prose; vulnerability ID not confirmed)
- **Detection gap.** Stock Snort 3 and Suricata missed MLD attacks; Snort with IPv6 plugin detected most, but not `fake_mldrouter6` in "terminate" mode. [M] IDS eval 2019
- **Indicators.** MLD Query (type 130) from a non-router port; Done (132) for groups with active listeners. Message types: 130 Query, 131 MLDv1 Report, 132 MLDv1 Done, **143 MLDv2 Report** (the common one today; an IDS must cover it).

---

### 2.6 Extension headers

**Root cause.** IPv6 allows an arbitrary chain of extension headers. Each has a Next Header and (mostly) a length field, so parsing is sequential and the upper-layer header can be pushed arbitrarily deep. Hardware with a fixed parse budget cannot see past a certain depth. Under RFC 2460 every node processed Hop-by-Hop options; RFC 8200 (NOTE in §4) made this configurable for intermediate routers ("if explicitly configured to do so"), which in practice either process HbH in the slow path or drop it. [R] RFC 9099 §2.2, §2.2.2; RFC 9098; RFC 4942 §2.1.9

**Inconsistent handling in the wild.** Packets with extension headers are widely dropped on the Internet. RFC 7872 (2016 data, World IPv6 Launch Day and Alexa top-1M servers) measured drop rates of about 11–21% with an 8-byte Destination Options header, 39–54% with an 8-byte Hop-by-Hop header, and 28–55% with fragments, much of it in transit ASes. These are 2016 figures, not current rates. RFC 9098 states that unknown extension headers "can prevent a NIDS or IPS from processing Layer 4 information" (§7.4) and that L4 ACLs "can be trivially circumvented by inserting IPv6 extension headers" (§8.4). When the IDS and the network disagree on which packets are dropped or how they are parsed, that disagreement is itself an evasion surface. [R]

| Problem | What happens | Effect | Indicator | Evidence |
|---|---|---|---|---|
| Routing Header type 0 | Packet carries a list of waypoints; with repeated waypoints it bounces between two nodes | Traffic amplification (RFC 5095 §1: 88-fold demonstrated); bypass of destination-based ACLs (RFC 4942) | NH = 43 with Routing Type 0 and Segments Left ≠ 0 (RFC 5095 §3: must discard). Do not block all Routing Headers (RFC 5095 §4.2) | [R] RFC 5095, RFC 4942 §2.1.1; [S] WOOT 2014 (v05, v06) |
| Hop-by-Hop processing | Every router must look at HbH options, often in CPU | Control-plane/CPU DoS | NH = 0 present; option count/length | [R] RFC 9099 §2.2.2; [S] WOOT (v09) |
| Router Alert overuse | Router Alert option forces routers to inspect the packet | Router CPU exhaustion | HbH with Router Alert outside MLD/RSVP context | [R] RFC 4942 §2.1.9.6; [S] WOOT (v07) |
| Unknown option with "send ICMP" bits to multicast | Every receiver returns Parameter Problem | Amplification / discovery | Option type high bits `10` to a multicast destination | [S] WOOT (v08); [R] RFC 7707 |
| PadN with data | Padding should be zeros; non-zero bytes carry hidden data | Covert channel | PadN option with any non-zero byte | [R] RFC 4942 §2.1.9.5 |
| Long or disordered chains | Headers repeated or out of the recommended order | Parser crash or evasion | **Hard rule:** HbH (NH 0) anywhere but immediately after the IPv6 header is an error (RFC 8200 §4). **Anomalies, not errors:** any EH more than once except Destination Options (max twice); RFC 8200 §4.1 says this "should" hold for senders, while receivers must accept any order and count | [R] RFC 8200 §4, §4.1; RFC 9099 §2.2.1 (operators may drop non-conforming); [M] Sci Rep 2024 rules R2, R5, R10 |
| Unknown extension header | A middlebox cannot tell an unknown extension header from an unknown upper-layer protocol, so cannot safely skip it (RFC 6564 defines a uniform format for *new* EHs, but old devices do not know which values are EHs) | Evasion of inspection | Unrecognised Next Header value | [R] RFC 4942 §2.1.9.2–3, RFC 6564 |

**Cross-check.** The deterministic-automaton detector (Lin et al., Sci Rep 2024, "ADM-DDA6") enforces the RFC 8200 ordering and count rules (R2, R5, R10), which supports using them as stateless IDS features. But its rule R9 (allow only Routing Type 2 with Segments Left = 1) is stricter than RFC 8200 and would flag legitimate SRv6 SRH (Routing Type 4) traffic, and its evaluation traffic was synthetic. Do not copy R9 into an IDS for networks that use SRv6. [M]

---

### 2.7 Fragmentation

**Root cause.** In IPv6 only the source fragments. The Fragment header is not TLV-formatted, and the transport header may be absent from the first fragment unless the sender is forced to include it. Reassembly needs buffering, which is a finite resource. [R] RFC 4942 §2.1.9.2, §2.1.10

| Problem | What happens | Effect | Indicator | Evidence |
|---|---|---|---|---|
| Upper-layer header not in first fragment | Ports or ICMPv6 type are in a later fragment | Stateless ACLs and IDS cannot classify the flow ("can be leveraged to evade stateless packet filtering", RFC 7112 §7) | Offset-0 fragment not containing the full header chain. Senders MUST include it; receiving hosts SHOULD discard; intermediate systems MAY discard (RFC 7112 §5); MUST drop only within RA-Guard and DHCPv6-Shield | [R] RFC 7112, RFC 8200 §4.5, RFC 9099 §2.2.3; [S] WOOT (v02) |
| Overlapping fragments | Later fragment overwrites bytes of an earlier one | Different reassembly results in firewall/IDS and host (RFC 5722 frames it as firewall bypass); fingerprinting | Overlapping offsets for same (src, dst, ID). Exact duplicates are not overlaps and should not fire (RFC 8200 §4.5) | [R] RFC 5722 §4 (senders MUST NOT; receivers MUST discard the whole datagram); [S] WOOT (v01) |
| Tiny fragments | Very small non-final fragments | Evasion and reassembly cost | Non-final fragment below 1280 or below 640 bytes (RFC 4942 suggests dropping below 640) | [R] RFC 4942 §2.1.11 |
| Fragment flooding | Many first fragments that never complete | Reassembly memory exhaustion | Count of incomplete reassemblies per source | [S] WOOT (v03): "not easily mitigated" |
| Atomic fragments | Fragment header with offset 0 and M = 0. Older stacks generated them after a forged PTB with MTU below 1280 (legacy translators sent such PTBs legitimately) | DoS where paths drop fragments (RFC 8021 §2 example: BGP peers); exposure to fragment attacks on receivers without RFC 6946; injection where IDs are predictable (RFC 7739). One PTB affects all connections to that destination, and BCP 38 does not help because only the embedded addresses are forged | Atomic fragment; ICMPv6 PTB with MTU below 1280 (RFC 8021 §4: nodes should ignore these) | [R] RFC 8021 §2, §4; [S] WOOT (v04, v32). **Mostly legacy on senders**: RFC 8200 removed the trigger |
| Predictable Fragment IDs | A global counter shared across destinations | "Stealth port scans" of a third party, counting systems behind a middlebox, DoS by filling the ID space with forged fragments, data injection (RFC 7739 §3) | Fragment IDs sequential **across destinations** from one source. Per-destination counters starting at a random value are allowed (§5.1), so sequential IDs toward one destination are not by themselves a problem | [R] RFC 7739 |
| Fragmented ND | ND message inside fragments | RA-Guard and monitoring evasion (2.3); RFC 6980 §1 calls reassembling monitors an "arms-race" | Any ND message with a Fragment header: flag it, do not try to reassemble | [R] RFC 6980 §5, §7 |

**Measured IDS behaviour** (Schrötter, Scheffler, Schnor, SECRYPT 2019; 36 THC-IPv6 fragmentation tests). Snort 3 beta detected 23/36, including incomplete fragments (tests 22–24), but missed the overlap tests 6–8. Zeek detected 22/36 (overlap and inconsistency). Suricata detected about 22 (the paper's counts are inconsistent) with many false positives such as "zero length padN". Tests frag-5, 19, 20, 21 and 34 were missed by every system. Versions: Snort 3.0.0 beta, Zeek 2.5, Suricata 3.2.1, so current versions may differ. [M]

---

### 2.8 ICMPv6 errors and multicast

| Problem | Root cause and mechanism | Effect | Indicator | Evidence |
|---|---|---|---|---|
| Bogus ICMPv6 errors | Errors embed part of the offending packet; a spoofed error with a plausible embedded header can damage a TCP connection | Connection disruption ("damaging effects on TCP connections") | Error whose embedded 5-tuple matches no flow seen by the IDS; truncated errors | [R] RFC 4942 §2.1.5 |
| Forged Packet Too Big | PTB lowers the path MTU cached by the host. Every IPv6 link must have MTU ≥ 1280 (RFC 8200 §5); the rule that hosts must not go below 1280 is in RFC 8201 (not re-read) | Throughput loss; more fragmentation. (For the IPv4 version on shared addresses, see 5.4) | PTB with MTU below 1280 or not matching any flow | [S] WOOT (v32); [R] RFC 8200 §5, RFC 8021 §4 |
| Smurf (multicast echo) | Echo Request to a multicast group with spoofed source; every member answers the victim | Reflection/amplification | Echo Request to `ff02::1` (or other group) with non-local source | [S] WOOT (v25); [M] IDS eval 2019 (`smurf6`, `rsmurf6` detected by Snort) |
| Errors to multicast | ICMPv6 error responses to multicast packets amplify | Amplification | Parameter Problem storm after one multicast packet | [R] RFC 4942 §2.1.4 |
| ICMPv6 as tunnel | Error payloads can carry data through firewalls | Covert channel | Error payloads not matching any flow | [R] RFC 4942 §4.5.1 |

**Caution.** Blanket ICMPv6 filtering breaks ND, MLD and PMTUD. Filtering must follow RFC 4890. [R] RFC 4942 §4.5

---

### 2.9 Flow Label and Traffic Class

- Many flow labels can exhaust router state where flow labels are used (v12, no countermeasure listed); reusing another flow's label can steal its QoS treatment (v13). Traffic Class and Flow Label can carry covert data (privacy items c12, c13). [S] WOOT 2014
- **Indicator.** Entropy/variance of Flow Label within one TCP connection (should be constant per flow).

---

### 2.10 Policy parity: IPv6 as the "back door"

**Root cause.** Dual-stack hosts and routers listen on both protocols, but access control is often configured only for IPv4.

**Measured.** In a scan of about 25K dual-stack routers and 520K dual-stack servers, 26% of routers and 26% of servers were reachable over IPv6 for at least one application blocked over IPv4. For routers, SNMP over IPv6 was open on nearly four times as many hosts as over IPv4 (+285%), SSH +166%, Telnet +156%, BGP +73%. Of 16 networks contacted, 12 replied; all 12 confirmed the gap was unintentional and 10 immediately worked to fix it. [M] Czyz et al., NDSS 2016

**Effect.** Management services exposed over IPv6.

**Indicator.** For an IDS: inbound IPv6 connections to management ports (22, 23, 161, 179) that would be blocked on IPv4 for the same host. Needs a policy reference, not just packet inspection.

**Why this matters for the paper.** This is the clearest measured evidence that IPv6 security is not "IPv4 security plus bigger addresses".

---

### 2.11 IPv6-only and IPv6-mostly specific problems

IPv6-only devices cannot fall back to IPv4, so any attack on IPv6 connectivity has a larger impact than in dual-stack. [R] draft-ietf-v6ops-6mops §8

| Problem | Mechanism | Effect | Evidence |
|---|---|---|---|
| Rogue PREF64 | RA option PREF64 (RFC 8781) tells hosts the NAT64 prefix. A rogue RA can announce a prefix the attacker controls or one with no NAT64. A PREF64 lifetime of 0 withdraws a valid prefix (§4.1), and hosts prefer PCP, then RA, then RFC 7050 (§5.1), so a rogue RA overrides a correct DNS-learned prefix | "denial-of-service or man-in-the-middle attacks" (RFC 8781 §7). Mitigation: RAs must already be secured, e.g. RA-Guard | [R] RFC 8781 §4.1, §5.1, §7; 6mops draft §8 |
| NAT64 prefix discovery bypass | Hosts discover the NAT64 prefix by resolving `ipv4only.arpa` (RFC 7050 §3). RFC 8880 §7.1 requires these queries to go to the interface's network-provided resolver regardless of VPN or manual DNS. On clients *not* compliant with RFC 8880, a custom or VPN resolver bypasses DNS64 and discovery fails | Loss of IPv4 reachability | [R] RFC 7050, RFC 8880; 6mops draft §7.4.9, §7.4.10 |
| Prefix discovery cannot be authenticated | RFC 7050 §4 required the ipv4only.arpa zone to be DNSSEC-signed; RFC 8880 §5 reverses this (it must be an insecure delegation so synthesised answers survive validation). RFC 7050 §3.1 already says DNSSEC "cannot be utilized" for the well-known prefix | Protection rests entirely on RA security and resolver integrity | [R] RFC 7050 §3.1, §4; RFC 8880 §5 (paraphrased, verify wording) |
| DNS64 vs DNSSEC | Synthesised AAAA records cannot validate unless the host performs DNS64 itself | Clients cannot detect tampering | [R] RFC 9099 §2.1.7; 6mops draft §4.3.4 |
| CLAT and native IPv4: a two-sided risk | Nodes MUST disable CLAT once native IPv4 is obtained (claton §5). So spoofed PLAT signals (e.g. RA with PREF64) can divert IPv4 traffic, **and** a rogue DHCPv4 server that hands out an address and gateway switches CLAT off and pulls IPv4 traffic to the attacker | MITM or DoS either way | [R] draft-ietf-v6ops-claton-16 §4, §5, §11; 6mops draft §8 |
| Spoofed DHCPv4 option 108 | A spoofed DHCPOFFER with option 108 and a huge V6ONLY_WAIT (e.g. 0xffffffff) makes supporting clients stop using IPv4 until they re-attach | On a segment without NAT64, clients "would lose connectivity" (DoS). Mitigation: ordinary rogue-DHCPv4-server protection | [R] RFC 8925 §6 (also §4: server should not send it unless NAT64 exists) |

**Indicators.** PREF64 option in RAs from unauthorised ports; PREF64 with lifetime 0 or a changed value; PREF64 contradicting the ipv4only.arpa result on the same link; ipv4only.arpa answers from a non-allowlisted resolver or with A records other than 192.0.0.170/171; DHCPv4 OFFER/ACK on an IPv6-only or IPv6-mostly segment from an unexpected server; option 108 from a non-allowlisted server or with a value far above the configured one; native IPv4 frames suddenly appearing from hosts that previously sent only CLAT-translated IPv6.

---

### 2.12 SRv6 (Segment Routing over IPv6)

Included because SRv6 uses IPv6 Routing Header type 4 and may run in the same provider networks as transition technologies [I]. Source: draft-ietf-spring-srv6-security-17 (Oct 2026). [R]

- **Root cause.** The Segment Routing Header (Routing Header type 4) carries the path as a list of SIDs, which are plain IPv6 addresses. Without a domain boundary filter, anyone who can send to a SID can steer traffic.
- **Threats.** Modification of SID list / SRH (on-path): path bypass, loops, resource exhaustion. Passive listening: topology and policy disclosure. Packet insertion/replay: resource exhaustion, confusion of security tooling. Control-plane: falsified SIDs, OAM (O-flag) abuse, controller attacks.
- **Key point.** With boundary filtering in place, most attacks are limited to internal attackers (§7.1.1); failing to implement both the ingress and the per-node filters "could result in a 'fail open' scenario" (§7.1.3).
- **Mitigations.** Drop packets from outside the domain destined to the SID block; encapsulation at the boundary *complements* filtering (§7.2); HMAC TLV (§7.3) does not cover Segments Left and allows replay under a shared or reused key.
- **Indicators.** Packets from outside the SR domain addressed to the SID prefix; SRH present on packets entering at an edge port.

### 2.13 Routing loops at CPEs with delegated prefixes

- **Root cause.** A home/enterprise CPE receives a delegated prefix (e.g. a /56) from the ISP but uses only some sub-prefixes. RFC 7084 §4.2 requirement WPD-5 says such packets must be dropped (next hop "the null destination", to prevent forwarding loops), and the CPE should send ICMPv6 Destination Unreachable back. Many CPEs instead send it back towards the ISP via their default route, and the ISP routes it back to the CPE. [R] RFC 7084; [M] Li et al., IEEE/IFIP DSN 2021
- **What happens.** A packet to an unused address inside the delegated prefix bounces between the ISP router and the CPE until Hop Limit expires.
- **Effect.** Traffic amplification on the access link (the paper reports more than 200x) and DoS. [M]
- **Measured.** All 95 lab routers from 20 vendors were vulnerable; about 5.79 million affected network peripheries and about 128k vulnerable last hops in 3,877 ASes were found on the Internet. [M] DSN 2021
- **Why it matters here.** Every DS-Lite, MAP or 464XLAT CPE that receives a delegated prefix has this property. [I]
- **Indicators.** The same packet seen repeatedly on the CPE uplink with decreasing Hop Limit (same detector as the tunnel loop in §7.2). A compliant CPE instead returns ICMPv6 Destination Unreachable.

### 2.14 Address-based tracking (privacy)

- **Root cause.** *Constant* interface identifiers, notably IEEE/EUI-64 (MAC-derived), stay the same when a device moves between networks; RFC 7721 §4.1 says they are vulnerable to all four of its threats. (RFC 7217 stable IIDs are stable within one network but change between networks, so they are not the problem here.) [R] RFC 7721
- **Effect.** Correlation of activity (§3.1), location tracking (§3.2), easier address scanning (§3.3), and device-specific exploitation (§3.4). [R] RFC 7721
- **Temporary addresses** (RFC 8981) help, but a host that also keeps an IEEE-based address stays "vulnerable to the same attacks" (RFC 7721 §4.6), and an attacker can probe for the stable address even if it is never used as a source. RFC 8981 allows hosts to use temporary addresses only, which mitigates all four threats. [R]
- **IDS relevance.** RFC 8981 §4, §8: rapid address regeneration makes it hard to tell legitimate changes from spoofed in-prefix sources, which matters for false-positive tuning of spoofing detectors.
- **Indicator.** Not an IDS alert as such; relevant for which fields an IDS may log (privacy of the evaluation dataset).

---

## 3. NAT64 and DNS64

**Architecture.** DNS64 synthesises AAAA records by embedding the IPv4 address in a NAT64 prefix (`Pref64::/n`). The stateful NAT64 maps each IPv6 (address, port) to an IPv4 (address, port) and keeps a session per flow. [R] RFC 6146, RFC 6147

### 3.1 State and pool exhaustion
- **Root cause.** IPv4 addresses and ports in the pool, session memory, and fragment buffers are finite. Bindings are created **only from the IPv6 side**. [R] RFC 6146 §5.3
- **What happens.** An IPv6-side sender uses many distinct source (address, port) pairs, each creating a binding; or a SYN flood creates sessions; or fragments are stored until timeout. IPv4-side SYNs are worse, because the packet must be stored while waiting for simultaneous open. [R] RFC 6146 §5.3
- **Binding refresh.** Periodic packets keep bindings alive; NAT64 MAY refuse to extend lifetime for packets arriving from outside. [R]
- **Effect.** Since NAT64 is provider-side, all IPv6-only users behind it lose IPv4 reachability.
- **Indicators.** Binding creation rate per IPv6 source (or per /64); SYN without completion ratio; fragment buffer occupancy; NAT64 returning ICMPv6 Destination Unreachable code 3 ("Address Unreachable"), which it SHOULD send when no IPv4 transport address can be allocated. [R] RFC 6146 §3.5.1.1 (UDP), §3.5.2.3 (TCP)

### 3.2 Hairpinning loop
- **What happens.** An IPv6 client that can guess its own IPv4 binding (e.g. learn its external address via STUN, use source ports in 1–1023 where port parity/range preservation makes guessing ≈ 1/512) sends with a source address in `Pref64::/n`. The packet can loop through the NAT64. [R] RFC 6146 §5.4
- **Required fix.** NAT64 MUST drop IPv6 packets whose **source** is inside `Pref64::/n`. [R]
- **Indicator.** IPv6 packet entering from the IPv6 side with source in the NAT64 prefix. This is a stateless, one-line P4 check.

### 3.3 Filtering semantics
- Without filtering, once a binding exists, *any* IPv4 node can reach the IPv6 host through it. With static mappings the 5-tuple can be guessable. [R] RFC 6146 §5.2
- **Indicator.** Inbound IPv4 to an existing binding from an address the IPv6 host never contacted.

### 3.4 End-to-end security
- Translation breaks AH and ESP transport mode; IPsec needs UDP encapsulation. [R] RFC 6146 §5.1

### 3.5 DNS64
| Problem | Mechanism | Evidence |
|---|---|---|
| Spoofed-source queries | Enables amplification DoS and bypass of rate limits / ACLs | [S] Lencse ECS 2018 |
| Cache poisoning | Spoofed or tampered answers poison the DNS64 cache; synthesised answers redirect clients | [S] ECS 2018 |
| Synthesis-prefix manipulation | Changing the prefix causes DoS or eavesdropping | [S] ECS 2018 |
| Malformed names | Compression-pointer loops or inconsistent record counts crash vulnerable servers | [S] ECS 2018 |
| DNSSEC conflict | Synthesis breaks validation unless validation is done by DNS64 or the host | [R] RFC 9099; [S] ECS 2018 |

---

## 4. 464XLAT

**Architecture.** CLAT (customer, stateless, RFC 6145 rules) translates the host's IPv4 to IPv6; PLAT (provider) is a stateful NAT64. [R] RFC 6877

- **Security spec is thin.** RFC 6877 §8 defers to RFC 6146 §5 (PLAT) and RFC 6145 §7 (CLAT; RFC 6145 is now obsoleted by RFC 7915), and adds only that the CLAT "may comply with" RFC 6092 (CPE security). [R]
- **Consequence.** All of §3 applies to the PLAT, including provider-wide DoS through state exhaustion. [R]+[S] IPv4aaS 2025
- **Inbound exposure is limited.** 464XLAT supports only client-server IPv4, not inbound IPv4. [R] RFC 6877 §1
- **CLAT without dedicated /64.** CLAT then does NAT44 and claims one IPv6 address via ND, defended with DAD (RFC 6877 §6.3). [R] So the ND attacks of 2.2.2 and 2.2.3 can target the CLAT's translation address. [I] reasoning checked as sound by the cross-check, but no source states it.
- **Indicators.** As §3; plus CLAT-side IPv6 source outside the delegated prefix.

---

## 5. DS-Lite (detailed)

**Architecture.** The B4 (in the CPE) encapsulates the customer's private IPv4 packets in IPv6 and sends them through a softwire to the AFTR. The AFTR decapsulates and runs a carrier-grade NAT44 whose table key includes the **B4's IPv6 address**, so overlapping customer RFC 1918 space stays separate. Well-known addresses: 192.0.0.1 for the AFTR tunnel end, 192.0.0.2 for the B4. [R] RFC 6333 §5.7, §6.6

The STRIDE analysis in Al-Azzawi & Lencse (Electronics 2023) uses five elements (IPv4 client, B4, AFTR, AFTR connection-tracking table, IPv4 server) and the six data flows between them. [S]

### 5.1 AFTR port and state exhaustion (all subscribers affected)
- **Root cause.** All customers behind one AFTR share its public IPv4 addresses and their ~64K ports each. Each outbound UDP flow (including each DNS query to an outside resolver) holds a binding until its timeout. RFC 6333 §4.2 itself notes heavy DNS traffic consumes NAT table capacity. [R]
- **Measured.** With 64,512 usable ports (65,536 − 1,024, which implies a single public IPv4 address on the AFTR) and a 30 s UDP timeout, two IPv4 clients sending about 5,000 DNS queries per second in total exhausted the AFTR's ports in about 14 s; the AFTR stopped translating new flows until bindings timed out. [M] Electronics 2023 §7.2.3. Adding two more public addresses let the AFTR handle all 120,000 queries. [M] §7.3.3
- **Caveat on the measurement.** The AFTR was emulated with Linux iptables masquerading, and the Softwire-ID was not in the conntrack key. This test ran on StarBED with 4 cores / 4 GB per VM and 6 cores for the AFTR (the 1-core setup of §7.1 was unstable). Absolute numbers will differ on production AFTRs; the *mechanism* is general. [M]
- **Required by RFC.** AFTR needs a way to limit ports per user or rate-limit new connections (RFC 6333 §11); for reassembly it SHOULD alert the administrator before resources are exhausted (§6.3). The normative CGN limits are in RFC 6888: REQ-4 (MUST support limiting external ports per subscriber, RECOMMENDS rate-limiting new mappings), REQ-5 (SHOULD limit state memory per mapping and per subscriber), REQ-11 (at a limit, MUST drop the new packet without deleting existing mappings, SHOULD send ICMP Destination Unreachable code 1 and a management notification), REQ-15 (SHOULD make ports hard to guess). [R]
- **Visible on the wire.** A burst of ICMP type 3 code 1 from the AFTR toward one subscriber is a defender-visible sign that the subscriber hit its limit, either by its own traffic or because another subscriber spoofed it (RFC 6888 §7: prevented by ingress filtering). [R]+[I]
- **B4 address churn (RFC 7785 §2).** A subscriber can rotate its B4 IPv6 address inside its delegated prefix to get a fresh port quota each time, "a potential denial-of-service (DoS) attack" on the shared pool; benign changes (reboot, lease expiry) leave stale AFTR state too. Fix (§3–4): bind policy to the subscriber prefix (default mask /56), limit softwires per subscriber (default MUST be 1), migrate state to the new address, rate-limit new addresses from the same prefix (30 min recommended). Indicators: more than one active softwire source per /56; new B4 /128s from the same prefix within 30 minutes. [R]
- **Related: one subscriber's worm** can exhaust the shared address's ports for everyone. [R] RFC 6269 §5.1
- **Indicators.** New-binding rate per B4 IPv6 address; ports in use per B4; DNS query rate per B4 to outside resolvers; AFTR pool occupancy.

### 5.2 Spoofing a B4 from inside the access network
- **Root cause.** The AFTR identifies a customer by the outer IPv6 source address (RFC 6333 §6.6) [R], and RFC 6333 defines no authentication of the softwire endpoint (an absence, not an explicit statement). Electronics 2023 §4.3 notes tunnels' general "absence of authentication". [S]/[I]
- **What happens.** An attacker on the provider's access segment sends IPv4-in-IPv6 packets with a real B4's IPv6 address as outer source. The AFTR decapsulates, translates, forwards, and sends replies back to the real B4. [M] Electronics 2023 §7.2.1 (testbed: reply reached both the victim B4's client and the attacker, which sniffed it)
- **Same attempt from the customer side failed**: B4 dropped it because it had no route for the spoofed source. [M] §7.2.2
- **Effect.** Injection of traffic attributed to another customer (attribution and repudiation problem), interception of replies on a shared segment.
- **Cross-check with RFC 6333 §11.** The RFC requires the AFTR to forward only decapsulated packets whose **inner** IPv4 source is RFC 1918, IANA-reserved or pre-authorised, and to support an IPv6 ingress filter limiting service to registered customers. Neither check stops a spoofed **registered** B4 IPv6 address with a private inner source. So the measured attack is consistent with an RFC-compliant AFTR; it needs source-address validation in the access network: SAVI framework RFC 7039, with FCFS SAVI (RFC 6620) for SLAAC-addressed B4s or SAVI-DHCP (RFC 7513) for DHCP-addressed ones. RFC 7785's prefix binding does not stop this either. RFC 7039 §9 warns that SAVI cannot prove ownership "in any strong sense" when the binding anchor is a spoofable MAC. [I] checked as sound by the cross-check; RFC 6887 §17.1/§18.3.2 and RFC 8415 §22 point to SAVI and ingress filtering for the same reason.
- **Mitigation tested.** ip6tables source-MAC check on the AFTR; defeated by MAC cloning. [M]
- **Indicators.** Outer IPv6 source of a softwire packet arriving on a port or with a MAC not bound to that B4; same B4 IPv6 address seen from two MACs/ports.

### 5.3 Softwire reassembly DoS at the AFTR
- **Root cause.** If an encapsulated packet exceeds the tunnel MTU, the B4 fragments the **outer IPv6** packet and the AFTR MUST reassemble before decapsulating. Reassembly needs per-flow buffering and is expensive. [R] RFC 6333 §5.3, §6.3
- **Effect.** Many fragmented softwire packets can exhaust AFTR reassembly resources, affecting all customers. RFC 6333 says the AFTR SHOULD alert the operator before exhaustion. [R]
- **Indicators.** Fragmented IPv6 packets with Next Header 4 (IPv4) toward the AFTR; incomplete-reassembly count per B4.

### 5.4 Shared-address side effects (RFC 6269)
These are not "attacks on DS-Lite" but security consequences of the AFTR's address sharing. All [R] RFC 6269.
- **Attribution.** A public IPv4 address no longer identifies a customer; investigations need (address, port, timestamp), and RFC 6269 calls accurate timekeeping "vital". The AFTR SHOULD log bindings (RFC 6333 §11; see also RFC 6302 on logging source ports). §12
- **Collateral blocking.** IP-based blacklists, rate limits and "penalty boxes" punish every customer sharing the address. §13.1, §13.3
- **IP-based authentication breaks.** §13.2
- **Port randomisation loss.** Fewer ports per customer make blind guessing of 5-tuples easier (relevant to off-path TCP injection). §13.4. Deterministic NAT (RFC 7422) makes each subscriber's external address and port *range* predictable and reversible; outsiders can then aim traffic or spoofing at one subscriber's range (§6, which says this equals the security of having no CGN), and sequential allocation links a subscriber's sessions (§5). RFC 7422 §2 recommends random allocation within the range. Indicator: inbound probes concentrated on one contiguous port block of a shared address. [R]
- **Forged IPv4 "Packet Too Big" (Fragmentation Needed).** One subscriber can send an IPv4 ICMP with MTU as low as 68 octets; the remote server caches it for the *shared IPv4 address*, degrading every subscriber's connections to that server. This is an IPv4-side effect, not ICMPv6. §10
- **ICMP without ports.** Inbound ICMP cannot always be mapped to the right customer. §9

### 5.5 Tunnel-endpoint and management-plane tampering
- **AFTR address change on B4.** Whoever can change the B4's configured AFTR address (`aftr-ipv6-addr`) redirects all of that customer's IPv4 traffic and can intercept it; RFC 8513 calls this a severe privacy problem. [R] RFC 8513 Security Considerations. RFC 6169 §6.1 describes the same class for tunnels in general (it involves changing the server setting or its DNS resolution). [R]
- **B4 address-change limit.** A low `b4-address-change-limit` "can ease DoS attacks" based on frequent B4 address changes; RFC 8513's default and recommended value is 1,800 s (30 min). [R] RFC 8513 (repeated in Electronics 2023)
- **YANG misconfiguration** [R] RFC 8513: a low `tunnel-mtu` causes more fragmentation (feeding §5.3); a very high `max-softwire-per-subscriber` allows resource exhaustion on the AFTR; disabling `state-migrate` or DSCP preservation degrades service.
- **MIB.** RFC 7870 §9: the only writable objects are three alarm thresholds (connections, sessions, ports). Too low floods notifications; too high "effectively disable[s] notifications". Read access reveals the identity of private hosts and tunnel topology. [R]
- **Indicators.** Out of scope for a data-plane IDS except: change of the AFTR address seen in a customer's softwire traffic; SNMP/NETCONF writes from unexpected sources.

### 5.5a AFTR discovery and DNS dependency
- **Mechanism.** The B4 learns the AFTR's name through DHCPv6 option OPTION_AFTR_NAME (code 64), then resolves it with an AAAA lookup. [R] RFC 6334
- **Problem.** RFC 6334 §6 says it is "completely possible that the configuration is being delivered by a third party (Man in the Middle)" and that there is "no basis for trusting the access level" represented by the softwire; DS-Lite should not bypass firewalls. So a rogue DHCPv6 server (§2.4) **or** a poisoned DNS answer can point a B4 at a rogue AFTR. [R]
- **Indicators.** DHCPv6 replies with option 64 from unauthorised servers; softwire traffic from a B4 toward an IPv6 address that is not a known AFTR.

### 5.5b PCP on the AFTR
- **Mechanism.** Port Control Protocol (RFC 6887, UDP 5351) lets a customer ask the AFTR to create explicit inbound mappings. DS-Lite is a listed deployment. [R]
- **Simple threat model (§18.1).** PCP is safe only if it never creates a mapping that would not have been created implicitly; this needs one administrative domain or secure partitioning "as in the DS-Lite B4 case", the same lifetime as implicit mappings, and no THIRD_PARTY support. On-path attackers, or anyone who can inject packets that look internal, can redirect traffic. [R]
- **Threats** [R] §18.1.1, §18.3:
  - THIRD_PARTY option: one host creates mappings for another, opening holes, stealing traffic or causing DoS.
  - Longer explicit lifetimes make DoS easier; deleting or shortening a mapping enables mapping theft.
  - DoS by creating many mappings to consume ports (hence per-host/per-subscriber quotas, §17.2).
  - On-path spoofed NO_RESOURCES makes a client stop for a while; "There is no mitigation to this on-path attacker."
  - Without ingress filtering, a spoofing host can create, delete or refresh another host's mapping or use up its quota (§18.3.2).
  - Mapping theft after the server loses state, before clients notice the lower Epoch Time (§18.3.3).
- **Indicators.** UDP 5351 requests carrying THIRD_PARTY; per-B4 mapping-request rate; NO_RESOURCES responses not originating from the AFTR.

### 5.5c Softwire MTU and outer PTB
- Path MTU discovery inside the softwire is not considered reliable (RFC 6333 §5.3). Forged or filtered ICMPv6 PTB on the outer IPv6 path can black-hole or fragment softwire traffic for many subscribers. [R]+[I]
- **Indicator.** ICMPv6 PTB addressed to the AFTR or B4 that does not match outer softwire flows.

### 5.6 Inspection blind spot
- Middleboxes and IDS that do not decapsulate IPv4-in-IPv6 cannot see the inner packet. [S] Electronics 2023 §4.2; [R] RFC 6169 §2.1, §3.2
- The paper notes IDS/IPS were "quite hard to implement" when the attacker sits inside the access network. [S]
- **Implication for the paper.** A P4 IDS that parses IPv6 → (Next Header 4) → inner IPv4 → L4 at the AFTR-facing edge addresses this directly. [I]

### 5.7 Client-side and repudiation
- TCP RST injection, plaintext injection on the customer LAN, de-authentication on Wi-Fi. [S] Electronics 2023 §6
- Repudiation: a spoofed B4 or server can deny sending traffic; mitigation is logging. [S]

### 5.8 Also applies to DS-Lite
- CPE subnet routing loops (§2.13) apply to DS-Lite CPEs with delegated prefixes.

---

## 6. MAP-E, MAP-T, lw4o6

**Architecture.** Each CE gets a public IPv4 address (or a share of one) and a **port set** derived algorithmically from its delegated IPv6 prefix (the PSID). The BR is stateless; NAPT44 state lives in the CE. MAP-E encapsulates; MAP-T translates. [R] RFC 7597, RFC 7599. lw4o6 is similar but the port set is provisioned per subscriber, and the lwAFTR keeps "per-subscriber state, as opposed to per-flow state". [R] RFC 7596 §4

**lw4o6 specifics** [R] RFC 7596: inbound IPv6 that matches no binding MUST be discarded or policed, optionally with ICMPv6 Type 1 Code 5 (§6.2); the lwB4 MUST drop decapsulated packets whose IPv6 source is not its configured lwAFTR (§5) and flush its NAPT table when its IPv4 address or PSID changes (§5.1); hosts behind lwB4s sharing one IPv4 can produce colliding fragment IDs (§5.2.1); the lwAFTR follows DS-Lite reassembly behaviour, so §5.3 applies (§6.2); the lwAFTR MUST rate-limit ICMPv6 errors, and "contiguous port sets do not reduce" the port-guessing threat (§9).

### 6.1 Built-in anti-spoofing and what it does not cover
- **Root cause / design.** MAP nodes check that the IPv4 address and port embedded in the IPv6 source belong to the sender's rule; out-of-rule packets are discarded and counted as possible spoofing. RFC 7597 concludes MAP adds no new spoofing opportunity beyond IPv6 itself. [R] RFC 7597 §8.1, §10
- **Measured.** Al-Azzawi & Lencse (MAP-T, Jool): forged SYNs with *random* source ports were dropped by the BR, but forged SYNs reusing a *valid* source port were forwarded; at 10,000 pps the legitimate client's ping to the server saw 11% loss. Forged UDP copies of an observed flow with altered payload, and ICMPv6 echo reusing the ICMP ID (treated as a port), were accepted by the BR. [M] Computer Journal 2024
- **Cross-check.** These two statements are consistent: the rule check validates that the source is *some* valid CE address/port, not that the packet came from that CE. An on-path or same-segment attacker forging a legitimate CE's address/port passes. RFC 7597 §10 itself scopes its claim to spoofing "that would not already exist in IPv6", so on-link IPv6 source spoofing is outside MAP's check by design. [R]+[I]

### 6.2 Restricted port sets
- **Root cause.** Each CE has only a fraction of the port space, and its range is derived by a reversible algorithm with the PSID at fixed bit positions. [R] RFC 7597 §5.1, App. B
- **Effect.** Off-path attackers can more easily guess ports in use and inject into connections. RFC 7597 recommends Address-Dependent Filtering and a DNS proxy on the CE. [R] RFC 7597 §10

### 6.3 Customer-edge state exhaustion
- **Measured (MAP-T).** About 2,500 DNS AAAA queries per second exhausted a CE port set of 2,048 ports in under 2 s; the CE stalled until UDP timeout (~30 s). SYN flood on the CE caused 70% packet loss with CPU saturation. Rate limits (iptables SYN 10/s; HTB shaping of DNS, described as 10 queries/s per IP although the paper's script sets a 10 kbit rate) stopped the attacks but added high latency. [M] Computer Journal 2024
- **lw4o6.** In the authors' own test, 2,500 pps of DNS against an lwB4 with port range 1024–2047 exhausted it; capping at 100 pps prevented exhaustion. [M] Computer Journal 2025 (details in their cited reference)
- **Blast radius.** One customer, not the provider. [S] Computer Journal 2024

### 6.4 Reassembly at the BR
- **Root cause.** The BR must reassemble inbound IPv4 fragments to read the port that selects the CE. [R] RFC 7597 §8.3.2
- **Effect.** Inherent DoS opening, same as DS-Lite and NAT64. Fragment ID collisions: several BRs sharing an anycast source can send fragments with the same ID to one CE; hosts behind different CEs sharing an IPv4 address can produce colliding IDs. [R] RFC 7597 §8.3.1, §8.3.3, §10

### 6.5 Other
- ARP poisoning on the IPv4 segments at CE and BR: rated "Average" to perform, "Difficult" to mitigate, "High" impact by the authors' own estimation; not tested. [S] Computer Journal 2024 Table 3
- Mesh mode (FMR) lets CEs talk directly; hub-and-spoke sends everything through the BR [R] RFC 7597 §5, §7. That mesh mode puts more trust on CE-to-CE paths and hub-and-spoke gives one enforcement point is our reading. [I]
- **Detection gap.** Jool CE/BR cannot detect spoofed sources themselves; Snort missed same-segment insiders. [M] Computer Journal 2024

**Indicators.** IPv6 source's embedded IPv4/port outside rule (BR counter); valid-rule source from an unexpected ingress port; SYN rate per CE; DNS rate per CE; inbound IPv4 fragments to the BR.

---

## 7. IPv6-in-IPv4 tunnels: 6in4, 6to4, 6rd, ISATAP, Teredo

### 7.1 Common problem: bypass of IPv4 controls
- **Root cause.** IPv6 inside IPv4 (protocol 41) or inside UDP (Teredo) looks like ordinary IPv4 to devices that do not decapsulate. [R] RFC 6169 §2.1; RFC 7123
- **Effect.** Inspection, ingress filtering and source routing controls do not apply to the inner packet. [R] RFC 6169 §2.1–2.3
- **Indicators** [R] RFC 7123: IPv4 protocol 41; 6to4 anycast 192.88.99.0/24 (anycast 6to4 deprecated by RFC 7526 §4; still a valid alert indicator, and §6 says networks SHOULD NOT filter source 192.88.99.1) or inner 2002::/16 (unicast 6to4 is not deprecated, but §5 says it MUST be off by default, so seeing it is anomalous); 6over4 to 239.0.0.0/8; Teredo UDP 3544 and inner 2001::/32; tunnel-broker TSP 3653, AYIYA 5072.

### 7.2 Routing loop between automatic tunnel routers (RFC 6324)
- **Root cause.** Two tunnel routers (ISATAP, 6to4, 6rd in any combination except 6to4-6to4) each assume the other has a valid endpoint for an address derived from its prefix. [R]
- **What happens.** A packet to a fictitious address made of R2's prefix and R1's IPv4 address, with source made of R1's prefix and R2's IPv4 address, is encapsulated by R2 to R1, accepted by R1 (outer and embedded IPv4 match), forwarded natively back to R2, and repeats until Hop Limit expires. [R] RFC 6324
- **Effect.** Amplification for DoS: a packet "may require as many as 255 iterations" (upper bound); the actual count is the starting Hop Limit divided by the number of IPv6 hops between the two routers. [R] RFC 6324 §3.3
- **Mitigations** [R]: neighbor-cache/reachability check before forwarding into the tunnel; known-IPv4-endpoint list; tunnel-router lists; drop packets whose embedded IPv4 is one of the router's own. Address checks alone do not stop loops involving 6rd.
- **Indicators.** Same packet (hash of inner header + payload) seen repeatedly with decreasing Hop Limit; inner IPv6 source and destination both inside tunnel prefixes.

### 7.3 6rd
- CE and BR MUST drop packets whose embedded IPv4 in the 6rd IPv6 source does not match the outer IPv4 source; count the event. [R] RFC 5969 §9.2
- Because 6rd stays inside one provider, CEs accept only the known BR address, which removes many 6to4 threats. Loops between 6rd domains remain possible if an attacker knows a BR address. [R] RFC 5969 §12

### 7.4 Teredo
- **NAT hole.** Teredo gives a NATed host a globally reachable IPv6 address; the NAT's implicit protection is gone. [R] RFC 4380 §7.1
- **Server and relay spoofing.** Spoofed server answers can deny service or insert the attacker as a relay; relay addresses cannot be verified from headers. Nonces and optional HMAC authentication mitigate. [R] §7.2
- **Peer cache exhaustion; brute-force on servers/relays.** [R] §7.3
- **Reflection.** Teredo servers can be used as IPv4 reflectors; RFC 4380 says this gives no meaningful amplification and the traffic is recognisable by port. [R] §7.4
- **Bubble loop and guessable addresses.** [S] WOOT 2014 (v30); [R] RFC 6169 §5.1

### 7.5 Configured tunnels (6in4, IPv6-in-IPv6)
- Filter inner and outer addresses at both endpoints; otherwise tunnels bypass checks. [R] RFC 4942 §2.4 (written for IPv6-in-IPv6; applies by analogy to 6in4) and RFC 6169 §2.2
- Nested encapsulation causes overhead and fragmentation; use Tunnel Encapsulation Limit. [S] WOOT (v31)

---

## 8. Dual stack

- Two protocols means two attack surfaces; an attacker uses the weaker one. [R] RFC 9099 §2.7.1
- Measured policy gap: see 2.10. [M] NDSS 2016
- Rogue RA activates IPv6 on "IPv4-only" networks. [R] RFC 7123

---

## 9. Consolidated indicator table with P4 feasibility

"Stateless" means a match on one packet's headers. "Stateful" needs per-key counters/registers. "Reassembly" needs fragment handling, which is hard in a switch pipeline.

| # | Problem | Primary indicator | P4 class |
|---|---|---|---|
| 1 | Rogue RA / lifetime 0 / RA flood | ICMPv6 134 from unauthorised port; lifetime 0; rate | stateless + rate |
| 2 | RA-Guard evasion | ND type after extension header; ND in fragment; first fragment without full chain | stateless (needs parser depth) |
| 3 | NA spoofing | IPv6 address with changed MAC | stateful (IP-MAC table) |
| 4 | DAD denial | NA answering NS from `::` from another MAC | stateful (short window) |
| 5 | ND cache exhaustion (off-link) | packets to many unseen /64 destinations | stateful (sketch) |
| 6 | Redirect spoof | ICMPv6 137 from non-router MAC | stateless |
| 7 | Rogue DHCPv6 | UDP 547→546 from unauthorised port | stateless |
| 8 | MLD querier takeover / spoofed reports | MLD Query (130) from non-router; Done (132) / MLDv2 Report (143) anomalies | stateless |
| 9 | RH0 / disordered / repeated EH | NH 43 type 0; RFC 8200 §4.1 ordering/count rules (allow RH type 4 where SRv6 is used) | stateless (parser depth) |
| 10 | Router Alert / HbH abuse | HbH present, Router Alert out of context | stateless |
| 11 | PadN covert channel | non-zero PadN bytes | stateless (bounded) |
| 12 | Unknown-option multicast amplification | option high bits `10` to multicast | stateless |
| 13 | Overlapping / tiny / atomic fragments | offsets, sizes, atomic flag | stateless for tiny/atomic, stateful for overlap |
| 14 | Fragment flood | incomplete reassemblies per source | stateful |
| 15 | Forged PTB / bogus errors | PTB with low MTU; error not matching a flow | stateful (flow table) |
| 16 | Multicast smurf | Echo Request to multicast with off-link source | stateless |
| 17 | Recon scanning | many dsts in one /64, low IID entropy | stateful (sketch) |
| 18 | Policy-parity exposure | IPv6 to management ports | stateless (policy table) |
| 19 | Rogue PREF64 | PREF64 option from unauthorised port / changed value | stateless + state |
| 20 | SRv6 boundary breach | external packet to SID block; SRH at edge | stateless |
| 21 | NAT64 hairpin | IPv6 source in Pref64::/n | stateless |
| 22 | NAT64/PLAT/AFTR state exhaustion | binding rate per IPv6 source / per B4 | stateful |
| 23 | DS-Lite B4 spoof | B4 address from wrong port/MAC | stateful (binding table) |
| 24 | Softwire reassembly DoS | fragmented IPv6 with NH 4 to AFTR | stateful |
| 25 | MAP valid-rule spoof | valid CE source from unexpected ingress | stateful (binding) |
| 26 | MAP/lw4o6 CE exhaustion | SYN / DNS rate per CE | stateful |
| 27 | Protocol-41 / Teredo bypass | proto 41, UDP 3544, 2002::/16, 2001::/32 | stateless |
| 28 | Tunnel / CPE subnet routing loop | same packet repeatedly, decreasing Hop Limit | stateful (hash) |
| 29 | Predictable Fragment IDs | Fragment IDs sequential across destinations (global counter) | stateful |
| 30 | Rogue DHCPv6 Preference 255 / Reconfigure | Advertise pref 255 from new server; Reconfigure messages | stateless + state |
| 31 | Rogue AFTR via option 64 | DHCPv6 option 64 from unauthorised server; softwire to unknown AFTR | stateless + state |
| 32 | PCP abuse on AFTR | UDP 5351 with THIRD_PARTY; mapping-request rate per B4 | stateless + rate |
| 33 | Outer PTB against softwire | ICMPv6 PTB to AFTR/B4 not matching softwire flows | stateful |
| 34 | ipv4only.arpa / PREF64 mismatch | discovered prefix ≠ PREF64; answers from non-allowlisted resolver | stateful (needs DNS parsing) |
| 35 | Spoofed DHCPv4 option 108 / rogue DHCPv4 on IPv6-mostly | DHCPv4 OFFER/ACK from unexpected server; option 108 value anomaly | stateless + allowlist |
| 36 | B4 address churn | >1 active softwire source per /56; new B4 /128 within 30 min | stateful |
| 37 | CGN limit reached | burst of ICMP 3/1 from AFTR toward one subscriber | stateful (rate) |

---

## 10. Cross-checks, disagreements and open questions

1. **MAP "no new spoofing" (RFC 7597) vs. accepted forged packets (Computer Journal 2024).** Consistent once the scope of the rule check is understood (6.1). Our reconciliation is [I].
2. **DS-Lite spoofing (Electronics 2023) vs. RFC 6333 §11 source filtering.** Consistent: the RFC filter checks inner IPv4 and registered IPv6, not that the sender is the real B4 (5.2). [I]
3. **Absolute numbers from Lencse-group testbeds** come from Linux/iptables or Jool emulations on small VMs. Use them as evidence of mechanism, not as production capacity figures.
4. **Stateless is safer (IPv4aaS 2025)** is an argument about blast radius. It does not mean stateless designs have fewer attack classes: MAP adds port-set predictability (6.2) and BR reassembly (6.4).
5. **IDS evaluation 2019** used Snort 3 beta and specific tool versions; detection rates for current Snort/Suricata may differ. The qualitative gap (ND/MLD/spoofing missed without IPv6-aware state) is what we rely on.
6. **Closed in the cross-check:** RFC 8415 §22, RFC 6887 §18, RFC 6334 §6, RFC 7596 were read and added (§2.4, §5.5a, §5.5b, §6).
7. **Third pass (all remaining RFCs read directly by three independent checkers).** Of 29 sources: none was wrong; about 12 claims were "partly correct" and are now fixed. Main corrections: HbH configurability is the NOTE in RFC 8200 §4 (not §4.3); RFC 8200 §4.1 order/count rules are a sender "should", so violations are anomalies, not errors (only HbH placement is a hard rule); RFC 7112 says hosts SHOULD and middleboxes MAY drop incomplete first fragments (not MUST); RFC 6980 applies to all nodes and does not cover the unfragmented Destination Options case; NA Override only poisons an existing host entry; RFC 7739 allows per-destination sequential IDs; "stable IIDs" narrowed to constant/IEEE IIDs; RFC 7422 makes the port *range* predictable; B4 spoofing needs RFC 7039/6620, not only 7513; option 108 does have a specified attack (RFC 8925 §6). New problems added: RFC 7050 vs 8880 DNSSEC reversal, spoofed option 108, rogue DHCPv4 switching off CLAT, B4 address churn (RFC 7785), CGN limits visible on the wire (RFC 6888 REQ-11), PREF64 lifetime-0 and source-precedence abuse.
8. **Remaining caveats.** All reading went through a summarising fetch tool; quotes from RFC 5095, 6564, 7039 and the RFC 8880 statements are paraphrase-level and should be spot-checked against the RFC text before quoting in the paper. RFC 8201 (PMTU floor) and the exact capitalisation of "must" in RFC 7084 WPD-5 are unchecked. RFC 7872 numbers are 2016 data.
9. **WOOT 2014 countermeasure matrix** (Table V) did not extract cleanly; vulnerability IDs quoted here were checked, but the mapping to countermeasures is confirmed only for some IDs.

### Cross-check record
An independent agent re-read every cited source against v2 and reported 17 errors (mostly attribution, section numbers and overstatement; numbers were correct), about 20 weakly supported claims, verdicts on every [I] claim, and 14 missing problems. All errors are corrected in this version, [I] claims carry the verdict, and the missing problems were added (§2.4 DHCPv6 rewrite, §2.13 CPE subnet loops, §2.14 tracking, Fragment IDs in §2.7, VPN leak in §2.2.1, SAVI as root cause in §2.2, §5.5a AFTR discovery, §5.5b PCP, §5.5c softwire PTB, YANG misconfiguration, lw4o6 in §6).

---

## 11. Sources

**Peer-reviewed, Scopus-indexed or top-venue**
- J. Czyz, M. Luckie, M. Allman, M. Bailey. *Don't Forget to Lock the Back Door! A Characterization of IPv6 Network Security Policy.* NDSS 2016. https://faculty.cc.gatech.edu/~mbailey/publications/ndss16_ipv6.pdf
- J. Ullrich, K. Krombholz, H. Hobel, A. Dabrowski, E. Weippl. *IPv6 Security: Attacks and Countermeasures in a Nutshell.* USENIX WOOT 2014. https://www.ics.uci.edu/~dabrowsa/ullrichdabrowski-woot14-ipv6sok.pdf
- A. Al-Azzawi, G. Lencse. *Analysis of the Security Challenges Facing the DS-Lite IPv6 Transition Technology.* Electronics 12(10):2335, 2023. https://www.mdpi.com/2079-9292/12/10/2335
- A. Al-Azzawi, G. Lencse. *Security Analysis of the MAP-T IPv6 Transition Technology.* The Computer Journal, 2024. https://www.hit.bme.hu/~lencse/publications/COMPJ-2024-MAP-T-revised.pdf
- A. Al-Azzawi, G. Lencse. *Methodology for the security analysis of IPv4-as-a-Service IPv6 transition technologies.* The Computer Journal, 2025. https://www.hit.bme.hu/~lencse/publications/COMPJ-2025-IPv4aaS-security-revised.pdf
- G. Lencse, Y. Kadobayashi. *Methodology for the identification of potential security issues of different IPv6 transition technologies: Threat analysis of DNS64 and stateful NAT64.* Computers & Security (Elsevier), 2018. https://www.hit.bme.hu/~lencse/publications/ECS-2018-Methodology-revised.pdf
- F. Najjar, Q. Bsoul, H. Al-Refai. *An Analysis of Neighbor Discovery Protocol Attacks.* Computers 12(6):125, 2023. https://www.mdpi.com/2073-431X/12/6/125
- Lin et al. *An adaptive detection model for IPv6 extension header threats based on deterministic decision automaton (ADM-DDA6).* Scientific Reports 14:9534, 2024. https://pmc.ncbi.nlm.nih.gov/articles/PMC11045768
- M. Schrötter, T. Scheffler, B. Schnor. *Evaluation of Intrusion Detection Systems in IPv6 Networks.* SECRYPT 2019 (ICETE). https://www.scitepress.org/Papers/2019/78401/78401.pdf
- X. Li et al. *Fast IPv6 Network Periphery Discovery and Security Implications.* IEEE/IFIP DSN 2021. https://liubaojun.github.io/files/paper/DSN-2021.pdf

**IETF**
- Read for this survey: RFC 3756 (ND threats), RFC 4380 (Teredo), RFC 4942 (transition/coexistence security), RFC 5969 (6rd), RFC 6146 (NAT64), RFC 6169 (tunneling security), RFC 6269 (address sharing), RFC 6324 (tunnel routing loops), RFC 6333 (DS-Lite), RFC 6334 (AFTR name option), RFC 6583 (ND cache exhaustion), RFC 6877 (464XLAT), RFC 6887 (PCP), RFC 7113 (RA-Guard), RFC 7123 (IPv6 on IPv4 networks), RFC 7596 (lw4o6), RFC 7597 (MAP-E), RFC 7707 (reconnaissance), RFC 7870 (DS-Lite MIB), RFC 8415 (DHCPv6), RFC 8513 (DS-Lite YANG), RFC 9099 (IPv6 operational security).
- Read in the third pass: RFC 4861, 5095, 5722, 6105, 6564, 6888, 6980, 7039, 7050, 7084, 7112, 7359, 7422, 7513, 7526, 7610, 7721, 7739, 7785, 7872, 8021, 8200, 8781, 8880, 8925, 8981, 9098, 9131; draft-ietf-v6ops-claton-16.
- Cited but not re-read: RFC 6620, 7217, 8201 (see §10.8). All at https://www.rfc-editor.org/rfc/rfcNNNN.html
- draft-ietf-v6ops-6mops-12 (IPv6-mostly networks). https://datatracker.ietf.org/doc/html/draft-ietf-v6ops-6mops-12
- draft-ietf-spring-srv6-security-17. https://www.ietf.org/archive/id/draft-ietf-spring-srv6-security-17.html

---

## 12. 2024–2026 Standards, Protocol & Implementation Updates

### 12.1 Key RFCs & Drafts Published or Updated
- **RFC 9915 (Jan 2026, STD 102), DHCPv6 (obsoletes RFC 8415):** Retires temporary addresses (`IA_TA`), Server Unicast, and `UseMulticast` options. Retains Rapid Commit and the §22 threat model: DHCPv6 spoofing remains an insider threat on unsegmented L2 links and requires DHCPv6-Shield (RFC 7610) plus SAVI-DHCP (RFC 7513).
- **RFC 9663 (Oct 2024), DHCPv6-PD per Host (`/64`):** Standardizes delegating a `/64` prefix via `IA_PD` to individual endpoints on large broadcast/enterprise networks (including IPv6-mostly links). Security implication: DHCPv6 pool-exhaustion monitoring and rate limiting must track `IA_PD` delegations in addition to `IA_NA`.
- **RFC 9673 (late 2024), Hop-by-Hop Options Processing:** Updates RFC 8200 so routers explicitly distinguish HbH options they process on the fast path versus skip/drop under policy. Operational measurements through 2024–2026 confirm common hardware parse-buffer limits drop IPv6 extension-header chains longer than **128 bytes** (aligning with RFC 9098).
- **RFC 9463 / RFC 9462 (DNR / DDR, Option 144):** RA Option 144 (`Type=144`, carrying Priority, Lifetime, ADN, optional IPv6 addresses, and SvcParams/ALPN) and DHCPv6 `OPTION_V6_DNR` (144) advertise encrypted DNS resolvers (DoH/DoT/DoQ). Spoofed RAs or rogue DHCPv6 replies can advertise an attacker-controlled ADN or downgrade ALPN; passive monitoring should capture and validate Option 144 alongside RDNSS/DNSSL.
- **RFC 8925 (DHCPv4 Option 108) & IPv6-Mostly Interop:** `V6ONLY_WAIT` (`MIN_V6ONLY_WAIT = 300s`, default `1800s`) signals clients to disable IPv4 when NAT64/CLAT is available. Values `< 300s` indicate malformed/anomalous signaling; huge values (`>= 86400s` / `0xFFFFFFFF`) risk prolonged IPv4 suppression DoS on links lacking working NAT64. Pair with RFC 8781 `PREF64` and RFC 7050/8880 `ipv4only.arpa` cross-checking.
- **Happy Eyeballs v3 (`draft-ietf-happy-happyeyeballs-v3`):** Integrates SVCB/HTTPS DNS resolution, QUIC/TLS racing, and IPv6/NAT64 fallback ordering, sharpening the operational impact of DNS64/PREF64 mismatches and low-MTU PTB blackholes.

### 12.2 Production Transition Service Matrix (2026)

| Service / Stack | Transition Role | Security & Audit Controls |
|---|---|---|
| **Jool 4.1+** | Stateful NAT64 (RFC 6146), SIIT-DC | Per-subscriber BIB/session quotas (RFC 6888), pool sizing, ingress Pref64 filtering |
| **FD.io VPP** | Carrier NAT64, MAP-E/MAP-T, DS-Lite, SRv6 | SRv6 domain-edge ACLs (RFC 8754 §5), PSID/EA binding verification, fragment budgets |
| **ISC Kea 2.6+** | DHCPv4/DHCPv6 provisioning | S46 containers (RFC 7598), DNR Option 144 (RFC 9463), DHCPv4 Opt 108 (RFC 8925), `IA_PD` caps (RFC 9663) |
| **TAYGA** | Userspace stateless SIIT / lab NAT64 | Lacks native stateful RFC 6146 port multiplexing; pair with kernel NAT44/conntrack limits in labs |
| **radvd / Router OS** | RA, PIO, RDNSS, DNSSL, PREF64, DNR | RA-Guard (RFC 6105/7113) with full EH parsing; monitor lifetime-0 withdrawals |
| **Android / Linux `clatd` / NetworkManager** | CLAT & IPv6-mostly host stack | Enforce `MIN_V6ONLY_WAIT`, validate `PREF64` vs `ipv4only.arpa`, prefer RFC 7217/8981 opaque IIDs |
