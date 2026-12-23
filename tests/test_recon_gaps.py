"""Correctness + safety tests for the recon coverage-gap module (IPv4/IPv6 policy-parity).

Active-recon module: build() emits a TCP SYN to each port over BOTH families, analyze()
classifies responses (SYN-ACK=open, RST=closed, silence=filtered) and reports per-port
parity gaps. Every run here is dry-run (``spy_send`` proves ``.total == 0``).
"""
from __future__ import annotations

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import RunMode
from ptjanus6.plugins.recon.policy_parity import SPORT_BASE, PolicyParityAudit

SRC_MAC = "02:aa:bb:cc:dd:ee"
T4, T6 = "192.0.2.80", "2001:db8::80"
V4SRC, V6SRC = "192.0.2.9", "2001:db8::9"
RMAC = dict(src="02:00:00:00:00:80", dst=SRC_MAC)
DEFAULT_PORTS = [22, 80, 443]


def _eph(port, ports=DEFAULT_PORTS):
    # the ephemeral source port build() probes a given service port from (enumerate order)
    return SPORT_BASE + ports.index(port)


def _opts(plugin, **over):
    o = {x.name: x.default for x in plugin.options()}
    o.update(over)
    return o


def _ctx(plugin=None, *, mode=RunMode.DRYRUN, opts=None, **kw):
    kw.setdefault("interface", "lo")
    kw.setdefault("src_mac", SRC_MAC)
    kw.setdefault("src_ip", V6SRC)
    if opts is None:
        opts = _opts(plugin) if plugin is not None else {}
    return AttackContext(mode=mode, opts=opts, **kw)


def _wire(pkt):
    return Ether(bytes(pkt))


def _r4(port, flags, ports=DEFAULT_PORTS, src=T4):
    # a realistic reply: FROM the target's service port, TO our probe's ephemeral port
    return _wire(Ether(**RMAC) / IP(src=src, dst=V4SRC)
                 / TCP(sport=port, dport=_eph(port, ports), flags=flags))


def _r6(port, flags, ports=DEFAULT_PORTS, src=T6):
    return _wire(Ether(**RMAC) / IPv6(src=src, dst=V6SRC)
                 / TCP(sport=port, dport=_eph(port, ports), flags=flags))


def _audit(ports="22,80,443", responses=()):
    plugin = PolicyParityAudit()
    ctx = _ctx(plugin, opts=_opts(plugin, ports=ports))
    return plugin.analyze(ctx, list(responses))


# ============================================================= build (the probe)

def test_parity_builds_v4_and_v6_syn_per_port():
    plugin = PolicyParityAudit()
    frames = [_wire(f) for f in plugin.build(_ctx(plugin, opts=_opts(plugin, ports="22,443")))]
    assert len(frames) == 4                                   # 2 ports x 2 families
    v4 = [f for f in frames if f.haslayer(IP) and not f.haslayer(IPv6)]
    v6 = [f for f in frames if f.haslayer(IPv6)]
    assert len(v4) == 2 and len(v6) == 2
    for f in v4:
        assert f[IP].src == V4SRC and f[IP].dst == T4 and f[TCP].flags == "S"
    for f in v6:
        assert f[IPv6].src == V6SRC and f[IPv6].dst == T6 and f[TCP].flags == "S"
    # same set of destination ports probed on both families
    assert {f[TCP].dport for f in v4} == {f[TCP].dport for f in v6} == {22, 443}


# ============================================================= analyze

def test_parity_flags_ipv6_backdoor_high():
    # 443 closed on v4, open on v6 -> IPv6 back door (high)
    findings = _audit(responses=[_r4(443, "RA"), _r6(443, "SA")])
    gap = [f for f in findings if "443" in f["title"]]
    assert len(gap) == 1
    assert gap[0]["severity"] == "high" and "back door" in gap[0]["title"]
    assert gap[0]["evidence"] == "TCP/443: v4=closed, v6=open"


def test_parity_equal_and_both_filtered_not_flagged():
    # 22 open on both; 80 silent on both (filtered) -> neither is a gap
    findings = _audit(responses=[_r4(22, "SA"), _r6(22, "SA")])
    assert findings == []


def test_parity_v4_open_v6_filtered_is_medium_gap():
    # reverse asymmetry (v4 open, v6 filtered): a gap, but not an IPv6 back door -> medium
    findings = _audit(responses=[_r4(22, "SA")])          # no v6 response for 22 => filtered
    gap = [f for f in findings if "22:" in f["title"] or "TCP/22" in f["title"]]
    assert len(gap) == 1
    assert gap[0]["severity"] == "medium" and "back door" not in gap[0]["title"]
    assert gap[0]["evidence"] == "TCP/22: v4=open, v6=filtered"


def test_parity_ignores_unrelated_traffic_on_probed_ports():
    plugin = PolicyParityAudit()
    ctx = _ctx(plugin, opts=_opts(plugin, ports="22,80,443"))
    # unrelated TCP that merely shares a probed service port (443) but is NOT from the
    # audited target -> must be ignored, not fabricated into a (high) IPv6 back-door finding.
    stray6 = _wire(Ether(**RMAC) / IPv6(src="2001:db8:dead::1", dst=V6SRC)
                   / TCP(sport=443, dport=_eph(443), flags="SA"))
    stray4 = _wire(Ether(**RMAC) / IP(src="203.0.113.7", dst=V4SRC)
                   / TCP(sport=443, dport=_eph(443), flags="SA"))
    assert plugin.analyze(ctx, [stray6, stray4]) == []


def test_parity_ignores_response_to_wrong_ephemeral_port():
    plugin = PolicyParityAudit()
    ctx = _ctx(plugin, opts=_opts(plugin, ports="22,80,443"))
    # genuinely from the target on 443, but addressed to a port we never probed from:
    # not our probe's reply -> ignored.
    other = _wire(Ether(**RMAC) / IPv6(src=T6, dst=V6SRC)
                  / TCP(sport=443, dport=SPORT_BASE + 99, flags="SA"))
    assert plugin.analyze(ctx, [other]) == []


def test_parity_unprobed_family_out_of_scope_is_not_a_backdoor():
    plugin = PolicyParityAudit()
    # --target scope covers only IPv6; the IPv4 target is out of scope, so the engine's
    # send lock drops every IPv4 SYN. A v6-open port must NOT be reported as a false
    # 'IPv6 back door' - the module flags the audit as incomplete (info) instead.
    ctx = _ctx(plugin, mode=RunMode.ATTACK, targets=["2001:db8::/64"],
               opts=_opts(plugin, ports="22,80,443"))
    findings = plugin.analyze(ctx, [_r6(443, "SA")])
    assert len(findings) == 1
    assert findings[0]["type"] == "policy-parity-incomplete"
    assert findings[0]["severity"] == "info"
    assert not any("back door" in f.get("title", "") for f in findings)


def test_parity_both_families_in_scope_still_flags_real_backdoor():
    plugin = PolicyParityAudit()
    # scope covers both families -> normal assessment; a genuine v4-closed/v6-open gap
    # is still reported as a high-severity back door.
    ctx = _ctx(plugin, mode=RunMode.ATTACK, targets=["192.0.2.0/24", "2001:db8::/64"],
               opts=_opts(plugin, ports="22,80,443"))
    findings = plugin.analyze(ctx, [_r4(443, "RA"), _r6(443, "SA")])
    gap = [f for f in findings if "443" in f.get("title", "")]
    assert len(gap) == 1 and gap[0]["severity"] == "high" and "back door" in gap[0]["title"]


def test_parity_dryrun_sends_nothing(spy_send):
    plugin = PolicyParityAudit()
    result = plugin.run(_ctx(plugin))
    assert result.packets_sent == 0
    assert result.packets_built == 6                          # 3 ports x 2 families
    for pkt in result.packets:
        bytes(pkt)
    assert spy_send.total == 0


def test_parity_has_remediation():
    assert PolicyParityAudit().remediation()
