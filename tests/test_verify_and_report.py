"""Tests for the P0 verify-phase engine hook and the Markdown/HTML findings report.

None of these send packets: the observer sniffer is monkeypatched, so the suite stays
safe to run anywhere (Layer 1).
"""
from __future__ import annotations

from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackPlugin, AttackResult, RunMode
from ptjanus6.output import report as report_out


class _VerifyDummy(AttackPlugin):
    """A proactive module that opts into the verify phase, for engine tests."""

    id = "dummy-verify"
    name = "Dummy verify module"
    category = "test"
    dangerous = False
    requires_root = False
    efficacy = "test module"

    def build(self, ctx):
        return [b"p1", b"p2"]

    def verify_filter(self, ctx):
        return "ip6 proto 4"

    def verify(self, ctx, observed):
        if not observed:
            return []
        return [{
            "type": "dummy", "title": "observed effect", "severity": "high",
            "vantage": "observable", "rfc": "RFC 0000", "detail": "d", "evidence": "e",
        }]


def _attack_ctx(**kw):
    base = dict(interface="lo", mode=RunMode.ATTACK, authorized=True,
                targets=["2001:db8::/32"], verify_window=0.01)
    base.update(kw)
    return AttackContext(**base)


# ---------------------------------------------------------------- engine: verify phase

def test_dryrun_never_runs_verify(monkeypatch):
    import scapy.sendrecv as ss

    def _boom(*a, **k):
        raise AssertionError("verify sniffer must not start in dry-run")

    monkeypatch.setattr(ss, "AsyncSniffer", _boom, raising=True)
    result = _VerifyDummy().run(_attack_ctx(mode=RunMode.DRYRUN))
    assert result.evidence == []
    assert result.findings == []


def test_verify_disabled_when_window_zero(monkeypatch):
    import scapy.sendrecv as ss
    import ptjanus6.core.plugin as plugmod
    import ptjanus6.core.wire as wiremod

    def _boom(*a, **k):
        raise AssertionError("observer must not start when verify_window == 0")

    monkeypatch.setattr(ss, "AsyncSniffer", _boom, raising=True)
    monkeypatch.setattr(wiremod, "sendp_l2", lambda *a, **k: None, raising=True)
    monkeypatch.setattr(plugmod.time, "sleep", lambda *a, **k: None, raising=True)
    result = _VerifyDummy().run(_attack_ctx(verify_window=0.0))
    assert result.evidence == []
    assert result.findings == []


def test_verify_phase_wires_evidence_to_findings(monkeypatch):
    fake_pkts = [b"softwire-1", b"softwire-2", b"softwire-3"]

    class _FakeSniffer:
        def __init__(self, *a, **k):
            pass

        def start(self):
            pass

        def stop(self):
            return list(fake_pkts)

    import scapy.sendrecv as ss
    import ptjanus6.core.plugin as plugmod
    import ptjanus6.core.wire as wiremod

    monkeypatch.setattr(ss, "AsyncSniffer", _FakeSniffer, raising=True)
    monkeypatch.setattr(wiremod, "sendp_l2", lambda *a, **k: None, raising=True)
    monkeypatch.setattr(plugmod.time, "sleep", lambda *a, **k: None, raising=True)

    result = _VerifyDummy().run(_attack_ctx())
    assert result.packets_sent == 2
    assert len(result.evidence) == 3
    assert any(f["title"] == "observed effect" for f in result.findings)
    assert any(f["vantage"] == "observable" for f in result.findings)


def test_observer_failure_is_non_fatal(monkeypatch):
    import scapy.sendrecv as ss
    import ptjanus6.core.plugin as plugmod
    import ptjanus6.core.wire as wiremod

    class _BadSniffer:
        def __init__(self, *a, **k):
            raise OSError("no permission to sniff")

    monkeypatch.setattr(ss, "AsyncSniffer", _BadSniffer, raising=True)
    monkeypatch.setattr(wiremod, "sendp_l2", lambda *a, **k: None, raising=True)
    monkeypatch.setattr(plugmod.time, "sleep", lambda *a, **k: None, raising=True)
    # The attack must still complete and send, even if the observer cannot start.
    result = _VerifyDummy().run(_attack_ctx())
    assert result.packets_sent == 2
    assert any("could not start observer" in n for n in result.notes)


# ---------------------------------------------------------------- dslite module verify

def test_aftr_name_spoof_verify_builds_finding():
    from scapy.layers.inet import IP, TCP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import Ether

    from ptjanus6.plugins.dslite.aftr_name_spoof import DSLiteAFTRNameSpoof

    pkts = [
        Ether() / IPv6(src="2001:db8:a::2", dst="2001:db8:a::1")
        / IP(src="192.168.1.100", dst="203.0.113.1") / TCP(),
        Ether() / IPv6(src="2001:db8:a::2", dst="2001:db8:a::1")
        / IP(src="192.168.1.100", dst="8.8.8.8"),
    ]
    findings = DSLiteAFTRNameSpoof().verify(AttackContext(interface="eth1"), pkts)
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "high" and f["vantage"] == "observable"
    assert "6334" in f["rfc"]
    assert "2001:db8:a::2" in f["detail"]
    assert f["remediation"]


def test_aftr_name_spoof_verify_empty():
    from ptjanus6.plugins.dslite.aftr_name_spoof import DSLiteAFTRNameSpoof
    assert DSLiteAFTRNameSpoof().verify(AttackContext(interface="eth1"), []) == []


def test_aftr_name_spoof_verify_filter_is_softwire():
    from ptjanus6.plugins.dslite.aftr_name_spoof import DSLiteAFTRNameSpoof
    assert DSLiteAFTRNameSpoof().verify_filter(AttackContext(interface="eth1")) == "ip6 proto 4"


# ---------------------------------------------------------------- report rendering

def _one_run_with_finding():
    plugin = _VerifyDummy()
    result = AttackResult(plugin_id=plugin.id, mode=RunMode.ATTACK,
                          packets_built=2, packets_sent=2)
    result.evidence = [b"x"]
    result.findings = [{
        "type": "dummy", "title": "B4 re-homed", "severity": "high", "vantage": "observable",
        "rfc": "RFC 6334", "detail": "victim 2001:db8::2 re-homed", "evidence": "3 pkts",
        "remediation": "deploy DHCPv6-Shield",
    }]
    ctx = AttackContext(interface="eth1", mode=RunMode.ATTACK, targets=["2001:db8::/32"])
    return (plugin, result, ctx)


def test_report_markdown_contains_finding():
    md = report_out.render_markdown([_one_run_with_finding()])
    assert "# ptjanus6 findings report" in md
    assert "B4 re-homed" in md
    assert "observable" in md
    assert "RFC 6334" in md


def test_report_markdown_no_findings_is_honest():
    plugin = _VerifyDummy()
    result = AttackResult(plugin_id=plugin.id, mode=RunMode.ATTACK, packets_sent=1)
    ctx = AttackContext(interface="eth1", mode=RunMode.ATTACK)
    md = report_out.render_markdown([(plugin, result, ctx)])
    assert "No attacker-observable effect" in md


def test_report_html_escaped_and_rendered():
    plugin, result, ctx = _one_run_with_finding()
    result.findings[0]["detail"] = "victim <script> & co"
    html_doc = report_out.render_html([(plugin, result, ctx)])
    assert "<h1>ptjanus6 findings report</h1>" in html_doc
    assert "&lt;script&gt;" in html_doc
    assert "victim <script>" not in html_doc


def test_write_report_writes_file(tmp_path):
    p_md = tmp_path / "r.md"
    report_out.write_report(str(p_md), [_one_run_with_finding()], "md")
    assert p_md.exists() and "B4 re-homed" in p_md.read_text()
    p_html = tmp_path / "r.html"
    report_out.write_report(str(p_html), [_one_run_with_finding()], "html")
    assert p_html.exists() and "findings report" in p_html.read_text()


# ---------------------------------------------------------------- CLI surface

def test_cli_exposes_verify_window_and_report():
    from ptjanus6.core.registry import load_registry
    from ptjanus6.main import build_parser

    parser = build_parser(load_registry())
    ns = parser.parse_args([
        "dslite", "aftr-name-spoof", "-i", "eth1", "--attack", "--i-am-authorized",
        "--target", "2001:db8::/32", "--verify-window", "2", "--report", "md",
    ])
    assert ns.verify_window == 2.0
    assert ns.report == "md"


def test_cli_verify_window_default_is_five():
    from ptjanus6.core.registry import load_registry
    from ptjanus6.main import build_parser

    parser = build_parser(load_registry())
    ns = parser.parse_args(["dslite", "aftr-name-spoof", "-i", "eth1"])
    assert ns.verify_window == 5.0
    assert ns.report is None
