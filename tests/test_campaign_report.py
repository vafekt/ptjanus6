"""Campaign C5 / D1: the executive report (Markdown) and the static HTML dashboard.

Pure rendering of a CampaignResult. The HTML must be self-contained: no external asset
references and no scripts (a tester opens it straight from disk).
"""
from __future__ import annotations

from ptjanus6.campaign import (
    CampaignResult,
    Detection,
    ModuleOutcome,
    render_asset_graph_svg,
    render_campaign_html,
    render_campaign_markdown,
    write_campaign_report,
)
from ptjanus6.core.plugin import AttackResult, RunMode


def _result(mode=RunMode.DRYRUN):
    router = {"type": "router", "address": "fe80::1", "prefixes": ["2001:db8::/64"],
              "dns": ["2001:db8::53"], "pref64": ["64:ff9b::/96"]}
    indicator = {"type": "transition-indicator", "indicator": "proto41-tunnel",
                 "severity": "info", "address": "203.0.113.9",
                 "detail": "IPv6-in-IPv4 protocol-41 packet", "rfc": "RFC 4213"}
    nat_result = AttackResult(
        plugin_id="nat64-pref64-rogue", mode=mode, packets_built=2, packets_sent=0,
        findings=[{"severity": "high", "title": "rogue PREF64 accepted",
                   "vantage": "observable", "rfc": "RFC 8781",
                   "detail": "victim used attacker PREF64", "remediation": "pin PREF64"}],
    )
    return CampaignResult(
        interface="eth0", mode=mode, targets=["2001:db8::/64"],
        recon_findings=[router, indicator],
        detections=[
            Detection("nat64", "NAT64 / DNS64", "confirmed",
                      ["RA PREF64 option advertises NAT64 prefix 64:ff9b::/96"]),
            Detection("tunnels", "IPv6 transition tunnels", "confirmed",
                      ["IPv6-in-IPv4 protocol-41 packet"]),
            Detection("nd", "Neighbor Discovery / Router Advertisement", "applicable",
                      ["IPv6 segment is live (ambient link-layer attack surface)"]),
        ],
        selected_modules=["nat64-pref64-rogue", "tunnels-proto41-inject"],
        outcomes=[
            ModuleOutcome("nat64-pref64-rogue", "nat64", ran=True, result=nat_result),
            ModuleOutcome("tunnels-proto41-inject", "tunnels", ran=False,
                          error="interface down"),
        ],
    )


# --------------------------------------------------------------------- markdown
def test_markdown_has_summary_mechanisms_and_findings():
    md = render_campaign_markdown(_result(), generated_at="2026-12-22 21:30:00")
    assert "# ptjanus6 campaign report" in md
    assert "3 mechanism(s) detected" in md
    assert "high 1" in md                               # severity rollup
    assert "NAT64 / DNS64" in md and "confirmed" in md
    assert "rogue PREF64 accepted" in md                # the rated module finding
    assert "2001:db8::/64" in md                        # target scope + router prefix
    assert "error: interface down" in md                # failed module surfaced honestly


def test_markdown_handles_empty_campaign():
    empty = CampaignResult(interface="eth0", mode=RunMode.DRYRUN)
    md = render_campaign_markdown(empty)
    assert "No mechanism detected" in md
    assert "No rated findings" in md


# --------------------------------------------------------------------- html dashboard
def test_html_is_self_contained_and_scriptless():
    doc = render_campaign_html(_result(), generated_at="2026-12-22 21:30:00")
    assert doc.startswith("<!doctype html>")
    assert "</html>" in doc
    # self-contained: no scripts, no external asset fetches. The SVG xmlns URI is a
    # namespace declaration, not a network fetch, so exclude it before checking.
    assert "<script" not in doc.lower()
    assert "src=" not in doc and "@import" not in doc
    external = doc.replace("http://www.w3.org/2000/svg", "")
    assert "http://" not in external and "https://" not in external


def test_html_shows_rollup_mechanisms_assets_and_findings():
    doc = render_campaign_html(_result())
    assert "ptjanus6 campaign dashboard" in doc
    assert "mechanisms" in doc and "assets" in doc
    assert "b-confirmed" in doc                          # confidence badge class
    assert "64:ff9b::/96" in doc                         # PREF64 in the asset detail
    assert "rogue PREF64 accepted" in doc
    assert "sev-high" in doc                             # severity styling
    assert "error: interface down" in doc


def test_html_escapes_untrusted_finding_text():
    bad = CampaignResult(
        interface="eth0", mode=RunMode.DRYRUN,
        recon_findings=[{"severity": "high", "title": "<script>alert(1)</script>",
                         "detail": "a & b <b>x</b>"}],
    )
    doc = render_campaign_html(bad)
    assert "<script>alert(1)</script>" not in doc        # raw tag must not pass through
    assert "&lt;script&gt;" in doc
    assert "a &amp; b" in doc


# --------------------------------------------------------------------- asset graph (D2)
def _graph_result():
    return CampaignResult(
        interface="eth0", mode=RunMode.DRYRUN, targets=["2001:db8:a::/64"],
        recon_findings=[
            {"type": "router", "address": "fe80::1", "prefixes": ["2001:db8:a::/64"],
             "pref64": ["64:ff9b::/96"]},
            {"type": "dhcp6-server", "address": "2001:db8:a::53", "transition": ["aftr-name"]},
            {"type": "host", "address": "2001:db8:a::1000"},
            {"type": "host", "address": "2001:db8:a::1001"},
            {"type": "transition-indicator", "indicator": "proto41-tunnel", "severity": "info",
             "address": "203.0.113.9", "detail": "proto-41"},
        ],
    )


def test_asset_graph_svg_has_nodes_and_edges():
    svg = render_asset_graph_svg(_graph_result())
    assert svg.startswith("<svg") and svg.endswith("</svg>")
    assert "IPv6 segment" in svg                        # the hub
    assert "2001:db8:a::1000" in svg                    # a host node
    assert "203.0.113.9" in svg and "tunnel endpoint" in svg   # a relay inferred from an indicator
    assert svg.count("<line") >= 4                      # host+host + router + dhcp6 + relay spokes
    assert "<script" not in svg.lower()


def test_asset_graph_empty_without_assets():
    empty = CampaignResult(interface="eth0", mode=RunMode.DRYRUN)
    assert render_asset_graph_svg(empty) == ""


def test_asset_graph_caps_large_host_lists():
    hosts = [{"type": "host", "address": f"2001:db8:a::{i}"} for i in range(1, 21)]
    res = CampaignResult(interface="eth0", mode=RunMode.DRYRUN, recon_findings=hosts)
    svg = render_asset_graph_svg(res)
    assert "more host(s)" in svg                         # overflow is summarized, not drawn in full


def test_dashboard_embeds_network_map_when_assets_present():
    doc = render_campaign_html(_graph_result())
    assert "Network map" in doc
    assert "<svg" in doc and "class='graph'" in doc


def test_write_campaign_report_writes_file(tmp_path):
    out = tmp_path / "dash.html"
    path = write_campaign_report(str(out), _result(), "html")
    assert path == str(out)
    text = out.read_text(encoding="utf-8")
    assert text.startswith("<!doctype html>")

    md_out = tmp_path / "report.md"
    write_campaign_report(str(md_out), _result(), "md")
    assert md_out.read_text(encoding="utf-8").startswith("# ptjanus6 campaign report")
