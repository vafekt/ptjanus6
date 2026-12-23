"""Render a finished campaign as an executive report and a static dashboard.

Two renderers, both pure functions of a :class:`~ptjanus6.campaign.model.CampaignResult`
that never touch the network:

* :func:`render_campaign_markdown` - a write-up for an engagement document;
* :func:`render_campaign_html` - a self-contained dashboard (inline CSS, no scripts, no
  external assets, no dependencies) a tester opens straight in a browser.

The dashboard leads with what matters in a review - the severity rollup, the mechanisms
detected and why, and what the campaign did about them - rather than a raw packet log.
"""
from __future__ import annotations

import html

from ptjanus6.campaign.model import CampaignResult, severity_rollup

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEVERITIES = tuple(_SEV_ORDER)  # severity keys, most-severe-first


def _rated_findings(findings: list[dict]) -> list[dict]:
    """Findings carrying a severity (rated issues), most severe first."""
    rated = [f for f in findings if f.get("severity")]
    return sorted(rated, key=lambda f: _SEV_ORDER.get(str(f.get("severity")).lower(), 5))


def _status(result: CampaignResult) -> str:
    return "ran" if result.mode.sends_packets else "previewed"


def _asset_detail(asset: dict) -> str:
    """The notable attributes of one asset (prefixes / PREF64 / RDNSS / transition tags)."""
    atype = asset.get("type")
    if atype == "router":
        bits = []
        if asset.get("prefixes"):
            bits.append("prefixes " + ", ".join(asset["prefixes"]))
        if asset.get("pref64"):
            bits.append("PREF64 " + ", ".join(asset["pref64"]))
        if asset.get("dns"):
            bits.append("RDNSS " + ", ".join(asset["dns"]))
        return "; ".join(bits)
    if atype in ("dhcp6-server", "dhcp6-client"):
        return ", ".join(asset.get("transition") or [])
    return ""


def _asset_label(asset: dict) -> str:
    atype = asset.get("type", "asset")
    addr = asset.get("address", "?")
    detail = _asset_detail(asset)
    return f"{atype} {addr}" + (f" ({detail})" if detail else "")


# --------------------------------------------------------------------- Markdown
def render_campaign_markdown(result: CampaignResult, *, generated_at: str | None = None) -> str:
    """Render the campaign as a Markdown report."""
    findings = result.all_findings
    rollup = severity_rollup(findings)
    rated = _rated_findings(findings)
    out: list[str] = ["# ptjanus6 campaign report", ""]

    out.append(f"- **Interface:** {result.interface or '-'}")
    out.append(f"- **Mode:** {result.mode.value}")
    out.append(f"- **Target scope:** {', '.join(result.targets) if result.targets else '-'}")
    if generated_at:
        out.append(f"- **Generated:** {generated_at}")
    out.append("")

    out.append("## Executive summary")
    out.append("")
    out.append(
        f"{len(result.detections)} mechanism(s) detected, "
        f"{len(result.selected_modules)} module(s) {_status(result)}, "
        f"{len(result.assets)} asset(s) discovered."
    )
    if rollup:
        out.append("")
        out.append("Findings by severity: "
                   + ", ".join(f"{sev} {n}" for sev, n in rollup.items()) + ".")
    out.append("")

    out.append("## Detected mechanisms")
    out.append("")
    if result.detections:
        out.append("| Mechanism | Confidence | Evidence |")
        out.append("| --- | --- | --- |")
        for det in result.detections:
            reasons = "; ".join(det.reasons) if det.reasons else "-"
            out.append(f"| {det.name} | {det.confidence} | {reasons} |")
    else:
        out.append("_No mechanism detected from recon "
                   "(run live without --dry-run, or supply a capture)._")
    out.append("")

    if result.assets:
        out.append("## Assets discovered")
        out.append("")
        out.extend(f"- {_asset_label(a)}" for a in result.assets)
        out.append("")

    out.append("## Modules")
    out.append("")
    if result.outcomes:
        out.append("| Module | Mechanism | Status | Built / sent | Findings |")
        out.append("| --- | --- | --- | --- | --- |")
        for o in result.outcomes:
            if o.result is not None:
                built = o.result.packets_built
                sent = o.result.packets_sent
                nf = len(o.result.findings or [])
                status = _status(result)
            else:
                built = sent = nf = 0
                status = f"error: {o.error}"
            out.append(f"| {o.module_id} | {o.mechanism} | {status} | {built} / {sent} | {nf} |")
    else:
        out.append("_No module selected._")
    out.append("")

    out.append("## Findings")
    out.append("")
    if rated:
        for f in rated:
            title = f.get("title") or f.get("indicator") or f.get("type") or "finding"
            sev = f.get("severity", "info")
            vant = f.get("vantage", "")
            tag = f" _({vant})_" if vant else ""
            out.append(f"### {title}: **{sev}**{tag}")
            for key in ("rfc", "detail", "evidence", "remediation"):
                if f.get(key):
                    out.append(f"- {key.title()}: {f[key]}")
            out.append("")
    else:
        out.append("_No rated findings in this run._")
        out.append("")

    return "\n".join(out).rstrip() + "\n"


# --------------------------------------------------------------------- HTML dashboard
_HTML_STYLE = """
*{box-sizing:border-box}
body{font:15px/1.55 system-ui,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1a2330}
.wrap{max-width:70rem;margin:0 auto;padding:1.5rem 1.25rem 4rem}
h1{font-size:1.5rem;margin:.2rem 0 .1rem}
h2{font-size:1.05rem;margin:2rem 0 .6rem;padding-bottom:.3rem;border-bottom:1px solid #e3e7ec}
.meta{color:#5b6b7d;font-size:.9rem;margin:.1rem 0 1rem}
.meta code{background:#eef1f4;padding:.05rem .35rem;border-radius:4px}
.tiles{display:flex;flex-wrap:wrap;gap:.6rem;margin:.4rem 0}
.tile{background:#fff;border:1px solid #e3e7ec;border-radius:10px;padding:.7rem .9rem;min-width:7rem}
.tile .n{font-size:1.5rem;font-weight:700;line-height:1}
.tile .l{font-size:.78rem;color:#5b6b7d;text-transform:uppercase;letter-spacing:.03em;margin-top:.2rem}
.card{background:#fff;border:1px solid #e3e7ec;border-radius:10px;padding:.8rem 1rem;margin:.55rem 0}
.badge{display:inline-block;font-size:.72rem;font-weight:700;text-transform:uppercase;
  letter-spacing:.03em;padding:.12rem .5rem;border-radius:999px;color:#fff;background:#5b6b7d}
.b-confirmed{background:#b10000}.b-likely{background:#c4661a}.b-possible{background:#a0820a}
.b-applicable{background:#5b7a99}
.sev-critical{color:#b10000}.sev-high{color:#c43b00}.sev-medium{color:#9a7400}
.sev-low{color:#217a4b}.sev-info{color:#3a5d82}
.sb-critical{background:#b10000}.sb-high{background:#c43b00}.sb-medium{background:#9a7a0a}
.sb-low{background:#217a4b}.sb-info{background:#3a5d82}
.t-critical{border-left:4px solid #b10000}.t-high{border-left:4px solid #c43b00}
.t-medium{border-left:4px solid #caa21a}.t-low{border-left:4px solid #217a4b}
.t-info{border-left:4px solid #3a5d82}
table{border-collapse:collapse;width:100%;font-size:.9rem;background:#fff;border:1px solid #e3e7ec;border-radius:8px;overflow:hidden}
th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid #eef1f4}
th{background:#f0f3f6;font-size:.78rem;text-transform:uppercase;letter-spacing:.03em;color:#5b6b7d}
tr:last-child td{border-bottom:none}
.reasons{color:#44515f;font-size:.86rem;margin:.3rem 0 0}
.mech{font-weight:600}
.note{color:#5b6b7d;font-size:.85rem}
.safety{margin-top:2rem;background:#eef5ee;border:1px solid #cfe3cf;border-radius:10px;
  padding:.7rem 1rem;color:#2c5134;font-size:.9rem}
.err{color:#b10000;font-weight:600}
code{background:#eef1f4;padding:.05rem .35rem;border-radius:4px}
.graph{background:#fff;border:1px solid #e3e7ec;border-radius:10px;padding:.5rem;overflow:auto}
.graph svg{display:block;max-width:100%;height:auto}
.graph .gt{font:600 12px system-ui,sans-serif;fill:#1a2330}
.graph .gs{font:11px ui-monospace,monospace;fill:#5b6b7d}
.graph .edge{stroke:#b9c4cf;stroke-width:1.5}
.legend{color:#5b6b7d;font-size:.82rem;margin:.4rem 0 0}
.legend b{color:#1a2330}
"""


def _esc(value) -> str:
    return html.escape(str(value))


# transition-indicator 'indicator' -> a relay/endpoint role to draw on the map.
_RELAY_ROLES = {
    "proto41-tunnel": "tunnel endpoint",
    "deprecated-6to4": "6to4 relay",
    "teredo-tunnel": "Teredo relay",
    "tsp-tunnel": "tunnel broker",
    "ayiya-tunnel": "tunnel broker",
    "softwire-ip4in6": "B4 / softwire",
    "b4-address-churn": "B4 / softwire",
    "dns64-synthesis": "DNS64",
    "dns64-pref64-mismatch": "DNS64",
    "pcp-third-party": "PCP / CGN",
    "pcp-no-resources": "PCP / CGN",
    "dhcpv4-opt212-6rd": "6rd BR",
    "dhcpv4-opt108-v6only": "DHCPv4 server",
}

_HOST_FILL = "#eef5ff"
_ROUTER_FILL = "#fff2e8"
_DHCP_FILL = "#f1ecfb"
_RELAY_FILL = "#eafaf0"
_HUB_FILL = "#e7eef6"


def _graph_nodes(result: CampaignResult) -> tuple[list[tuple], list[tuple]]:
    """Split the campaign's assets into ``(hosts, infrastructure)`` node tuples.

    Infrastructure holds routers, DHCPv6 servers, and relay/tunnel endpoints inferred
    from ``transition-indicator`` findings (deduped by role + address).
    """
    hosts: list[tuple] = []
    infra: list[tuple] = []
    for a in result.assets:
        atype = a.get("type")
        addr = a.get("address", "?")
        if atype == "host":
            hosts.append(("host", addr, _HOST_FILL))
        elif atype == "router":
            infra.append(("router", addr, _ROUTER_FILL))
        elif atype in ("dhcp6-server", "dhcp6-client"):
            tags = ", ".join(a.get("transition") or [])
            title = "DHCPv6" if atype == "dhcp6-server" else "DHCPv6 client"
            if tags:
                title += f" · {tags}"
            infra.append((title, addr, _DHCP_FILL))

    seen: set[tuple] = set()
    for f in result.recon_findings:
        if f.get("type") != "transition-indicator":
            continue
        role = _RELAY_ROLES.get(f.get("indicator", ""))
        addr = f.get("address")
        if not role or not addr:
            continue
        key = (role, addr)
        if key in seen:
            continue
        seen.add(key)
        infra.append((role, addr, _RELAY_FILL))
    return hosts, infra


def render_asset_graph_svg(result: CampaignResult) -> str:
    """A hub-and-spoke SVG map of the segment: hosts and infrastructure around the link.

    Returns ``""`` when there is nothing to draw (no assets, no inferable relays), so the
    dashboard can omit the section entirely.
    """
    hosts, infra = _graph_nodes(result)
    if not hosts and not infra:
        return ""

    cap = 8
    h_more, i_more = max(0, len(hosts) - cap), max(0, len(infra) - cap)
    hosts, infra = hosts[:cap], infra[:cap]
    if h_more:
        hosts.append((f"+{h_more} more host(s)", "", "#f3f5f7"))
    if i_more:
        infra.append((f"+{i_more} more", "", "#f3f5f7"))

    nw, nh, gap = 196, 34, 14
    rows = max(len(hosts), len(infra), 1)
    width, height = 760, 40 + rows * (nh + gap)
    cx, cy, hubw = width / 2, (40 + rows * (nh + gap)) / 2, 150

    def col_y(count: int, idx: int) -> float:
        total = count * nh + (count - 1) * gap
        return (height - total) / 2 + idx * (nh + gap)

    def node(x: float, y: float, w: float, title: str, sub: str, fill: str) -> str:
        out = (f"<rect x='{x:.0f}' y='{y:.0f}' width='{w:.0f}' height='{nh}' rx='7' "
               f"fill='{fill}' stroke='#c9d2db'/>")
        if sub:
            out += (f"<text x='{x + w / 2:.0f}' y='{y + 14:.0f}' text-anchor='middle' "
                    f"class='gt'>{_esc(title)}</text>"
                    f"<text x='{x + w / 2:.0f}' y='{y + 27:.0f}' text-anchor='middle' "
                    f"class='gs'>{_esc(sub)}</text>")
        else:
            out += (f"<text x='{x + w / 2:.0f}' y='{y + 21:.0f}' text-anchor='middle' "
                    f"class='gt'>{_esc(title)}</text>")
        return out

    parts = [f"<svg viewBox='0 0 {width} {height:.0f}' role='img' "
             "aria-label='campaign asset map' xmlns='http://www.w3.org/2000/svg'>"]
    # edges first so nodes draw over them
    for i in range(len(hosts)):
        y = col_y(len(hosts), i) + nh / 2
        parts.append(f"<line class='edge' x1='{20 + nw}' y1='{y:.0f}' "
                     f"x2='{cx - hubw / 2:.0f}' y2='{cy:.0f}'/>")
    for i in range(len(infra)):
        y = col_y(len(infra), i) + nh / 2
        parts.append(f"<line class='edge' x1='{width - 20 - nw}' y1='{y:.0f}' "
                     f"x2='{cx + hubw / 2:.0f}' y2='{cy:.0f}'/>")
    for i, (title, sub, fill) in enumerate(hosts):
        parts.append(node(20, col_y(len(hosts), i), nw, title, sub, fill))
    for i, (title, sub, fill) in enumerate(infra):
        parts.append(node(width - 20 - nw, col_y(len(infra), i), nw, title, sub, fill))
    hub_sub = result.targets[0] if result.targets else ""
    parts.append(node(cx - hubw / 2, cy - nh / 2, hubw, "IPv6 segment", hub_sub, _HUB_FILL))
    parts.append("</svg>")
    return "".join(parts)


def render_campaign_html(result: CampaignResult, *, generated_at: str | None = None) -> str:
    """Render the campaign as a self-contained static HTML dashboard."""
    findings = result.all_findings
    rollup = severity_rollup(findings)
    rated = _rated_findings(findings)
    status = _status(result)

    p: list[str] = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>ptjanus6 campaign dashboard</title><style>", _HTML_STYLE,
        "</style></head><body><div class='wrap'>",
        "<h1>ptjanus6 campaign dashboard</h1>",
    ]
    meta = [
        f"interface <code>{_esc(result.interface or '-')}</code>",
        f"mode <code>{_esc(result.mode.value)}</code>",
        f"scope <code>{_esc(', '.join(result.targets) if result.targets else '-')}</code>",
    ]
    if generated_at:
        meta.append(f"generated <code>{_esc(generated_at)}</code>")
    p.append(f"<div class='meta'>{' &nbsp;·&nbsp; '.join(meta)}</div>")

    # --- stat tiles: scope of the run, then severity rollup
    p.append("<div class='tiles'>")
    p.append(f"<div class='tile'><div class='n'>{len(result.detections)}</div>"
             "<div class='l'>mechanisms</div></div>")
    p.append(f"<div class='tile'><div class='n'>{len(result.selected_modules)}</div>"
             f"<div class='l'>modules {status}</div></div>")
    p.append(f"<div class='tile'><div class='n'>{len(result.assets)}</div>"
             "<div class='l'>assets</div></div>")
    for sev in _SEVERITIES:
        n = rollup.get(sev, 0)
        if n:
            p.append(f"<div class='tile'><div class='n sev-{sev}'>{n}</div>"
                     f"<div class='l'>{sev}</div></div>")
    p.append("</div>")

    # --- detected mechanisms
    p.append("<h2>Detected mechanisms</h2>")
    if result.detections:
        for det in result.detections:
            reasons = "".join(f"<div class='reasons'>• {_esc(r)}</div>" for r in det.reasons)
            p.append(
                f"<div class='card'><span class='mech'>{_esc(det.name)}</span> "
                f"<span class='badge b-{_esc(det.confidence)}'>{_esc(det.confidence)}</span>"
                f"{reasons}</div>"
            )
    else:
        p.append("<p class='note'>No mechanism detected from recon "
                 "(run live without <code>--dry-run</code>, or supply a capture).</p>")

    # --- assets
    if result.assets:
        p.append("<h2>Assets discovered</h2><table><tr><th>Type</th><th>Address</th>"
                 "<th>Details</th></tr>")
        for a in result.assets:
            atype = _esc(a.get("type", "asset"))
            addr = _esc(a.get("address", "?"))
            detail = _esc(_asset_detail(a))
            p.append(f"<tr><td>{atype}</td><td><code>{addr}</code></td><td>{detail}</td></tr>")
        p.append("</table>")

    # --- network map
    graph = render_asset_graph_svg(result)
    if graph:
        p.append("<h2>Network map</h2>")
        p.append(f"<div class='graph'>{graph}</div>")
        p.append("<div class='legend'>Hosts (left) and infrastructure / relays (right) around "
                 "the <b>IPv6 segment</b>. Relay and tunnel endpoints are inferred from the "
                 "transition indicators seen in recon.</div>")

    # --- modules
    p.append("<h2>Modules</h2>")
    if result.outcomes:
        p.append("<table><tr><th>Module</th><th>Mechanism</th><th>Status</th>"
                 "<th>Built / sent</th><th>Findings</th></tr>")
        for o in result.outcomes:
            if o.result is not None:
                built, sent = o.result.packets_built, o.result.packets_sent
                nf = len(o.result.findings or [])
                st = status
            else:
                built = sent = nf = 0
                st = f"<span class='err'>error: {_esc(o.error)}</span>"
            p.append(
                f"<tr><td><code>{_esc(o.module_id)}</code></td><td>{_esc(o.mechanism)}</td>"
                f"<td>{st}</td><td>{built} / {sent}</td><td>{nf}</td></tr>"
            )
        p.append("</table>")
    else:
        p.append("<p class='note'>No module selected.</p>")

    # --- findings
    p.append("<h2>Findings</h2>")
    if rated:
        for f in rated:
            sev = str(f.get("severity", "info")).lower()
            title = _esc(f.get("title") or f.get("indicator") or f.get("type") or "finding")
            vant = f.get("vantage", "")
            vtag = f" <span class='note'>({_esc(vant)})</span>" if vant else ""
            p.append(f"<div class='card t-{_esc(sev)}'><b class='sev-{_esc(sev)}'>{title}</b> "
                     f"<span class='badge sb-{_esc(sev)}'>{_esc(sev)}</span>{vtag}")
            for key in ("rfc", "detail", "evidence", "remediation"):
                if f.get(key):
                    p.append(f"<div class='reasons'><b>{key.title()}:</b> {_esc(f[key])}</div>")
            p.append("</div>")
    else:
        p.append("<p class='note'>No rated findings in this run.</p>")

    p.append(
        "<div class='safety'>Reversibility: the campaign reuses the engine's kill-switch, "
        "so injected state (rogue routes, poisoned caches, forwarding changes) is reverted "
        "on exit or interrupt. Pass <code>--dry-run</code> for a no-send preview that builds "
        "packets without putting them on the wire.</div>"
    )
    p.append("</div></body></html>")
    return "".join(p)


def write_campaign_report(path: str, result: CampaignResult, fmt: str = "html",
                          *, generated_at: str | None = None) -> str:
    """Render ``result`` and write it to ``path`` (creating parent dirs). Returns the path."""
    import os

    text = (render_campaign_html(result, generated_at=generated_at) if fmt == "html"
            else render_campaign_markdown(result, generated_at=generated_at))
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


__all__ = ["render_campaign_markdown", "render_campaign_html", "render_asset_graph_svg", "write_campaign_report"]
