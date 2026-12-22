"""Human-readable findings report (Markdown or HTML) for a pentest write-up.

A run already emits structured JSON (``output/json.py``) for pipelines; this renders the
same material as a report a tester can paste into an engagement document: per finding, the
RFC root cause, the attacker-observable evidence, the vantage label (so nothing is
overstated), remediation, and the module's honest efficacy/preconditions note.

``runs`` is a list of ``(plugin, result, ctx)`` tuples so one report can cover a multi-module
run. Nothing here sends packets or reaches the network.
"""
from __future__ import annotations

import html
import os

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _targets(ctx) -> str:
    return ", ".join(ctx.targets) if getattr(ctx, "targets", None) else "-"


def _finding_sort_key(finding: dict):
    return _SEV_ORDER.get(str(finding.get("severity", "")).lower(), 5)


def render_markdown(runs: list) -> str:
    """Render ``[(plugin, result, ctx), ...]`` as a Markdown findings report."""
    out: list[str] = ["# ptjanus6 findings report", ""]
    total = sum(len(r.findings) for _, r, _ in runs)
    out.append(f"{len(runs)} module run(s), {total} finding(s).")
    out.append("")

    for plugin, result, ctx in runs:
        out.append(f"## {plugin.name}  (`{plugin.id}`)")
        out.append("")
        out.append(f"- **Category:** {plugin.category}")
        out.append(f"- **Severity (module):** {plugin.severity}")
        out.append(f"- **Mode:** {result.mode.value}")
        out.append(f"- **Interface:** {ctx.interface or '-'}")
        out.append(f"- **Target scope:** {_targets(ctx)}")
        if plugin.rfc_refs:
            out.append(f"- **RFC:** {', '.join(plugin.rfc_refs)}")
        started = result.extra.get("started_at")
        if started:
            out.append(f"- **Started:** {started}  **Ended:** {result.extra.get('ended_at', '-')}")
        out.append(f"- **Packets built / sent:** {result.packets_built} / {result.packets_sent}")
        out.append(f"- **Effect packets observed:** {len(result.evidence)}")
        if plugin.efficacy:
            out.append(f"- **Efficacy / preconditions:** {plugin.efficacy}")
        out.append("")

        if result.findings:
            out.append("### Findings")
            out.append("")
            for f in sorted(result.findings, key=_finding_sort_key):
                title = f.get("title") or f.get("type") or "finding"
                sev = f.get("severity", plugin.severity)
                vant = f.get("vantage", "")
                tag = f" _({vant})_" if vant else ""
                out.append(f"#### {title}: **{sev}**{tag}")
                if f.get("rfc"):
                    out.append(f"- RFC: {f['rfc']}")
                if f.get("detail"):
                    out.append(f"- Detail: {f['detail']}")
                if f.get("evidence"):
                    out.append(f"- Evidence: {f['evidence']}")
                if f.get("remediation"):
                    out.append(f"- Remediation: {f['remediation']}")
                out.append("")
        else:
            out.append("_No attacker-observable effect was captured in this run._")
            out.append("")

        if plugin.remediation():
            out.append("### Remediation")
            out.append("")
            out.append(plugin.remediation())
            out.append("")
        if result.notes:
            out.append("### Notes")
            out.append("")
            out.extend(f"- {n}" for n in result.notes)
            out.append("")
        artifacts = []
        if result.pcap_path:
            artifacts.append(f"built packets: `{result.pcap_path}`")
        if result.evidence_pcap_path:
            artifacts.append(f"observed effect: `{result.evidence_pcap_path}`")
        if artifacts:
            out.append("### Artifacts")
            out.append("")
            out.extend(f"- {a}" for a in artifacts)
            out.append("")

    return "\n".join(out).rstrip() + "\n"


_HTML_STYLE = (
    "body{font:15px/1.5 system-ui,Segoe UI,sans-serif;max-width:60rem;margin:2rem auto;"
    "padding:0 1rem;color:#1a1a1a}h1{border-bottom:2px solid #ccc;padding-bottom:.3rem}"
    "h2{margin-top:2rem;border-bottom:1px solid #eee}"
    ".sev-critical{color:#b10000;font-weight:700}.sev-high{color:#c43b00;font-weight:700}"
    ".sev-medium{color:#a06a00;font-weight:600}.sev-low{color:#217a4b}.sev-info{color:#3a5d82}"
    ".vant{font-size:.8em;color:#555;border:1px solid #ccc;border-radius:3px;padding:0 .35rem}"
    "code{background:#f4f4f4;padding:.1rem .3rem;border-radius:3px}"
    "dl{margin:.3rem 0 1rem}dt{font-weight:600}dd{margin:0 0 .4rem}"
)


def render_html(runs: list) -> str:
    """Render ``[(plugin, result, ctx), ...]`` as a self-contained HTML findings report."""
    def esc(value) -> str:
        return html.escape(str(value))

    total = sum(len(r.findings) for _, r, _ in runs)
    parts = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<title>ptjanus6 findings report</title><style>", _HTML_STYLE, "</style></head><body>",
        "<h1>ptjanus6 findings report</h1>",
        f"<p>{len(runs)} module run(s), {total} finding(s).</p>",
    ]
    for plugin, result, ctx in runs:
        parts.append(f"<h2>{esc(plugin.name)} <code>{esc(plugin.id)}</code></h2><ul>")
        parts.append(
            f"<li><b>Severity (module):</b> "
            f"<span class='sev-{esc(plugin.severity)}'>{esc(plugin.severity)}</span></li>"
        )
        parts.append(f"<li><b>Mode:</b> {esc(result.mode.value)}</li>")
        parts.append(f"<li><b>Interface:</b> {esc(ctx.interface or '-')}</li>")
        parts.append(f"<li><b>Target scope:</b> {esc(_targets(ctx))}</li>")
        if plugin.rfc_refs:
            parts.append(f"<li><b>RFC:</b> {esc(', '.join(plugin.rfc_refs))}</li>")
        parts.append(
            f"<li><b>Packets built / sent:</b> {result.packets_built} / {result.packets_sent}</li>"
        )
        parts.append(f"<li><b>Effect packets observed:</b> {len(result.evidence)}</li>")
        if plugin.efficacy:
            parts.append(f"<li><b>Efficacy / preconditions:</b> {esc(plugin.efficacy)}</li>")
        parts.append("</ul>")

        if result.findings:
            parts.append("<h3>Findings</h3>")
            for f in sorted(result.findings, key=_finding_sort_key):
                title = esc(f.get("title") or f.get("type") or "finding")
                sev = esc(f.get("severity", plugin.severity))
                vant = f.get("vantage", "")
                vtag = f" <span class='vant'>{esc(vant)}</span>" if vant else ""
                parts.append(f"<h4>{title} <span class='sev-{sev}'>{sev}</span>{vtag}</h4><dl>")
                for key in ("rfc", "detail", "evidence", "remediation"):
                    if f.get(key):
                        parts.append(f"<dt>{key.title()}</dt><dd>{esc(f[key])}</dd>")
                parts.append("</dl>")
        else:
            parts.append("<p><i>No attacker-observable effect was captured in this run.</i></p>")

        if plugin.remediation():
            parts.append(f"<h3>Remediation</h3><p>{esc(plugin.remediation())}</p>")
        if result.notes:
            parts.append("<h3>Notes</h3><ul>")
            parts.extend(f"<li>{esc(n)}</li>" for n in result.notes)
            parts.append("</ul>")

    parts.append("</body></html>")
    return "".join(parts)


def write_report(path: str, runs: list, fmt: str = "md") -> str:
    """Render ``runs`` and write to ``path`` (creating parent dirs). Returns the path."""
    text = render_html(runs) if fmt == "html" else render_markdown(runs)
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path
