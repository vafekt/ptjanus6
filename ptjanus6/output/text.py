"""Human-friendly terminal output, aligned with Penterep ``ptnetinspector`` v0.2.3."""
from __future__ import annotations

import shutil
import textwrap
from typing import TYPE_CHECKING

from ptlibs import ptprinthelper

from ptjanus6.core.plugin import AttackPlugin, AttackResult, RunMode
from ptjanus6.core.registry import CoverageRow

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ptjanus6.core.context import AttackContext

ORANGE_BOLD = "\033[1;38;5;208m"
GREY = "\033[90m"
END = "\033[0m"

_LOGO_SHOWN = False


def reset_logo_state() -> None:
    """Reset the per-invocation banner guard (called at CLI entrypoint start)."""
    global _LOGO_SHOWN
    _LOGO_SHOWN = False


def terminal_width(default: int = 100) -> int:
    """Return current terminal width with a safe fallback."""
    return shutil.get_terminal_size(fallback=(default, 24)).columns


def print_banner_fitting_width(scriptname: str, version: str, banner=None) -> None:
    """Print the ASCII banner, or a compact title when terminal width < 64 columns."""
    if terminal_width() >= 64:
        (banner or ptprinthelper.print_banner)(scriptname, version)
    else:
        ptprinthelper.ptprint(f"{scriptname} v{version}", "TEXT", condition=True)
        ptprinthelper.ptprint("https://www.penterep.com", condition=True)
        ptprinthelper.ptprint("", condition=True)


def print_help_sections(sections: list, scriptname: str, version: str) -> None:
    """Invoke ``ptprinthelper.help_print`` using the width-aware banner."""
    original_banner = ptprinthelper.print_banner
    ptprinthelper.print_banner = (
        lambda *a, **k: print_banner_fitting_width(scriptname, version, original_banner)
    )
    try:
        ptprinthelper.help_print(sections, scriptname, version)
    finally:
        ptprinthelper.print_banner = original_banner


def display_logo(
    scriptname: str,
    version: str,
    *,
    json_output: bool = False,
    more_detail: bool = False,
    less_detail: bool = False,
) -> None:
    """Display the Penterep banner once unless ``-j`` is used alone."""
    global _LOGO_SHOWN
    if _LOGO_SHOWN:
        return
    if not json_output or more_detail or less_detail:
        print_banner_fitting_width(scriptname, version)
        _LOGO_SHOWN = True


def p(text: str = "", bullet: str = "TEXT", *, condition: bool = True, indent: int = 0,
      above: bool = False) -> None:
    ptprinthelper.ptprint(text, bullet, condition=condition, indent=indent, newline_above=above)


def print_box(title: str, *, condition: bool = True) -> None:
    """Print a highlighted section heading matching ``ptnetinspector``'s ``Non_json.print_box``."""
    if condition:
        ptprinthelper.ptprint(f"{ORANGE_BOLD}[*] {title}{END}", condition=True, newline_above=True)


def _grid_table(
    rows: list[list[str]],
    headers: list[str],
    *,
    indent: int = 4,
    colalign: tuple[str, ...] | None = None,
    maxcolwidths: list[int | None] | None = None,
) -> None:
    """Render a bordered ``grid`` table with ``disable_numparse=True`` (v0.2.3 convention)."""
    if not rows:
        return
    try:
        from tabulate import tabulate
    except Exception:
        for row in rows:
            p(" | ".join(str(c) for c in row), "TEXT", indent=indent)
        return
    kwargs: dict = {"headers": headers, "tablefmt": "grid", "disable_numparse": True}
    if colalign is not None:
        kwargs["colalign"] = colalign
    if maxcolwidths is not None:
        kwargs["maxcolwidths"] = maxcolwidths
    for line in tabulate(rows, **kwargs).splitlines():
        p(line, "TEXT", indent=indent)


def _print_kv_rows(
    rows: list[tuple[str, str]],
    *,
    bullet: str = "INFO",
    indent: int = 4,
    min_width: int = 20,
) -> None:
    """Render aligned ``Label:   Value`` rows so all values start at one column."""
    if not rows:
        return
    width = max(min_width, max(len(label) + 1 for label, _ in rows))
    for label, value in rows:
        p(f"{label + ':':<{width}} {value}", bullet, indent=indent)


def _align_help_sections(
    section_rows_list: list[list[tuple[str, str, str]]],
    *,
    wrap_col2: bool = True,
) -> list[list[list[str]]]:
    """Pad col 0 and col 1 uniformly across multiple help sections and wrap col 2."""
    all_rows = [row for section in section_rows_list for row in section]
    w0 = max((len(r[0]) for r in all_rows), default=0)
    w1 = max((len(r[1]) for r in all_rows), default=0)
    prefix_w = 3 + w0 + 2 + (w1 + 2 if w1 else 0)
    desc_w = max(40, terminal_width() - prefix_w)

    aligned_sections: list[list[list[str]]] = []
    for section in section_rows_list:
        lines: list[list[str]] = []
        for c0, c1, c2 in section:
            chunks = (
                textwrap.wrap(c2, width=desc_w, break_on_hyphens=False)
                if (wrap_col2 and c2) else [c2]
            )
            for idx, chunk in enumerate(chunks or [""]):
                left0 = f"{c0:<{w0}}" if idx == 0 else " " * w0
                if w1:
                    left1 = f"{c1:<{w1}}" if idx == 0 else " " * w1
                    lines.append([left0, left1, chunk])
                else:
                    lines.append([left0, chunk])
        aligned_sections.append(lines)
    return aligned_sections


def print_warnings(warnings: list[str], *, condition: bool = True) -> None:
    """Print accumulated parameter warnings in ``ptnetinspector`` style."""
    if not condition or not warnings:
        return
    print_box("Warning about inserted parameters", condition=True)
    for info in warnings:
        ptprinthelper.ptprint(f"{GREY}{info}{END}", "WARNING", condition=True, indent=4)


def print_errors(errors: list[str], *, condition: bool = True) -> None:
    """Print accumulated parameter errors in ``ptnetinspector`` style."""
    if not condition or not errors:
        return
    print_box("Errors about inserted parameters", condition=True)
    for info in errors:
        ptprinthelper.ptprint(info, "ERROR", condition=True, indent=4)


def _ip_mode_label(ctx: AttackContext) -> str:
    if ctx.ipv4 and ctx.ipv6:
        return "IPv4 and IPv6 mode"
    if ctx.ipv4 and not ctx.ipv6:
        return "IPv4-only mode"
    return "IPv6-only mode"


def print_parameter_info(plugin: AttackPlugin, ctx: AttackContext,
                         *, condition: bool = True) -> None:
    """Print inserted parameters summary matching ``ptnetinspector`` v0.2.3 layout."""
    if not condition:
        return
    print_box("Information about inserted parameters", condition=True)
    rows: list[tuple[str, str]] = [
        ("Interface", ctx.interface or "(none - dry-run)"),
        ("IP mode", _ip_mode_label(ctx)),
        ("JSON output", "enabled" if ctx.json_mode else "disabled"),
        ("Module", f"{plugin.id} ({plugin.category}, survey {plugin.survey_ref}, "
                   f"severity {plugin.severity})"),
        ("Detail level",
         "full detail (Chatty DEBUG diagnostics enabled (-vv))"
         if ctx.verbose else "basic detail"),
        ("Run mode", ctx.mode.value),
        ("Source MAC", str(ctx.src_mac)),
        ("Source IP", str(ctx.src_ip)),
    ]
    if ctx.targets:
        rows.append(("Target scope", ", ".join(ctx.targets)))
    rows.append(("Count", str(ctx.count)))
    if ctx.period and ctx.period > 0:
        rows.append(("Period", f"{ctx.period:g}s ({ctx.rate:g} pps)"))
    elif ctx.rate and ctx.rate > 0:
        rows.append(("Rate", f"{ctx.rate:g} pps"))
    if ctx.timeout and ctx.timeout > 0:
        rows.append(("Duration/timeout", f"{ctx.timeout:g}s"))
    for opt in plugin.options():
        val = ctx.opt(opt.name, opt.default)
        if val is not None and val is not False:
            rows.append((f"Option --{opt.name}", str(val)))
    _print_kv_rows(rows, bullet="INFO", indent=4, min_width=20)


def print_report(
    plugin: AttackPlugin,
    result: AttackResult,
    *,
    json_mode: bool,
    verbose: bool = False,
    less: bool = False,
    started_at: str | None = None,
    ended_at: str | None = None,
    elapsed_s: float | None = None,
) -> None:
    """Print the module header, execution summary, findings, timing, and remediation."""
    if json_mode and not verbose and not less:
        return

    print_box(f"{plugin.name}  [{plugin.id}]", condition=True)
    if not less:
        if plugin.description:
            p(plugin.description, "ADDITIONS", indent=4)
        meta_rows: list[tuple[str, str]] = [
            ("Survey", str(plugin.survey_ref)),
            ("Severity", str(plugin.severity)),
        ]
        if plugin.rfc_refs:
            meta_rows.append(("RFCs", ", ".join(plugin.rfc_refs)))
        _print_kv_rows(meta_rows, bullet="ADDITIONS", indent=4, min_width=10)

    if result.mode == RunMode.DRYRUN:
        p(f"dry-run: built {result.packets_built} packet(s), 0 sent (no packets on the wire)",
          "OK", above=True)
    else:
        p(f"{result.mode.value}: built {result.packets_built}, sent {result.packets_sent}",
          "OK", above=True)
    if result.pcap_path:
        p(f"pcap written: {result.pcap_path}", "INFO", indent=4)
    for note in result.notes:
        p(note, "ADDITIONS", indent=4)

    if not less:
        print_box("Execution Summary", condition=True)
        status = "interrupted" if result.interrupted else "completed"
        _grid_table(
            [[
                plugin.id,
                plugin.category,
                result.mode.value,
                str(result.packets_built),
                str(result.packets_sent),
                str(len(result.findings)),
                status,
            ]],
            headers=["Module", "Category", "Mode", "Built", "Sent", "Findings", "Status"],
            colalign=("left", "left", "left", "right", "right", "right", "left"),
        )

    if verbose and result.packets:
        print_box("Packet preview (-vv)", condition=True)
        shown = result.packets[:20]
        idx_w = len(str(len(shown)))
        for idx, pkt in enumerate(shown, start=1):
            p(f"pkt {idx:>{idx_w}}: {pkt.summary()}", "TEXT", indent=4)
        if len(result.packets) > 20:
            p(f"... (+{len(result.packets) - 20} more packet(s))", "ADDITIONS", indent=4)

    if result.findings:
        print_box(f"Discovered results ({len(result.findings)})", condition=True)
        _print_findings(result.findings, show_table=not less)

    if not less and (started_at or ended_at):
        print_box("Time running", condition=True)
        time_rows: list[tuple[str, str]] = []
        if started_at:
            time_rows.append(("Execution starts at", started_at))
        if ended_at:
            time_rows.append(("Execution ends at", ended_at))
        if elapsed_s is not None:
            time_rows.append(("Elapsed duration", f"{elapsed_s:.2f}s"))
        _print_kv_rows(time_rows, bullet="INFO", indent=4, min_width=22)

    remediation = plugin.remediation()
    if remediation and not less:
        print_box("Remediation", condition=True)
        p(remediation, "OK", indent=4)


def _finding_label(finding: dict) -> str:
    kind = str(finding.get("type", "item"))
    if kind == "mib-object":
        return str(finding.get("mib", "?"))
    if kind == "snmp-agent":
        return "snmp"
    if kind == "snmp-set-result":
        return "SET"
    if kind == "transition-indicator":
        return "indicator"
    if kind == "config-issue":
        return "yang"
    if kind == "policy-issue":
        return "policy"
    return kind


def _print_findings(findings: list[dict], *, show_table: bool = True) -> None:
    """Render findings as aligned rows (and an optional grid table summary)."""
    p(f"discovered {len(findings)} item(s):", "VULN", indent=4)
    label_w = max(6, max(len(_finding_label(f)) for f in findings))
    addr_w = max(
        16,
        max(
            len(str(f.get("address", "?")))
            for f in findings
            if f.get("type") not in ("mib-object", "snmp-set-result")
        ) if any(f.get("type") not in ("mib-object", "snmp-set-result") for f in findings) else 16,
    )
    table_rows: list[list[str]] = []
    for f in findings:
        kind = f.get("type", "item")
        addr = str(f.get("address", "?"))
        mac = str(f.get("mac") or "?")
        if kind == "router":
            life = f.get("lifetime", "?")
            flags: list[str] = []
            if f.get("managed"):
                flags.append("M")
            if f.get("other_config"):
                flags.append("O")
            meta = f"mac {mac}, lifetime {life}s"
            if flags:
                meta += f", flags={''.join(flags)}"
            if f.get("mtu"):
                meta += f", mtu={f['mtu']}"
            p(f"{'router':<{label_w}}  {addr:<{addr_w}}  ({meta})", "INFO", indent=4)
            for cidr in f.get("prefixes", []):
                p(f"{'prefix':<{label_w}}  {cidr}", "OK", indent=8)
            for dns in f.get("dns", []):
                p(f"{'rdnss':<{label_w}}  {dns}", "OK", indent=8)
            for p64 in f.get("pref64", []):
                p(f"{'pref64':<{label_w}}  {p64}", "OK", indent=8)
            for dom in f.get("dnssl", []):
                p(f"{'dnssl':<{label_w}}  {dom}", "OK", indent=8)
            for route in f.get("routes", []):
                p(f"{'route':<{label_w}}  {route}", "OK", indent=8)
            for dnr in f.get("dnr", []):
                adn = dnr.get("adn", "?") if isinstance(dnr, dict) else str(dnr)
                p(f"{'dnr':<{label_w}}  {adn}", "OK", indent=8)
            detail_parts = (
                list(f.get("prefixes", []))
                + list(f.get("dns", []))
                + list(f.get("pref64", []))
            )
            details = ", ".join(detail_parts) or f"lifetime {life}s"
            table_rows.append(["router", addr, mac, details])
        elif kind == "host":
            via = f.get("via", "?")
            iid_type = f.get("iid_type")
            meta = f"mac {mac}, via {via}"
            details = f"via {via}"
            if iid_type:
                meta += f", iid {iid_type}"
                details += f", iid={iid_type}"
            p(f"{'host':<{label_w}}  {addr:<{addr_w}}  ({meta})", "TEXT", indent=4)
            table_rows.append(["host", addr, mac, details])
        elif kind == "dhcp6-server":
            trans = f.get("transition") or []
            if trans:
                tstr = ",".join(str(t) for t in trans)
                p(f"{kind:<{label_w}}  {addr:<{addr_w}}  (mac {mac}, transition={tstr})",
                  "INFO", indent=4)
                table_rows.append([str(kind), addr, mac, f"transition={tstr}"])
            else:
                p(f"{kind:<{label_w}}  {addr:<{addr_w}}  (mac {mac})", "TEXT", indent=4)
                table_rows.append([str(kind), addr, mac, "-"])
        elif kind == "transition-indicator":
            sev = str(f.get("severity", "info"))
            bullet = "VULN" if sev in ("high", "critical") else "INFO"
            ind = str(f.get("indicator", "?"))
            rfc = str(f.get("rfc", ""))
            detail = str(f.get("detail", ""))
            p(f"{'indicator':<{label_w}}  {addr:<{addr_w}}  {ind} [{rfc}] {detail}",
              bullet, indent=4)
            table_rows.append(["indicator", addr, ind, detail])
        elif kind in ("config-issue", "policy-issue"):
            sev = str(f.get("severity", "medium"))
            bullet = "VULN" if sev == "high" else "WARNING"
            tag = "yang" if kind == "config-issue" else "policy"
            ref = (
                str(f.get("field", "?"))
                if kind == "config-issue"
                else f"type {f.get('icmpv6_type', '?')}"
            )
            rfc = str(f.get("rfc", ""))
            detail = str(f.get("detail", ""))
            p(f"{tag:<{label_w}}  {addr:<{addr_w}}  {ref} [{rfc}] {detail}",
              bullet, indent=4)
            table_rows.append([tag, addr, ref, detail])
        elif kind == "snmp-agent":
            comm = f.get("community")
            descr = f.get("sysDescr") or "?"
            p(f"{'snmp':<{label_w}}  {addr:<{addr_w}}  community={comm}  [{descr}]",
              "INFO", indent=4)
            table_rows.append(["snmp-agent", addr, str(comm or "-"), str(descr)[:60]])
        elif kind == "mib-object":
            mib = str(f.get("mib", "?"))
            p(f"{mib:<{label_w}}  {f.get('oid')} = {f.get('value')}", "TEXT", indent=4)
        elif kind == "snmp-set-result":
            bullet = "VULN" if f.get("accepted") else "OK"
            p(f"SET {f.get('oid')} = {f.get('value')}  ->  {f.get('detail')}",
              bullet, indent=4)
            table_rows.append(["snmp-set", str(f.get("oid", "?")), str(f.get("value", "")),
                               str(f.get("detail", ""))])
        else:
            p(f"{kind:<{label_w}}  {addr:<{addr_w}}  (mac {mac})", "TEXT", indent=4)
            table_rows.append([str(kind), addr, mac, "-"])

    if show_table and table_rows:
        headers = ["Type", "Address / OID", "MAC / Community", "Details"]
        w0 = max(len(headers[0]), max(len(r[0]) for r in table_rows))
        w1 = max(len(headers[1]), max(len(r[1]) for r in table_rows))
        w2 = max(len(headers[2]), max(len(r[2]) for r in table_rows))
        avail_details = max(24, terminal_width() - 17 - w0 - w1 - w2)
        _grid_table(
            table_rows,
            headers=headers,
            maxcolwidths=[None, None, None, avail_details],
        )


def print_coverage(rows: list[CoverageRow]) -> None:
    """Print the coverage matrix as one uniformly aligned grid table."""
    print_box("ptjanus6 attack coverage", condition=True)
    if not rows:
        p("total modules: 0 (0 categories)", "ADDITIONS", above=True)
        return
    headers = ["Category", "ID", "Name", "Survey", "Severity"]
    cats = {r.category for r in rows}
    cat_w = max(len(headers[0]), max(len(r.category) for r in rows))
    id_w = max(len(headers[1]), max(len(r.id) for r in rows))
    srv_w = max(len(headers[3]), max(len(r.survey_ref) for r in rows))
    sev_w = max(len(headers[4]), max(len(r.severity) for r in rows))
    avail_name = max(24, terminal_width() - 20 - cat_w - id_w - srv_w - sev_w)
    table = [[r.category, r.id, r.name, r.survey_ref, r.severity] for r in rows]
    _grid_table(
        table,
        headers=headers,
        colalign=("left", "left", "left", "center", "left"),
        maxcolwidths=[None, None, avail_name, None, None],
    )
    p(f"total modules: {len(rows)} ({len(cats)} categories)", "ADDITIONS", above=True)


def get_help(registry=None) -> list:
    """Return top-level Penterep-formatted help sections for ``ptprinthelper.help_print``."""
    opt_rows: list[tuple[str, str, str]] = [
        ("-t", "<module> ...", "Select IPv6 / transition module(s) or category"),
        ("-ts", "<filter> ...", "Select or filter modules by id, category, or alias"),
        ("-i", "<interface>", "Network interface (required for -attack; optional dry-run)"),
        ("-j", "", "Output in JSON format (pure JSON alone; combined with -vv/-less)"),
        ("-target", "<scope> ...", "Authorised target scope (prefix/addr), required to send"),
        ("-attack", "", "Send real packets (needs -i-am-authorized + -target; else dry-run)"),
        ("-i-am-authorized", "", "Confirm you are authorised to test this network"),
        ("-vv / -vvv", "", "Full details, packet preview, and DEBUG diagnostics"),
        ("-less", "", "Minimum details (suppress parameter info, tables & remediation)"),
        ("-4", "", "Only IPv4 scope/display indicator"),
        ("-6", "", "Only IPv6 scope/display indicator (default: IPv6-only unless -4)"),
        ("-h", "", "Show this help message and exit"),
    ]
    gen_rows: list[tuple[str, str, str]] = [
        ("-c", "<count>", "Repeats / triggers to answer; 0 = continuous (default: 1)"),
        ("-d", "<seconds>", "Duration/timeout to listen (alias: --timeout)"),
        ("-rate", "<pps>", "Packets-per-second rate limit when sending (0 = unlimited)"),
        ("-period", "<seconds>", "Interval between packets in seconds (alternative to -rate)"),
        ("-smac", "<mac>", "Source MAC address override (resolved from -i if omitted)"),
        ("-sip", "<ip>", "Source IP address override (resolved from -i if omitted)"),
        ("-o", "<dir>", "Output directory for pcap and JSON artifacts"),
        ("-pcap", "<file>", "Write built packets to a pcap file"),
        ("-no-undo", "", "Do not auto-revert injected state on exit"),
    ]
    cat_rows: list[tuple[str, str, str]] = []
    if registry is not None:
        for cat, plugins in registry.categories().items():
            ids = ", ".join(p_cls.id for p_cls in plugins)
            cat_rows.append((cat, f"({len(plugins):>2})", ids))

    to_align = [opt_rows, gen_rows] + ([cat_rows] if cat_rows else [])
    aligned = _align_help_sections(to_align, wrap_col2=True)

    sections: list[dict] = [
        {"description": [
            "Offensive security toolkit for IPv6 and IPv6 transition technologies",
            "(NAT64/DNS64, DS-Lite, 464XLAT, MAP-E/MAP-T, 6in4/6to4/6rd, ND, DHCPv6, ICMPv6, MLD).",
        ]},
        {"usage": [
            "ptjanus6 -t <module> [module ...] -i <interface> [options]",
            "ptjanus6 <category> <attack> [-i <interface>] [options]",
            "ptjanus6 list [-ts <filter> ...] [-j]",
        ]},
        {"options": aligned[0]},
        {"general_parameters": aligned[1]},
    ]
    if cat_rows:
        sections.append({"categories": aligned[2]})
    sections.append({"examples": [
        ["List coverage matrix:"],
        ["   ptjanus6 list"],
        ["   ptjanus6 list -ts dslite nat64 -j"],
        [""],
        ["Safe dry-run (default, sends 0 packets):"],
        ["   ptjanus6 -t nd-ra-rogue -prefix 2001:db8::/64 -dns 2001:db8::53 -vv"],
        ["   ptjanus6 -t nd-ra-rogue -j -less"],
        ["   ptjanus6 nd ra-rogue --prefix 2001:db8::/64 --rdnss 2001:db8::53 --pcap ra.pcap"],
        [""],
        ["Authorized live test:"],
        ["   sudo ptjanus6 -t nd-ra-rogue -i eth0 -attack -i-am-authorized "
         "-target 2001:db8::/64 -d 5"],
        ["   sudo ptjanus6 -t dslite-b4-spoof -i eth0 -attack -i-am-authorized "
         "-target 2001:db8:a::1 -j"],
    ]})
    return sections


def get_module_help(plugin: AttackPlugin) -> list:
    """Return per-module Penterep-formatted help for ``ptjanus6 -t <module> -h``."""
    mod_rows: list[tuple[str, str, str]] = []
    for opt in plugin.options():
        flag = f"-{opt.name} / --{opt.name}"
        meta = "" if opt.is_flag else f"<{opt.metavar or opt.name}>"
        default_note = (
            f" (default: {opt.default})"
            if opt.default is not None and not opt.is_flag
            else ""
        )
        mod_rows.append((flag, meta, f"{opt.help}{default_note}"))
    if not mod_rows:
        mod_rows.append(("(none)", "", "This module has no module-specific options."))

    gen_rows: list[tuple[str, str, str]] = [
        ("-i", "<interface>", "Network interface (required with -attack)"),
        ("-target", "<scope>", "Authorised target scope (required with -attack)"),
        ("-attack -i-am-authorized", "", "Enable live packet sending (default is dry-run)"),
        ("-smac / -sip", "<mac>/<ip>", "Override source MAC / IP"),
        ("-c / -d / -rate / -period", "<val>",
         "Count, duration/timeout, rate (pps), or period (s)"),
        ("-j / -vv / -vvv / -less", "-4 / -6", "JSON, diagnostics, minimal, or IP scope filter"),
        ("-pcap / -o", "<file>/<dir>", "Write pcap file / output directory"),
    ]
    mod_aligned, gen_aligned = _align_help_sections([mod_rows, gen_rows], wrap_col2=True)

    return [
        {"description": [
            f"{plugin.name} [{plugin.id}] (category: {plugin.category}, "
            f"survey: {plugin.survey_ref}, severity: {plugin.severity})",
            plugin.description or "",
        ]},
        {"usage": [
            f"ptjanus6 -t {plugin.id} [-i <interface>] [options]",
            f"ptjanus6 {plugin.category} {plugin.id} [-i <interface>] [options]",
        ]},
        {"module_options": mod_aligned},
        {"general_options": gen_aligned},
    ]
