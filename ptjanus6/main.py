#!/usr/bin/env python3
"""ptjanus6 entrypoint: ``ptnetinspector`` v0.2.3-compatible CLI, storage & Penterep output.

Supports both ``ptnetinspector``-style flat invocation (``ptjanus6 -t nd-ra-rogue -i eth0 ...``
and single-dash flags like ``-prefix``, ``-dns``, ``-rpref``, ``-chl``, ``-smac``, ``-sip``,
``-d``, ``-period``, ``-vv``, ``-vvv``, ``-less``, ``-target``, ``-ts``) and the original
subcommand tree (``ptjanus6 nd ra-rogue ...``).

The default run mode is ``dry-run`` (zero packets on the wire); sending requires
``--attack`` plus ``--i-am-authorized`` and a ``--target`` scope.
"""
from __future__ import annotations

import argparse
import difflib
import json as _json
import logging
import os
import re
import sys
import time
from datetime import datetime

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from ptlibs import ptprinthelper  # noqa: E402
from ptlibs.ptjsonlib import PtJsonLib  # noqa: E402

from ptjanus6._version import __version__  # noqa: E402
from ptjanus6.campaign import (  # noqa: E402
    DEFAULT_RECON_IDS,
    run_campaign,
    write_campaign_report,
)
from ptjanus6.core import wire  # noqa: E402
from ptjanus6.core.context import AttackContext  # noqa: E402
from ptjanus6.core.plugin import AttackPlugin, RunMode  # noqa: E402
from ptjanus6.core.registry import load_registry  # noqa: E402
from ptjanus6.core.safety import (  # noqa: E402
    AuthorizationError,
    enforce_authorization,
    lab_banner,
)
from ptjanus6.output import json as json_out  # noqa: E402
from ptjanus6.output import pcap as pcap_out  # noqa: E402
from ptjanus6.output import report as report_out  # noqa: E402
from ptjanus6.output import text as text_out  # noqa: E402
from ptjanus6.utils.path import get_run_dir  # noqa: E402

SCRIPTNAME = "ptjanus6"

_SINGLE_DASH_COMMON = {
    "vv": "--verbose",
    "vvv": "--verbose",
    "verbose": "--verbose",
    "less": "--less",
    "target": "--target",
    "smac": "--smac",
    "sip": "--sip",
    "period": "--period",
    "duration": "--duration",
    "timeout": "--timeout",
    "rate": "--rate",
    "count": "--count",
    "interface": "--interface",
    "output": "--output",
    "pcap": "--pcap",
    "verify-window": "--verify-window",
    "report": "--report",
    "attack": "--attack",
    "i-am-authorized": "--i-am-authorized",
    "no-undo": "--no-undo",
    "json": "--json",
    "ts": "--ts",
    "version": "--version",
    "dns": "--dns",
    "rpref": "--rpref",
    "chl": "--chl",
}

_SINGLE_DASH_OPT_RE = re.compile(r"^-([a-zA-Z][a-zA-Z0-9_-]+)(?:=(.*))?$")


class _PtprintDebugHandler(logging.Handler):
    """Render DEBUG records using ``ptnetinspector`` v0.2.3 terminal style."""

    def emit(self, record: logging.LogRecord) -> None:
        if record.levelno != logging.DEBUG:
            return
        try:
            msg = record.getMessage()
            if record.exc_info and len(record.exc_info) >= 2 and record.exc_info[1] is not None:
                msg = f"{msg}: {record.exc_info[1]}"
            ptprinthelper.ptprint(
                f"{text_out.GREY}[debug] {msg}{text_out.END}",
                "INFO",
                condition=True,
                indent=4,
            )
        except Exception:
            pass


class _PenterepArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that emits pure JSON errors when ``-j`` is set alone."""

    def error(self, message: str) -> None:  # noqa: D401
        argv = sys.argv[1:]
        has_json = "-j" in argv or "--json" in argv
        has_detail = any(f in argv for f in ("-v", "-vv", "-vvv", "--verbose", "-less", "--less"))
        if has_json and not has_detail:
            ptj = PtJsonLib()
            ptj.set_status("error", message)
            print(ptj.get_result_json())
            self.exit(2)
        super().error(message)


def _known_option_names(registry) -> set[str]:
    names: set[str] = set(_SINGLE_DASH_COMMON.keys())
    for plugin_cls in registry.all():
        try:
            for opt in plugin_cls().options():
                names.add(opt.name)
        except Exception:
            continue
    return names


def _normalize_argv(argv: list[str], known_opts: set[str]) -> list[str]:
    """Translate ``ptnetinspector``-style single-dash long flags to ``--flag``."""
    out: list[str] = []
    for tok in argv:
        if tok.startswith("--") or not tok.startswith("-") or len(tok) <= 2:
            out.append(tok)
            continue
        # Never touch negative numbers like -1 or -5.5
        if tok[1].isdigit():
            out.append(tok)
            continue
        m = _SINGLE_DASH_OPT_RE.match(tok)
        if not m:
            out.append(tok)
            continue
        name, val = m.group(1), m.group(2)
        mapped = _SINGLE_DASH_COMMON.get(name)
        if mapped is None and name in known_opts:
            mapped = f"--{name}"
        if mapped is not None:
            out.append(f"{mapped}={val}" if val is not None else mapped)
        else:
            out.append(tok)
    return out


def _add_common(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("-i", "--interface", help="network interface to use")
    sp.add_argument("--target", dest="target", nargs="+", action="append", default=[],
                    metavar="SCOPE",
                    help="authorised scope you assert for this engagement (prefix/address), "
                         "required to send and recorded with the run; repeatable / space-separated")
    sp.add_argument("--attack", dest="mode_attack", action="store_true",
                    help="send the real attack (needs --i-am-authorized + --target); "
                         "without this, runs a safe no-send dry-run")
    sp.add_argument("--i-am-authorized", dest="authorized", action="store_true",
                    help="confirm you are authorised to test this network")
    sp.add_argument("-c", "--count", type=int, default=1,
                    help="repeats / triggers to answer; 0 = continuous (default 1)")
    sp.add_argument("--rate", type=float, default=0.0,
                    help="packets-per-second cap when sending (0 = unlimited)")
    sp.add_argument("--period", type=float, default=0.0,
                    help="interval between packets in seconds (alternative to --rate)")
    sp.add_argument("-d", "--duration", "--timeout", dest="timeout", type=float, default=0.0,
                    help="seconds to listen for a reactive/active module "
                         "(0 = until count/Ctrl-C)")
    sp.add_argument("--smac", default=None,
                    help="source MAC override (resolved from -i if omitted)")
    sp.add_argument("--sip", default=None,
                    help="source IP override (resolved from -i if omitted)")
    sp.add_argument("-4", dest="ipv4", action="store_true", default=False,
                    help="IPv4 scope/display mode")
    sp.add_argument("-6", dest="ipv6", action="store_true", default=False,
                    help="IPv6 scope/display mode (default: IPv6-only unless -4)")
    sp.add_argument("--no-undo", action="store_true", help="do not auto-revert injected state")
    sp.add_argument("-o", "--output", metavar="DIR",
                    help="directory for pcap and JSON artifacts")
    sp.add_argument("--pcap", metavar="FILE", help="write built packets to this pcap file")
    sp.add_argument("--verify-window", dest="verify_window", type=float, default=5.0,
                    help="seconds to observe the attacker-visible effect after an attack "
                         "(modules that support it); 0 disables")
    sp.add_argument("--report", dest="report", choices=["md", "html"], default=None,
                    help="also write a human-readable findings report (md or html)")
    sp.add_argument("-j", "--json", dest="j", action="store_true", help="JSON output")
    sp.add_argument("-v", "--verbose", dest="vv", action="store_true", help="verbose output")
    sp.add_argument("--less", dest="less", action="store_true", help="minimal detail output")


def _parse_bool(value: str) -> bool:
    """Parse boolean CLI option strings cleanly (unlike raw ``bool('false')`` -> True)."""
    low = str(value).strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    raise argparse.ArgumentTypeError(f"invalid boolean value: {value!r}")


def _add_plugin_options(sp: argparse.ArgumentParser, plugin: AttackPlugin) -> None:
    opts = plugin.options()
    names = {o.name for o in opts}
    for opt in opts:
        flags = [f"--{opt.name}"]
        if opt.name == "rdnss" and "dns" not in names:
            flags.append("--dns")
        if opt.name == "preference" and "rpref" not in names:
            flags.append("--rpref")
        if opt.name == "hoplimit" and "chl" not in names:
            flags.append("--chl")
        if opt.is_flag:
            sp.add_argument(*flags, dest=opt.name.replace("-", "_"), action="store_true",
                            help=opt.help)
        else:
            opt_type = _parse_bool if opt.type is bool else opt.type
            sp.add_argument(*flags, dest=opt.name.replace("-", "_"), default=opt.default,
                            type=opt_type, metavar=opt.metavar, choices=opt.choices,
                            help=opt.help)


def _aliases_for(plugin: AttackPlugin, used: set[str]) -> list[str]:
    """Collision-free CLI aliases within a category: id-minus-category then declared."""
    short = plugin.id.split("-", 1)[1] if "-" in plugin.id else plugin.id
    out: list[str] = []
    for a in (short, *plugin.aliases):
        if a and a != plugin.id and a not in used and a not in out:
            out.append(a)
    used.update(out)
    used.add(plugin.id)
    return out


def build_parser(registry) -> argparse.ArgumentParser:
    parser = _PenterepArgumentParser(
        prog=SCRIPTNAME,
        description="Offensive security toolkit for IPv6 and IPv6 transition technologies.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"{SCRIPTNAME} {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    lst = sub.add_parser("list", help="show the attack coverage matrix")
    lst.add_argument("-j", "--json", dest="j", action="store_true", help="JSON output")
    lst.add_argument("-v", "--verbose", dest="vv", action="store_true", help="verbose output")
    lst.add_argument("--less", dest="less", action="store_true", help="minimal detail output")
    lst.add_argument("--ts", dest="ts", nargs="+", default=[],
                     help="filter listed modules by category, id, or alias")

    camp = sub.add_parser(
        "campaign",
        help="run a full campaign: recon, detect the transition mechanisms, select and "
             "(preview or attack) the relevant modules, then report",
    )
    _add_common(camp)
    camp.add_argument("--recon", dest="recon_ids", nargs="+", default=list(DEFAULT_RECON_IDS),
                      metavar="MODULE",
                      help="recon module id(s) to run first "
                           "(default: recon-discover recon-monitor)")
    camp.add_argument("--read-pcap", dest="read_pcap", default=None, metavar="FILE",
                      help="analyze an existing capture offline for detection "
                           "(dry-run, sends nothing)")

    for category, plugins in registry.categories().items():
        csp = sub.add_parser(category, help=f"{category} attacks ({len(plugins)})")
        csub = csp.add_subparsers(dest="attack", metavar="<attack>")
        used: set[str] = set()
        for plugin_cls in plugins:
            plugin = plugin_cls()
            asp = csub.add_parser(plugin.id, aliases=_aliases_for(plugin, used),
                                  help=plugin.description or plugin.name)
            _add_common(asp)
            _add_plugin_options(asp, plugin)
            asp.set_defaults(_plugin_cls=plugin_cls)
    return parser


def _resolve_mode(args) -> RunMode:
    return RunMode.ATTACK if getattr(args, "mode_attack", False) else RunMode.DRYRUN


def _artifact_path(args, default_name: str) -> str | None:
    if getattr(args, "output", None):
        os.makedirs(args.output, exist_ok=True)
        return os.path.join(args.output, default_name)
    return None


def _persist_json_artifact(payload: str, interface: str | None, outdir: str | None,
                           *, human_out: bool) -> None:
    """Persist ``ptjanus6-output.json`` into AppDirs (or ``-o``), best-effort."""
    try:
        run_dir = get_run_dir(interface=interface, outdir=outdir)
        (run_dir / "ptjanus6-output.json").write_text(payload, encoding="utf-8")
    except OSError as exc:
        if outdir:
            ptprinthelper.ptprint(f"could not write JSON artifact: {exc}", "WARNING",
                                  condition=human_out)


def _flatten_targets(raw_targets) -> list[str]:
    flat: list[str] = []
    for item in raw_targets or []:
        if isinstance(item, list):
            flat.extend(str(x) for x in item)
        else:
            flat.append(str(item))
    return flat


def _resolve_identity(ctx: AttackContext, warnings: list[str] | None = None) -> None:
    """Resolve source MAC/IP once from the interface; fall back to safe placeholders."""
    if ctx.interface:
        if ctx.src_mac is None:
            try:
                ctx.src_mac = wire.get_src_mac(ctx.interface)
                if warnings is not None and ctx.src_mac:
                    warnings.append(
                        f"Missing source MAC (-smac), resolved from {ctx.interface}: {ctx.src_mac}"
                    )
            except Exception:
                ctx.src_mac = None
        if ctx.src_ip is None:
            ctx.src_ip = wire.get_link_local(ctx.interface)
            if warnings is not None and ctx.src_ip:
                warnings.append(
                    f"Missing source IP (-sip), resolved from {ctx.interface}: {ctx.src_ip}"
                )
    ctx.src_mac = ctx.src_mac or wire.PLACEHOLDER_MAC
    ctx.src_ip = ctx.src_ip or "fe80::1"


def _emit_error(args, ptjsonlib: PtJsonLib, msg: str, code: int) -> int:
    """Report a refusal / precondition failure consistently.

    Human text is suppressed when ``-j`` is used alone (and shown under ``-j -vv``
    or ``-j -less``, matching ``ptnetinspector`` v0.2.3).
    """
    json_mode = bool(getattr(args, "j", False))
    verbose = bool(getattr(args, "vv", False))
    less = bool(getattr(args, "less", False))
    if not json_mode or verbose or less:
        text_out.print_errors([msg], condition=True)
    ptjsonlib.set_status("error", msg)
    if json_mode:
        print(ptjsonlib.get_result_json())
    return code


def run_attack(
    args,
    plugin_cls,
    ptjsonlib: PtJsonLib,
    *,
    emit_json: bool = True,
    pcap_collector: list | None = None,
    report_collector: list | None = None,
) -> int:
    verbose = bool(getattr(args, "vv", False))
    less = bool(getattr(args, "less", False))
    json_mode = bool(getattr(args, "j", False))
    period = float(getattr(args, "period", 0.0) or 0.0)
    rate = float(getattr(args, "rate", 0.0) or 0.0)
    smac = getattr(args, "smac", None)
    sip = getattr(args, "sip", None)
    ipv4 = bool(getattr(args, "ipv4", False))
    ipv6 = bool(getattr(args, "ipv6", False))
    verify_window = float(getattr(args, "verify_window", 0.0) or 0.0)
    human_out = (not json_mode) or verbose or less

    if verbose and less:
        return _emit_error(
            args, ptjsonlib,
            "Showing full detail (-vv) and less detail (-less) cannot be set at the same time", 2
        )
    if args.count < 0 or rate < 0 or args.timeout < 0 or period < 0 or verify_window < 0:
        return _emit_error(args, ptjsonlib,
                           "--count, --rate, --period, --timeout and --verify-window must be >= 0",
                           2)
    if rate > 0 and period > 0:
        return _emit_error(args, ptjsonlib,
                           "--rate and --period cannot be set at the same time", 2)
    if period > 0:
        rate = 1.0 / period
    if smac is not None and not wire.is_valid_mac(smac):
        return _emit_error(args, ptjsonlib, f"Invalid inserted MAC address: {smac}", 2)
    if sip is not None and not wire.is_valid_ip(sip):
        return _emit_error(args, ptjsonlib, f"Invalid inserted IP address: {sip}", 2)

    plugin: AttackPlugin = plugin_cls()
    mode = _resolve_mode(args)
    targets = _flatten_targets(getattr(args, "target", []))
    warnings: list[str] = []

    ctx = AttackContext(
        interface=args.interface or "",
        mode=mode,
        src_mac=smac,
        src_ip=sip,
        targets=targets,
        authorized=args.authorized,
        count=args.count,
        rate=rate,
        period=period,
        timeout=args.timeout,
        verify_window=verify_window,
        verbose=verbose,
        less=less,
        ipv4=ipv4,
        ipv6=ipv6,
        json_mode=json_mode,
        outdir=args.output,
        pcap_path=args.pcap or (
            os.path.join(args.output, f"{plugin.id}.pcap") if args.output else None
        ),
        enable_undo=not args.no_undo,
        opts={opt.name: getattr(args, opt.name.replace("-", "_"), opt.default)
              for opt in plugin.options()},
    )
    _resolve_identity(ctx, warnings=warnings if verbose else None)

    # Authorization is the primary gate - checked before operational preconditions.
    try:
        enforce_authorization(plugin, ctx)
    except AuthorizationError as exc:
        return _emit_error(args, ptjsonlib, str(exc), 3)

    if args.interface:
        iface_ok, avail = wire.validate_interface(args.interface)
        if not iface_ok:
            avail_note = f" (available: {', '.join(avail)})" if avail else ""
            return _emit_error(
                args, ptjsonlib,
                f"Invalid inserted interface: {args.interface}{avail_note}", 2
            )

    if mode.sends_packets:
        if not args.interface:
            return _emit_error(args, ptjsonlib, "an --interface is required to send packets", 2)
        if plugin.requires_root and hasattr(os, "geteuid") and os.geteuid() != 0:
            return _emit_error(args, ptjsonlib,
                               f"module '{plugin.id}' needs root to send packets "
                               "(run with sudo), or drop --attack for a dry-run", 4)
        if wire.interface_is_up(args.interface) is False:
            warnings.append(f"Interface '{args.interface}' appears DOWN")
        lab_banner(plugin, ctx, condition=human_out)

    text_out.print_warnings(warnings, condition=human_out and not less)
    text_out.print_parameter_info(plugin, ctx, condition=human_out and not less)

    pkg_logger = logging.getLogger("ptjanus6")
    dbg_handler = _PtprintDebugHandler() if (verbose and human_out) else None
    prev_level = pkg_logger.level
    if dbg_handler is not None:
        pkg_logger.setLevel(logging.DEBUG)
        pkg_logger.addHandler(dbg_handler)
        pkg_logger.debug("Starting %s in %s mode", plugin.id, mode.value)

    started_dt = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    t0 = time.monotonic()
    try:
        result = plugin.run(ctx)
    except KeyboardInterrupt:
        ptprinthelper.ptprint("interrupted", "WARNING", condition=human_out)
        return 130
    except Exception as exc:  # a module bug must not crash with a raw traceback
        return _emit_error(args, ptjsonlib, f"module '{plugin.id}' failed: {exc}", 1)
    finally:
        if dbg_handler is not None:
            pkg_logger.removeHandler(dbg_handler)
            pkg_logger.setLevel(prev_level)
    elapsed_s = time.monotonic() - t0
    ended_dt = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # pcap artifact: write the ONE authoritative build, not a re-build (I1).
    try:
        if pcap_collector is not None and args.pcap:
            if result.packets:
                pcap_collector.extend(result.packets)
                result.pcap_path = args.pcap
        else:
            pcap_target = args.pcap or _artifact_path(args, f"{plugin.id}.pcap")
            if pcap_target and result.packets:
                result.pcap_path = pcap_out.write_pcap(pcap_target, result.packets)
    except OSError as exc:
        ptprinthelper.ptprint(f"could not write pcap artifact: {exc}", "WARNING",
                              condition=human_out)

    text_out.print_report(
        plugin,
        result,
        json_mode=json_mode,
        verbose=verbose,
        less=less,
        started_at=started_dt,
        ended_at=ended_dt,
        elapsed_s=elapsed_s,
    )
    json_out.add_run_to_json(ptjsonlib, plugin, result, ctx=ctx)

    if json_mode and emit_json:
        if verbose or less:
            text_out.print_box("Json output", condition=True)
        payload = json_out.finalize_json(ptjsonlib)
        print(payload)
        _persist_json_artifact(payload, ctx.interface or None, args.output, human_out=human_out)

    report_fmt = getattr(args, "report", None)
    if report_fmt:
        result.extra.setdefault("started_at", started_dt)
        result.extra.setdefault("ended_at", ended_dt)
        result.extra["elapsed_s"] = elapsed_s
        run_tuple = (plugin, result, ctx)
        if report_collector is not None:
            report_collector.append(run_tuple)
        else:
            ext = "html" if report_fmt == "html" else "md"
            try:
                report_target = _artifact_path(args, f"{plugin.id}-report.{ext}")
                if report_target is None:
                    run_dir = get_run_dir(interface=ctx.interface or None, outdir=args.output)
                    report_target = str(run_dir / f"{plugin.id}-report.{ext}")
                report_out.write_report(report_target, [run_tuple], report_fmt)
                result.extra["report_path"] = report_target
                ptprinthelper.ptprint(f"report written: {report_target}", "INFO",
                                      condition=human_out)
            except OSError as exc:
                ptprinthelper.ptprint(f"could not write report: {exc}", "WARNING",
                                      condition=human_out)
    return 0


def _print_campaign_summary(result, *, condition: bool) -> None:
    """Print a concise, human-readable campaign summary to the terminal."""
    if not condition:
        return
    pp = ptprinthelper.ptprint
    status = "ran" if result.mode.sends_packets else "previewed"
    pp(f"Campaign [{result.mode.value}] on {result.interface or '-'} "
       f"(scope: {', '.join(result.targets) if result.targets else '-'})",
       "INFO", condition=True, newline_above=True)
    pp(f"{len(result.detections)} mechanism(s) detected, "
       f"{len(result.selected_modules)} module(s) {status}, "
       f"{len(result.assets)} asset(s) discovered.", "INFO", condition=True)
    rollup = result.rollup()
    if rollup:
        pp("Findings by severity: "
           + ", ".join(f"{sev} {n}" for sev, n in rollup.items()), "INFO", condition=True)
    for det in result.detections:
        pp(f"  [{det.confidence}] {det.name}", "INFO", condition=True)
        for reason in det.reasons:
            pp(f"      - {reason}", "INFO", condition=True)
    built = sum(o.result.packets_built for o in result.outcomes if o.result)
    sent = sum(o.result.packets_sent for o in result.outcomes if o.result)
    pp(f"Packets built / sent: {built} / {sent}", "INFO", condition=True)
    for outcome in result.outcomes:
        if outcome.error:
            pp(f"  module '{outcome.module_id}' skipped: {outcome.error}",
               "WARNING", condition=True)


def run_campaign_command(args, ptjsonlib: PtJsonLib) -> int:
    """Run the ``campaign`` subcommand: recon -> detect -> select -> (preview/attack) -> report."""
    verbose = bool(getattr(args, "vv", False))
    less = bool(getattr(args, "less", False))
    json_mode = bool(getattr(args, "j", False))
    human_out = (not json_mode) or verbose or less
    mode = _resolve_mode(args)
    targets = _flatten_targets(getattr(args, "target", []))

    smac = getattr(args, "smac", None)
    sip = getattr(args, "sip", None)
    if smac is not None and not wire.is_valid_mac(smac):
        return _emit_error(args, ptjsonlib, f"Invalid inserted MAC address: {smac}", 2)
    if sip is not None and not wire.is_valid_ip(sip):
        return _emit_error(args, ptjsonlib, f"Invalid inserted IP address: {sip}", 2)

    opts: dict = {}
    if getattr(args, "read_pcap", None):
        opts["read-pcap"] = args.read_pcap

    ctx = AttackContext(
        interface=args.interface or "", mode=mode, src_mac=smac, src_ip=sip,
        targets=targets, authorized=args.authorized, count=args.count,
        rate=float(getattr(args, "rate", 0.0) or 0.0),
        period=float(getattr(args, "period", 0.0) or 0.0),
        timeout=args.timeout, verify_window=float(getattr(args, "verify_window", 0.0) or 0.0),
        verbose=verbose, less=less, json_mode=json_mode, outdir=args.output,
        enable_undo=not args.no_undo, opts=opts,
    )
    _resolve_identity(ctx)

    if args.interface:
        iface_ok, avail = wire.validate_interface(args.interface)
        if not iface_ok:
            note = f" (available: {', '.join(avail)})" if avail else ""
            return _emit_error(
                args, ptjsonlib, f"Invalid inserted interface: {args.interface}{note}", 2
            )
    if mode.sends_packets:
        if not args.interface:
            return _emit_error(args, ptjsonlib, "an --interface is required to send packets", 2)
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            return _emit_error(
                args, ptjsonlib,
                "campaign needs root to send packets (run with sudo), or drop --attack "
                "for a safe, no-send dry-run", 4
            )

    recon_ids = tuple(getattr(args, "recon_ids", None) or DEFAULT_RECON_IDS)
    try:
        result = run_campaign(ctx, recon_ids=recon_ids)
    except Exception as exc:  # orchestration must fail cleanly, never with a raw traceback
        return _emit_error(args, ptjsonlib, f"campaign failed: {exc}", 1)

    _print_campaign_summary(result, condition=human_out)

    report_fmt = getattr(args, "report", None)
    if report_fmt or args.output:
        fmt = report_fmt or "html"
        ext = "html" if fmt == "html" else "md"
        try:
            target = _artifact_path(args, f"campaign-report.{ext}")
            if target is None:
                run_dir = get_run_dir(interface=ctx.interface or None, outdir=args.output)
                target = str(run_dir / f"campaign-report.{ext}")
            generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            write_campaign_report(target, result, fmt, generated_at=generated)
            ptprinthelper.ptprint(f"report written: {target}", "INFO", condition=human_out)
        except OSError as exc:
            ptprinthelper.ptprint(f"could not write report: {exc}", "WARNING", condition=human_out)

    if json_mode:
        if verbose or less:
            text_out.print_box("Json output", condition=True)
        print(_json.dumps(result.to_dict(), indent=2))
    return 0


def _filter_coverage(rows, filters: list[str], registry):
    if not filters:
        return rows
    tokens = {f.strip().lower() for f in filters if f.strip()}
    alias_ids: set[str] = set()
    for cls in registry.all():
        short = cls.id.split("-", 1)[1] if "-" in cls.id else cls.id
        if cls.id.lower() in tokens or cls.category.lower() in tokens or short.lower() in tokens:
            alias_ids.add(cls.id)
        elif any(a.lower() in tokens for a in cls.aliases):
            alias_ids.add(cls.id)
    return [r for r in rows if r.id in alias_ids]


def _resolve_module_token(registry, token: str) -> tuple[list, str | None]:
    """Resolve one ``-t`` / ``-ts`` token to plugin class(es), or an error message."""
    tok = token.strip().lower()
    cats = registry.categories()
    if tok in cats:
        return (list(cats[tok]), None)

    all_plugins = registry.all()
    exact = [p for p in all_plugins if p.id.lower() == tok]
    if exact:
        return (exact, None)

    matches = []
    for p in all_plugins:
        short = p.id.split("-", 1)[1] if "-" in p.id else p.id
        if short.lower() == tok or any(a.lower() == tok for a in p.aliases):
            matches.append(p)
    if len(matches) == 1:
        return (matches, None)
    if len(matches) > 1:
        ids = ", ".join(m.id for m in matches)
        return ([], f"Ambiguous module name '{token}'; matches: {ids}")

    candidates: list[str] = list(cats.keys())
    for p in all_plugins:
        candidates.append(p.id)
        candidates.append(p.id.split("-", 1)[1] if "-" in p.id else p.id)
        candidates.extend(p.aliases)
    sugg = difflib.get_close_matches(tok, list(dict.fromkeys(candidates)), n=3, cutoff=0.5)
    hint = f" Nearest match(es): {', '.join(sugg)}" if sugg else ""
    return ([], f"Unknown module/test '{token}'.{hint}")


def _extract_flat_selectors(norm_argv: list[str]) -> tuple[list[str], list[str], bool]:
    """Pull tokens after ``-t`` / ``--ts`` until the next flag."""
    selectors: list[str] = []
    rest: list[str] = []
    had_flag = False
    i = 0
    while i < len(norm_argv):
        tok = norm_argv[i]
        if tok in ("-t", "--ts"):
            had_flag = True
            i += 1
            while i < len(norm_argv) and not norm_argv[i].startswith("-"):
                selectors.append(norm_argv[i])
                i += 1
            continue
        if tok.startswith("-t=") or tok.startswith("--ts="):
            had_flag = True
            val = tok.split("=", 1)[1]
            if val:
                selectors.extend(v for v in val.split(",") if v)
            i += 1
            continue
        rest.append(tok)
        i += 1
    return selectors, rest, had_flag


def _run_flat_mode(registry, parser: argparse.ArgumentParser, norm_argv: list[str]) -> int:
    """Handle ``ptnetinspector``-style ``ptjanus6 -t <module> ...`` invocations."""
    selectors, rest, _ = _extract_flat_selectors(norm_argv)
    json_mode = "-j" in rest or "--json" in rest
    verbose = "-v" in rest or "--verbose" in rest
    less = "--less" in rest
    help_req = "-h" in rest or "--help" in rest
    human_out = (not json_mode) or verbose or less

    if not selectors:
        if help_req:
            text_out.print_help_sections(text_out.get_help(registry), SCRIPTNAME, __version__)
            return 0
        ptjson = PtJsonLib()
        msg = "Expected module/test name after -t / -ts. Try ptjanus6 -h for help"
        if human_out:
            text_out.display_logo(SCRIPTNAME, __version__, json_output=json_mode,
                                  more_detail=verbose, less_detail=less)
            text_out.print_errors([msg], condition=True)
        ptjson.set_status("error", msg)
        if json_mode:
            print(ptjson.get_result_json())
        return 2

    if selectors[0] == "list":
        rows_obj = _filter_coverage(registry.coverage(), selectors[1:], registry)
        if json_mode and not (verbose or less):
            rows = [vars(r) | {"rfc_refs": list(r.rfc_refs)} for r in rows_obj]
            print(_json.dumps({"modules": rows, "total": len(rows)}, indent=2))
        else:
            text_out.display_logo(SCRIPTNAME, __version__, json_output=json_mode,
                                  more_detail=verbose, less_detail=less)
            text_out.print_coverage(rows_obj)
            if json_mode:
                text_out.print_box("Json output", condition=True)
                rows = [vars(r) | {"rfc_refs": list(r.rfc_refs)} for r in rows_obj]
                print(_json.dumps({"modules": rows, "total": len(rows)}, indent=2))
        return 0

    selected_plugins: list = []
    seen_ids: set[str] = set()
    for sel in selectors:
        resolved, err = _resolve_module_token(registry, sel)
        if err:
            ptjson = PtJsonLib()
            if human_out:
                text_out.display_logo(SCRIPTNAME, __version__, json_output=json_mode,
                                      more_detail=verbose, less_detail=less)
                text_out.print_errors([err], condition=True)
            ptjson.set_status("error", err)
            if json_mode:
                print(ptjson.get_result_json())
            return 2
        for cls in resolved:
            if cls.id not in seen_ids:
                seen_ids.add(cls.id)
                selected_plugins.append(cls)

    if help_req:
        if len(selected_plugins) == 1:
            text_out.print_help_sections(
                text_out.get_module_help(selected_plugins[0]()), SCRIPTNAME, __version__
            )
        else:
            text_out.print_help_sections(text_out.get_help(registry), SCRIPTNAME, __version__)
        return 0

    text_out.display_logo(SCRIPTNAME, __version__, json_output=json_mode,
                          more_detail=verbose, less_detail=less)
    for module, err in registry.import_errors:
        ptprinthelper.ptprint(f"plugin '{module}' skipped: {err}", "WARNING", condition=human_out)
    for warn in registry.warnings:
        ptprinthelper.ptprint(warn, "WARNING", condition=human_out)

    ptjsonlib = PtJsonLib()
    if len(selected_plugins) == 1:
        cls = selected_plugins[0]
        args = parser.parse_args([cls.category, cls.id, *rest])
        return run_attack(args, cls, ptjsonlib, emit_json=True)

    # Multi-module run (-t mod1 mod2 ... or -t <category>): ensure every unknown flag is
    # rejected unless at least one selected module accepts it.
    parsed_runs = []
    accepted_tokens: set[str] = set()
    for cls in selected_plugins:
        parsed, unknown = parser.parse_known_args([cls.category, cls.id, *rest])
        parsed_runs.append((cls, parsed, set(unknown)))
        for tok in rest:
            if tok not in unknown:
                accepted_tokens.add(tok)

    truly_unknown = [tok for tok in rest if tok.startswith("-") and tok not in accepted_tokens]
    if truly_unknown:
        msg = f"unrecognized arguments: {' '.join(truly_unknown)}"
        if human_out:
            text_out.print_errors([msg], condition=True)
        ptjsonlib.set_status("error", msg)
        if json_mode:
            print(ptjsonlib.get_result_json())
        return 2

    rc = 0
    combined_pcap: list = []
    combined_reports: list = []
    for cls, parsed, _ in parsed_runs:
        step_rc = run_attack(
            parsed, cls, ptjsonlib, emit_json=False, pcap_collector=combined_pcap,
            report_collector=combined_reports,
        )
        if step_rc != 0 and rc == 0:
            rc = step_rc
    first_parsed = parsed_runs[0][1]
    if getattr(first_parsed, "pcap", None) and combined_pcap:
        try:
            pcap_out.write_pcap(first_parsed.pcap, combined_pcap)
        except OSError as exc:
            ptprinthelper.ptprint(
                f"could not write pcap artifact: {exc}", "WARNING", condition=human_out
            )
    report_fmt = getattr(first_parsed, "report", None)
    if report_fmt and combined_reports:
        ext = "html" if report_fmt == "html" else "md"
        try:
            if getattr(first_parsed, "output", None):
                report_target = os.path.join(first_parsed.output, f"ptjanus6-report.{ext}")
            else:
                run_dir = get_run_dir(
                    interface=getattr(first_parsed, "interface", None) or None, outdir=None
                )
                report_target = str(run_dir / f"ptjanus6-report.{ext}")
            report_out.write_report(report_target, combined_reports, report_fmt)
            ptprinthelper.ptprint(f"report written: {report_target}", "INFO",
                                  condition=human_out)
        except OSError as exc:
            ptprinthelper.ptprint(f"could not write report: {exc}", "WARNING",
                                  condition=human_out)
    if json_mode and rc == 0:
        if verbose or less:
            text_out.print_box("Json output", condition=True)
        payload = json_out.finalize_json(ptjsonlib)
        print(payload)
        _persist_json_artifact(
            payload,
            getattr(first_parsed, "interface", None) or None,
            getattr(first_parsed, "output", None),
            human_out=human_out,
        )
    return rc


def main() -> None:
    text_out.reset_logo_state()
    registry = load_registry()
    known_opts = _known_option_names(registry)
    norm_argv = _normalize_argv(sys.argv[1:], known_opts)

    if not norm_argv or norm_argv in (["-h"], ["--help"]):
        text_out.print_help_sections(text_out.get_help(registry), SCRIPTNAME, __version__)
        sys.exit(0)

    parser = build_parser(registry)
    categories = set(registry.categories().keys())
    first_pos = next((t for t in norm_argv if not t.startswith("-")), None)
    has_flat_sel = any(
        t in ("-t", "--ts") or t.startswith(("-t=", "--ts=")) for t in norm_argv
    )
    if (norm_argv[0] in ("-t", "--ts")
            or norm_argv[0].startswith("-t=")
            or norm_argv[0].startswith("--ts=")
            or (has_flat_sel and first_pos not in ("list", *categories))):
        sys.exit(_run_flat_mode(registry, parser, norm_argv))

    args = parser.parse_args(norm_argv)

    json_mode = bool(getattr(args, "j", False))
    verbose = bool(getattr(args, "vv", False))
    less = bool(getattr(args, "less", False))
    human_out = (not json_mode) or verbose or less

    text_out.display_logo(SCRIPTNAME, __version__, json_output=json_mode,
                          more_detail=verbose, less_detail=less)

    for module, err in registry.import_errors:
        ptprinthelper.ptprint(f"plugin '{module}' skipped: {err}", "WARNING", condition=human_out)
    for warn in registry.warnings:
        ptprinthelper.ptprint(warn, "WARNING", condition=human_out)

    ptjsonlib = PtJsonLib()

    if not args.command:
        text_out.print_help_sections(text_out.get_help(registry), SCRIPTNAME, __version__)
        sys.exit(0)

    if args.command == "list":
        rows = _filter_coverage(registry.coverage(), getattr(args, "ts", []), registry)
        if json_mode and not (verbose or less):
            payload = [vars(r) | {"rfc_refs": list(r.rfc_refs)} for r in rows]
            print(_json.dumps({"modules": payload, "total": len(payload)}, indent=2))
        else:
            text_out.print_coverage(rows)
            if json_mode:
                text_out.print_box("Json output", condition=True)
                payload = [vars(r) | {"rfc_refs": list(r.rfc_refs)} for r in rows]
                print(_json.dumps({"modules": payload, "total": len(payload)}, indent=2))
        sys.exit(0)

    if args.command == "campaign":
        sys.exit(run_campaign_command(args, ptjsonlib))

    if not getattr(args, "attack", None) or not getattr(args, "_plugin_cls", None):
        parser.parse_args([args.command, "--help"])
        sys.exit(0)

    sys.exit(run_attack(args, args._plugin_cls, ptjsonlib))


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        sys.exit(0)
