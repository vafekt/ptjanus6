"""Campaign C2: the runner that ties recon -> detect -> select -> run together.

Two kinds of test here:

* orchestration, with a stub module-runner, so wiring / ordering / error handling are
  asserted deterministically without the wire;
* the real engine in dry-run, proving the campaign reuses ``AttackPlugin.run`` and that
  a whole-arsenal preview puts exactly zero packets on the wire (``spy_send``).
"""
from __future__ import annotations

from ptjanus6.campaign import run_campaign
from ptjanus6.campaign.runner import _MODULE_MECHANISM, gather_recon
from ptjanus6.campaign.select import MECHANISM_MODULES
from ptjanus6.core.context import AttackContext
from ptjanus6.core.plugin import AttackResult, RunMode
from ptjanus6.core.registry import load_registry


def _base_ctx(mode=RunMode.DRYRUN, targets=None, **kw):
    kw.setdefault("src_mac", "02:00:00:00:00:01")
    kw.setdefault("src_ip", "fe80::1")
    return AttackContext(interface="eth0", mode=mode, targets=list(targets or []),
                         count=1, verify_window=0.0, opts={}, **kw)


def _router(pref64):
    return {"type": "router", "address": "fe80::1", "mac": "02:0:0:0:0:1",
            "prefixes": ["2001:db8::/64"], "dns": [], "pref64": list(pref64)}


def _dhcp6(transition):
    return {"type": "dhcp6-server", "address": "2001:db8::53",
            "mac": "02:0:0:0:0:2", "transition": list(transition)}


def _indicator(indicator, severity="medium"):
    return {"type": "transition-indicator", "indicator": indicator, "severity": severity,
            "address": "2001:db8::9", "detail": f"{indicator} seen", "rfc": "RFC 0000"}


# --------------------------------------------------- orchestration (stub runner)
def _recording_runner(calls):
    def _run(plugin, ctx):
        calls.append(plugin.id)
        return AttackResult(plugin_id=plugin.id, mode=ctx.mode,
                            findings=[{"severity": "medium", "title": plugin.id}])
    return _run


def test_supplied_findings_skip_recon():
    calls: list[str] = []
    res = run_campaign(_base_ctx(), registry=load_registry(),
                       recon_findings=[_router(["64:ff9b::/96"])],
                       runner=_recording_runner(calls))
    assert not any(c.startswith("recon-") for c in calls)      # recon phase skipped
    assert any("recon phase skipped" in n for n in res.notes)


def test_orchestration_runs_selected_in_order_with_right_mechanism():
    calls: list[str] = []
    res = run_campaign(_base_ctx(), registry=load_registry(),
                       recon_findings=[_router(["64:ff9b::/96"]), _indicator("proto41-tunnel")],
                       runner=_recording_runner(calls))
    assert [o.module_id for o in res.outcomes] == res.selected_modules
    assert calls == res.selected_modules                       # ran exactly the selection, in order
    for outcome in res.outcomes:
        assert outcome.ran is True
        assert outcome.mechanism == _MODULE_MECHANISM[outcome.module_id]
    # NAT64 was confirmed, so its modules are selected and run.
    assert set(MECHANISM_MODULES["nat64"]).issubset(set(res.selected_modules))


def test_one_module_error_is_captured_not_fatal():
    victim = MECHANISM_MODULES["nat64"][0]

    def _run(plugin, ctx):
        if plugin.id == victim:
            raise RuntimeError("boom")
        return AttackResult(plugin_id=plugin.id, mode=ctx.mode)

    res = run_campaign(_base_ctx(), registry=load_registry(),
                       recon_findings=[_router(["64:ff9b::/96"])], runner=_run)
    failed = [o for o in res.outcomes if o.module_id == victim]
    assert len(failed) == 1 and failed[0].ran is False and failed[0].error == "boom"
    # every other selected module still ran -> one failure does not sink the campaign.
    assert len(res.outcomes) == len(res.selected_modules)
    assert all(o.ran for o in res.outcomes if o.module_id != victim)


def test_gather_recon_skips_missing_module():
    findings, notes = gather_recon(_base_ctx(), load_registry(), ("no-such-recon",),
                                   _recording_runner([]))
    assert findings == []
    assert any("not found" in n for n in notes)


# --------------------------------------------------- real engine, dry-run (spy_send)
def test_dryrun_live_recon_finds_nothing_and_sends_nothing(spy_send):
    # Real recon modules, real AttackPlugin.run, dry-run: nothing to capture, nothing sent.
    res = run_campaign(_base_ctx(), registry=load_registry())
    assert spy_send.total == 0
    assert res.mode is RunMode.DRYRUN
    assert res.detections == []
    assert res.selected_modules == []
    assert any("no recon findings" in n for n in res.notes)


def test_full_dryrun_preview_of_whole_arsenal_sends_zero_packets(spy_send):
    # Findings that light up every detectable mechanism -> the campaign previews (almost)
    # the entire arsenal through the real engine and must still send exactly zero packets.
    # The scope is a CIDR on purpose: modules that aim at a single host must resolve a
    # concrete address from the prefix (ctx.target_host) rather than feed the raw CIDR to
    # scapy - a regression guard for that latent bug.
    findings = [
        _router(["64:ff9b::/96"]),                 # nat64 + xlat464 + pcp
        _dhcp6(["aftr-name", "s46-94"]),           # dhcpv6 + dslite + mape
        _indicator("proto41-tunnel"),              # tunnels
        _indicator("dhcpv4-opt108-v6only"),        # dhcpv4
        _indicator("atomic-fragment"),             # frag (confirmed) + baseline surface
    ]
    base = _base_ctx(targets=["2001:db8:a::/64"])
    res = run_campaign(base, registry=load_registry(), recon_findings=findings)

    assert spy_send.total == 0                     # THE safety property: nothing on the wire
    errors = [(o.module_id, o.error) for o in res.outcomes if not o.ran]
    assert errors == [], f"modules failed to preview: {errors}"
    for outcome in res.outcomes:
        assert outcome.result.mode is RunMode.DRYRUN
        assert outcome.result.packets_sent == 0
        assert outcome.result.packets_blocked == 0
    # snmp has no link-recon signal, so it is not selected; everything else is.
    assert not any(m.startswith("snmp-") for m in res.selected_modules)
    assert len(res.selected_modules) >= 40         # the whole non-snmp arsenal was previewed
