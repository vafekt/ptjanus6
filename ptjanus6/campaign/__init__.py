"""Campaign orchestration: one goal -> recon, detect, select, (execute, verify), report.

The public surface is kept small on purpose. The runner, added incrementally, ties
these pieces together by reusing the engine (registry + ``AttackPlugin.run`` + the
verify observer) rather than reaching into its internals.
"""
from ptjanus6.campaign.detect import (
    BASELINE_MECHANISMS,
    INDICATOR_MECHANISMS,
    MECHANISM_NAMES,
    detect_mechanisms,
)
from ptjanus6.campaign.model import (
    CampaignResult,
    Detection,
    ModuleOutcome,
    severity_rollup,
)
from ptjanus6.campaign.report import (
    render_asset_graph_svg,
    render_campaign_html,
    render_campaign_markdown,
    write_campaign_report,
)
from ptjanus6.campaign.runner import (
    DEFAULT_RECON_IDS,
    gather_recon,
    run_campaign,
)
from ptjanus6.campaign.select import (
    MECHANISM_MODULES,
    modules_for,
    select_modules,
)

__all__ = [
    "CampaignResult",
    "Detection",
    "ModuleOutcome",
    "severity_rollup",
    "detect_mechanisms",
    "BASELINE_MECHANISMS",
    "INDICATOR_MECHANISMS",
    "MECHANISM_NAMES",
    "MECHANISM_MODULES",
    "modules_for",
    "select_modules",
    "run_campaign",
    "gather_recon",
    "DEFAULT_RECON_IDS",
    "render_campaign_markdown",
    "render_campaign_html",
    "render_asset_graph_svg",
    "write_campaign_report",
]
